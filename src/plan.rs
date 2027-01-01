//! Plan each property of one object on its own. A property that cannot be
//! planned becomes a problem and leaves the others in place.
#![forbid(unsafe_code)]
use crate::{
    Result,
    accounts::SystemAccounts,
    change::Change,
    entry::Entry,
    identity::{Role, resolve},
    native::Object,
    permission_plan::PermissionPlanner,
    report::{Component, Problem, Unsupported},
    time::Time,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityState {
    Unrecorded,
    /// The object has the recorded identity, or is about to receive it.
    Established,
    Refused,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identities {
    pub owner: IdentityState,
    pub group: IdentityState,
}
impl Identities {
    pub fn refused(self) -> Option<&'static str> {
        [("owner", self.owner), ("group", self.group)]
            .into_iter()
            .find_map(|(key, state)| (state == IdentityState::Refused).then_some(key))
    }
}
pub struct Plan {
    pub changes: Vec<Change>,
    pub problems: Vec<Problem>,
    /// Values nothing here can hold.
    pub unsupported: Vec<String>,
    pub ids: Identities,
}
impl Plan {
    fn family(&mut self, component: Component, result: Result<Vec<Change>>) {
        match result {
            Ok(changes) => self.changes.extend(changes),
            Err(err) if crate::report::denied(err.as_ref()) => {
                self.problems.push(Problem::unread(component));
            }
            Err(err) if err.is::<Unsupported>() => self.unsupported.push(err.to_string()),
            Err(err) => self.problems.push(Problem::new(component, err.as_ref())),
        }
    }
    /// Independent parts of one family.
    fn parts(&mut self, component: Component, results: Result<Vec<Result<Vec<Change>>>>) {
        for result in results.unwrap_or_else(|err| vec![Err(err)]) {
            self.family(component, result);
        }
    }
    fn refuse(&mut self, component: Component, reason: impl std::fmt::Display) -> IdentityState {
        self.problems.push(Problem::new(component, reason));
        IdentityState::Refused
    }
}

pub fn permission_planner<'a>(
    e: &'a Entry,
    a: &SystemAccounts,
) -> Result<Option<PermissionPlanner<'a>>> {
    e.sides()
        .0
        .as_ref()
        .map(|v| PermissionPlanner::read(v, a, e.kind.detailed()))
        .transpose()
}

/// Return the recorded number when it differs from the live one.
fn identity(
    plan: &mut Plan,
    e: &Entry,
    role: Role,
    component: Component,
    live: u32,
    a: &SystemAccounts,
) -> (IdentityState, Option<u32>) {
    let Some(v) = e.identity(role) else {
        return (IdentityState::Unrecorded, None);
    };
    match resolve(role, v, a) {
        Ok(id) => (IdentityState::Established, (id != live).then_some(id)),
        Err(err) => (plan.refuse(component, err), None),
    }
}

// An identity change silently clears these, so nothing may be unmanaged.
fn unmanaged_privileges(
    obj: &Object,
    e: &Entry,
    planner: &Result<Option<PermissionPlanner>>,
    a: &SystemAccounts,
    ids: Identities,
) -> Result<Option<&'static str>> {
    const UNRECORDED: &str = "it would clear privileges that are not saved";
    #[cfg(target_os = "linux")]
    if crate::native::attribute(obj.view()?, crate::security::CAPABILITY)?.is_some() {
        let Some(wanted) = e.security.capabilities else {
            return Ok(Some(UNRECORDED));
        };
        // Clearing them is right if none are saved.
        if wanted.is_some()
            && crate::security::plan_capabilities(obj.view()?, wanted, true).is_err()
        {
            return Ok(Some(
                "it would clear caps, and the saved ones cannot be used",
            ));
        }
    }
    let _ = e;
    const UNUSABLE: &str = "it would clear setuid or setgid, and the saved perms cannot be used";
    Ok(match planner {
        _ if obj.meta.mode & 0o6000 == 0 => None,
        Ok(Some(planner)) if planner.manages_mode() => {
            planner.plan(obj, a, ids, true).is_err().then_some(UNUSABLE)
        }
        Ok(_) => Some(UNRECORDED),
        Err(_) => Some(UNUSABLE),
    })
}

/// `refused` carries identities that could not be changed earlier in this run.
pub fn plan(obj: &Object, e: &Entry, a: &SystemAccounts, refused: Option<Identities>) -> Plan {
    let mut plan = Plan {
        changes: vec![],
        problems: vec![],
        unsupported: vec![],
        ids: Identities {
            owner: IdentityState::Unrecorded,
            group: IdentityState::Unrecorded,
        },
    };
    let (owner, mut uid) = identity(&mut plan, e, Role::Owner, Component::Owner, obj.meta.uid, a);
    let (group, mut gid) = identity(&mut plan, e, Role::Group, Component::Group, obj.meta.gid, a);
    plan.ids = Identities { owner, group };
    if let Some(ids) = refused {
        if ids.owner == IdentityState::Refused {
            (plan.ids.owner, uid) = (IdentityState::Refused, None);
        }
        if ids.group == IdentityState::Refused {
            (plan.ids.group, gid) = (IdentityState::Refused, None);
        }
    }
    let planner = permission_planner(e, a);
    if (uid.is_some() || gid.is_some()) && obj.meta.is_file() {
        let reason = match unmanaged_privileges(obj, e, &planner, a, plan.ids) {
            Ok(reason) => reason.map(Into::into),
            Err(err) => Some(format!("cannot inspect privileges: {err}")),
        };
        if let Some(reason) = reason {
            if uid.take().is_some() {
                plan.ids.owner = plan.refuse(Component::Owner, &reason);
            }
            if gid.take().is_some() {
                plan.ids.group = plan.refuse(Component::Group, &reason);
            }
        }
    }
    let reown = uid.is_some() || gid.is_some();
    plan.changes.extend(gid.map(Change::Group));
    plan.changes.extend(uid.map(Change::Owner));
    match planner.and_then(|p| p.map(|p| p.plan(obj, a, plan.ids, reown)).transpose()) {
        Ok(Some(access)) => {
            plan.changes.extend(access.changes);
            plan.problems.extend(access.withheld);
        }
        Ok(None) => (),
        Err(err) if crate::report::denied(err.as_ref()) => {
            plan.problems.push(Problem::unread(Component::Perms));
        }
        // Also if this system cannot hold them, as the file may be too open now.
        Err(err) => {
            plan.refuse(Component::Perms, err);
        }
    }
    if e.xattrs.iter().any(|(s, _)| crate::xattrs::supported(s)) {
        plan.parts(
            Component::Xattrs,
            crate::lent_access::plan_attributes(obj, &e.xattrs),
        );
    }
    if !e.flags.is_empty() {
        let flags = crate::flags::FlagChanges::read(e.flags, obj.meta.is_dir())
            .and_then(|v| crate::flags::plan(obj, v));
        plan.parts(Component::Flags, flags);
    }
    #[cfg(windows)]
    if let Some(owner) = &e.windows_owner {
        plan.family(Component::Owner, crate::rules::plan_owner(obj, owner, a));
    }
    #[cfg(target_os = "linux")]
    if let Some(v) = &e.project {
        let project =
            resolve(Role::Project, v, a).and_then(|id| crate::project::plan(obj.view()?, id));
        plan.family(Component::Project, project.map(Vec::from_iter));
    }
    if !e.security.labels.is_empty() {
        let labels = obj.view();
        let labels = labels.map(|f| crate::security::plan_labels(f, &e.security.labels));
        plan.parts(Component::Xattrs, labels);
    }
    #[cfg(target_os = "linux")]
    if let Some(wanted) = e.security.capabilities {
        let change = obj
            .view()
            .and_then(|f| crate::security::plan_capabilities(f, wanted, reown));
        match (plan.ids.refused(), change) {
            (Some(key), Ok(Some(change))) if change.installs_capabilities() => {
                plan.refuse(
                    Component::Caps,
                    format_args!("they depend on the {key}, which was not changed"),
                );
            }
            (_, change) => plan.family(Component::Caps, change.map(Vec::from_iter)),
        }
    }
    if let Some(wanted) = e.time {
        let live = Time::new(obj.meta.modified);
        let change = (!wanted.matches(live)).then_some(Change::Time(live, wanted));
        plan.changes.extend(change);
    }
    // Stable: group stays before owner.
    plan.changes.sort_by_key(Change::rank);
    plan
}
