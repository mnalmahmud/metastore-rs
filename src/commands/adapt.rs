//! Fit the working copy of an entry to what this system can hold.
use super::*;
use crate::{
    entry::{Entry, Kind},
    identity::{Identity, Role},
    permissions::{Permissions, Subject},
};
// Filter only the per-run execution copy. What this system
// lacks is distinct from what it has but refuses to write.
pub(super) fn drop_unsupported(path: &Path, entry: &mut Entry, report: bool) {
    let unsupported = |key: &str| {
        if report {
            let text = format_args!("{key}: not supported here");
            warn(Some(path), text);
        }
    };
    let kind = entry.kind;
    entry.flags.retain(|name, on| {
        if kind.regular() && crate::flags::supported(name, kind == Kind::Dir) {
            return true;
        }
        // A flag this system lacks is already clear.
        if on {
            unsupported(name);
        }
        false
    });
    for role in [Role::Owner, Role::Group] {
        if cfg!(windows) && entry.identity_mut(role).take().is_some() {
            unsupported(role.key());
        }
    }
    if cfg!(unix) && entry.windows_owner.is_some() {
        unsupported("windows_owner");
    }
    for (space, values) in entry.xattrs.iter() {
        if !values.is_empty() && !crate::xattrs::supported(space) {
            unsupported(space.key());
        }
    }
    // Only Linux has capabilities, so elsewhere they are already absent.
    #[cfg(not(target_os = "linux"))]
    {
        if entry
            .security
            .capabilities
            .take()
            .is_some_and(|c| c.is_some())
        {
            unsupported("caps");
        }
        if entry.project.take().is_some() {
            unsupported("project");
        }
    }
    entry.security.labels.retain(|label, value| {
        if crate::security::supported(*label) {
            return true;
        }
        // Recorded as absent, which it is here.
        if value.is_some() {
            unsupported(label.key());
        }
        false
    });
}

/// Permissions converted from the other kind of system, and whether some access
/// had to be left out.
type Converted = Option<(Permissions, bool)>;
/// The object as it was before this run opened it, if it exists.
fn look(tree: &Tree, p: &Path) -> Result<Option<Object>> {
    match Object::inspect(&tree.root, p) {
        Ok(mut live) => {
            let before = tree.opened.borrow().get(p).copied();
            live.meta.mode = before.unwrap_or(live.meta.mode);
            Ok(Some(live))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}
fn warn_if_left_out(p: &Path, done: Converted) -> Option<Permissions> {
    let (policy, left_out) = done?;
    if left_out {
        let from = if cfg!(windows) { "Unix" } else { "Windows" };
        warn(
            Some(p),
            format_args!("perms: converted from {from}, some access left out"),
        );
    }
    Some(policy)
}
/// Whether the live permissions are the `same` as what `restore` makes of those
/// for the other kind of system, also with `--permissive`.
pub(super) fn made_from(
    tree: &Tree,
    entries: &Entries,
    p: &Path,
    entry: &Entry,
    same: impl Fn(Option<Permissions>) -> Result<bool>,
) -> Result<bool> {
    let live = look(tree, p)?;
    let convert =
        |permissive| convert_permissions(tree, entries, p, entry, live.as_ref(), permissive);
    let found = convert(false).and_then(|done| same(warn_if_left_out(p, done)));
    let wider = || same(convert(true)?.map(|(policy, _)| policy));
    if !matches!(found, Ok(true)) && matches!(wider(), Ok(true)) {
        return Ok(true);
    }
    found
}
#[cfg(unix)]
fn convert_permissions(
    tree: &Tree,
    _: &Entries,
    _: &Path,
    entry: &Entry,
    live: Option<&Object>,
    permissive: bool,
) -> Result<Converted> {
    use crate::{identity::resolve, os_conversion};
    let Some(rules) = &entry.windows else {
        return Ok(None);
    };
    let a = &tree.accounts;
    let account = |group: bool, id: &Identity| -> Result<Option<Subject>> {
        let Identity::Windows {
            name: Some(name),
            sid,
        } = id
        else {
            return Ok(None);
        };
        let role = if group { Role::Group } else { Role::Owner };
        let named = |name| Identity::Named { name, id: None };
        let own = os_conversion::made(sid)
            .then(|| os_conversion::short(name))
            .flatten();
        let mut found = None;
        for name in a.aliases.on_unix(role, name).cloned().chain(own) {
            match resolve(role, &named(name.clone()), a) {
                Ok(number) => found = Some((name, number)),
                Err(err) if err.is::<crate::identity::Unresolved>() => continue,
                Err(err) => return Err(err),
            }
            break;
        }
        let Some((name, number)) = found else {
            return Ok(None);
        };
        let id = Identity::Named {
            name,
            id: Some(number),
        };
        use crate::permissions::Special;
        // The recorded owner comes first, as this run may give the file to them.
        let recorded = entry
            .identity(role)
            .as_ref()
            .and_then(|id| resolve(role, id, a).ok());
        let owned = recorded.or(live.map(|l| if group { l.meta.gid } else { l.meta.uid }));
        Ok(Some(match (owned == Some(number), group) {
            (true, false) => Subject::Special(Special::Owner),
            (true, true) => Subject::Special(Special::Group),
            (false, false) => Subject::User(id),
            (false, true) => Subject::Group(id),
        }))
    };
    let mode = live.map_or(0o700, |l| l.meta.mode & 0o7777);
    os_conversion::to_unix(rules, entry.kind == Kind::Dir, mode, permissive, account)
}
#[cfg(windows)]
fn convert_permissions(
    tree: &Tree,
    entries: &Entries,
    p: &Path,
    entry: &Entry,
    live: Option<&Object>,
    permissive: bool,
) -> Result<Converted> {
    use crate::{
        identity::Sid,
        os_conversion,
        permissions::{Controls, Rule, Special},
    };
    let dir = entry.kind == Kind::Dir;
    let unix = match &entry.permissions {
        Some(unix) if entry.kind.regular() => os_conversion::plain(unix, dir, permissive)?,
        _ => return Ok(None),
    };
    let mut folders = vec![];
    for q in p.ancestors().skip(1) {
        let q = crate::relpath::or_top(q);
        if p != Path::new(".") {
            folders.extend(entries.folder(q)?);
        }
    }
    let a = &tree.accounts;
    let account = |group: bool, id: &Identity| -> Result<Option<(Subject, bool)>> {
        let Identity::Named { name, .. } = id else {
            return Ok(None);
        };
        let role = if group { Role::Group } else { Role::Owner };
        let mut found = None;
        for (name, listed) in a
            .aliases
            .on_windows(role, name)
            .map(|name| (name, true))
            .chain([(name, false)])
        {
            let Ok(name) = str::from_utf8(name.as_bytes()) else {
                continue;
            };
            let Some(sid) = a.sid_checked(name)? else {
                continue;
            };
            let sid = Sid::new(sid)?;
            let known = a.sid_name_checked(sid.as_str())?;
            if listed || os_conversion::made(&sid) && known.is_some_and(|(_, user)| user != group) {
                found = Some(sid);
                break;
            }
        }
        let Some(sid) = found else {
            return Ok(None);
        };
        let here = Identity::Windows { name: None, sid };
        let who = if group { Subject::Group } else { Subject::User };
        let enters = folders.iter().all(|q| os_conversion::enters(q, role, id));
        Ok(Some((who(here), enters)))
    };
    let (policy, left_out) = os_conversion::to_windows(&unix, dir, entry.group.as_ref(), account)?;
    // Such a mode does not say what the rules of a closed file should be. Only
    // undo what an earlier mode gave it, which always names the owner.
    if policy == Permissions::rules(vec![])
        && let Some(live) = live
        && let Some(rules) = crate::rules::capture(live, a)?.and_then(|v| v.access)
    {
        let ours = |row: &Rule| row.subject == Subject::Special(Special::Owner);
        if rules.controls == Controls::CLOSED && !rules.rows.iter().any(ours) {
            return Ok(None);
        }
    }
    Ok(Some((policy, left_out)))
}
pub(super) fn simplify_permissions(
    tree: &Tree,
    entries: &Entries,
    p: &Path,
    entry: &mut Entry,
    options: &RestoreOptions,
    verbose: bool,
) -> Result<()> {
    let odd = cfg!(windows) && entry.unknown.contains(crate::fields::Fields::WINDOWS_PERMS);
    if entry.sides().0.is_none() && entry.sides().1.is_some() && !odd {
        // The nearest ones for this kind, unless there is nothing to say about them.
        let live = look(tree, p)?;
        let done = convert_permissions(tree, entries, p, entry, live.as_ref(), options.permissive)?;
        *entry.sides_mut().0 = warn_if_left_out(p, done);
    }
    let kind = entry.kind;
    let (local, foreign) = entry.sides_mut();
    *foreign = None;
    let Some(policy) = local else {
        return Ok(());
    };
    let (direct_access, direct_audit) = if policy.ordered() && kind.detailed() {
        let mut probe = p;
        loop {
            match Object::inspect(&tree.root, probe) {
                Ok(mut live) => {
                    if tree.apply {
                        live.ensure_readable()?;
                    }
                    break crate::rules::direct(policy, &live)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound && probe != Path::new(".") => {
                    probe = crate::relpath::parent_of(probe)
                }
                Err(err) => return Err(err.into()),
            }
        }
    } else {
        (false, false)
    };
    if !direct_audit && policy.audit.is_some() {
        if verbose {
            let text = "perms: audit and alarm rules not supported here";
            warn(Some(p), text);
        }
        policy.audit = None;
        if policy.classes.is_none() && policy.access.is_none() {
            *local = None;
            return Ok(());
        }
    }
    // Nor can they say what new files get, which `simplify` then refuses.
    let lacking =
        !kind.lists() && (policy.default.is_some() || !direct_access && policy.mask().is_some());
    if !direct_access && policy.access.is_some() || lacking {
        let permissive = options.permissive;
        // Audit rules that this object holds itself need no simplification.
        let audit = policy.audit.take();
        let simplified = crate::simplify::simplify(policy, kind, permissive)?;
        if tree.apply || verbose {
            let note = format!(
                "perms: simplified to {}, {}",
                crate::perms_json::letters(simplified.policy.stat_mode().unwrap_or_default()),
                simplified.report(kind, permissive)
            );
            warn(Some(p), note);
        }
        *policy = Permissions {
            audit,
            ..simplified.policy
        };
    }
    Ok(())
}
