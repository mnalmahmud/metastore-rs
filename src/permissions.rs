#![forbid(unsafe_code)]
//! Linux POSIX ACL records. The group entry retains its raw grant even when
//! the mask (the group triplet returned by stat) hides some permissions.
use crate::{
    Result,
    accounts::SystemAccounts,
    effect::Effect,
    entry::Kind,
    identity::{Identity, resolve},
    native::Object,
    plan::{Identities, Standing},
    policy::{Classes, Grant, Permissions, Special, Subject},
    report::{Component, Problem},
    translation::{MODE_ONLY, translate_for},
};
use std::collections::BTreeMap;

pub const ACCESS: &str = "system.posix_acl_access";
pub const DEFAULT: &str = "system.posix_acl_default";
pub fn decode_acl(buf: &[u8], live: Option<&SystemAccounts>) -> Result<Classes> {
    let bytes = buf
        .strip_prefix(&2u32.to_le_bytes())
        .ok_or("unknown ACL format")?;
    let mut base = 0;
    let mut mask = None;
    let mut grants = vec![];
    let mut required = 0;
    if !bytes.len().is_multiple_of(8) {
        return Err("short ACL".into());
    }
    let mut last = None;
    for row in bytes.as_chunks::<8>().0 {
        let tag = u16::from_le_bytes(row[..2].try_into()?);
        let perm = u16::from_le_bytes(row[2..4].try_into()?) as u32;
        let id = u32::from_le_bytes(row[4..].try_into()?);
        if perm > 7 || (!matches!(tag, 2 | 8) && (id != u32::MAX || required & tag != 0)) {
            return Err("invalid ACL entry".into());
        }
        if last.is_some_and(|previous| previous >= (tag, id)) {
            return Err("duplicate or unordered native ACL entry".into());
        }
        last = Some((tag, id));
        required |= tag;
        match tag {
            1 => base |= perm << 6,
            4 => base |= perm << 3,
            32 => base |= perm,
            16 => mask = Some(perm),
            2 | 8 => {
                if id == u32::MAX {
                    return Err("invalid native ACL identity".into());
                }
                // Binary records carry literal IDs. Only live observations
                // may associate them with local account names.
                let n = match live {
                    Some(a) if tag == 2 => {
                        crate::identity::Class::User.check_observation(id)?;
                        a.user_name_checked(id)?
                    }
                    Some(a) => {
                        crate::identity::Class::Group.check_observation(id)?;
                        a.group_name_checked(id)?
                    }
                    None => None,
                };
                grants.push(Grant {
                    group: tag == 8,
                    id: Identity::observed(id, n)?,
                    allow: perm,
                });
            }
            _ => return Err("invalid ACL tag".into()),
        }
    }
    if required & 37 != 37 {
        return Err("missing ACL entries".into());
    }
    Classes { base, mask, grants }.sorted()
}
// Keep the owning group's unmasked grant separate from the group
// triplet exposed by stat. Resolve names before comparing or emitting rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Grantee {
    User(u32),
    Group(u32),
}

#[derive(Debug, PartialEq, Eq)]
struct ClassAcl {
    base: u32,
    mask: Option<u32>,
    grants: BTreeMap<Grantee, u32>,
}
impl ClassAcl {
    fn read(classes: &Classes, special: u32, accounts: &SystemAccounts) -> Result<Self> {
        let mut grants = BTreeMap::new();
        for grant in &classes.grants {
            let id = resolve(accounts, grant.role(), &grant.id)?;
            let id = if grant.group {
                Grantee::Group(id)
            } else {
                Grantee::User(id)
            };
            if grants.insert(id, grant.allow).is_some() {
                return Err("ACL identity collision".into());
            }
        }
        Ok(Self {
            base: classes.base | special,
            mask: classes.mask,
            grants,
        })
    }
    fn stat_mode(&self) -> u32 {
        crate::policy::stat_mode(self.base, self.mask)
    }
    fn group_rights(&self) -> u32 {
        (self.base >> 3) & 7
    }
    // Group and other must agree both with and without the mask.
    fn depends_on_group(&self) -> bool {
        let other = self.base & 7;
        self.group_rights() != other || self.group_rights() & self.mask.unwrap_or(7) != other
    }
    /// Reduce a live mode to rights this policy gives to every class. The
    /// group bits act as the mask, so they bound live named grants too.
    fn restrict(&self, live: u32) -> u32 {
        let common = self
            .grants
            .values()
            .fold(self.group_rights(), |all, rights| all & rights)
            & self.mask.unwrap_or(7)
            & self.base
            & 7;
        live & (self.base & 0o7700 | common << 3 | common)
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = 2u32.to_le_bytes().to_vec();
        let mut emit = |tag: u16, id: u32, perm: u32| {
            out.extend(tag.to_le_bytes());
            out.extend((perm as u16).to_le_bytes());
            out.extend(id.to_le_bytes());
        };
        emit(1, u32::MAX, (self.base >> 6) & 7);
        for (&id, &perm) in self.grants.range(..Grantee::Group(0)) {
            if let Grantee::User(uid) = id {
                emit(2, uid, perm);
            }
        }
        emit(4, u32::MAX, (self.base >> 3) & 7);
        for (&id, &perm) in self.grants.range(Grantee::Group(0)..) {
            if let Grantee::Group(gid) = id {
                emit(8, gid, perm);
            }
        }
        if let Some(mask) = self.mask {
            emit(16, u32::MAX, mask);
        }
        emit(32, u32::MAX, self.base & 7);
        out
    }
}
#[derive(Debug, PartialEq, Eq)]
struct ClassPolicy {
    access: ClassAcl,
    default: Option<Box<ClassAcl>>,
}
impl ClassPolicy {
    fn read(v: &Permissions, a: &SystemAccounts) -> Result<Self> {
        let classes = v.classes.as_ref().ok_or("missing base mode")?;
        let default = v.default.as_ref();
        Ok(Self {
            access: ClassAcl::read(classes, v.special, a)?,
            default: default
                .map(|d| ClassAcl::read(d, 0, a).map(Box::new))
                .transpose()?,
        })
    }
    fn restricted_plan(&self, obj: &Object, live: u32) -> Result<Vec<Effect>> {
        let mut ops = Vec::new();
        if obj.meta.is_dir() && !self.default.as_ref().is_some_and(|v| v.depends_on_group()) {
            let desired = self.default.as_ref().map(|acl| acl.encode());
            if obj.acl(DEFAULT)? != desired {
                ops.push(Effect::Acl(DEFAULT, desired));
            }
        }
        let mode = self.access.restrict(live);
        if mode != live {
            ops.push(Effect::Mode(mode));
        }
        Ok(ops)
    }
    fn depends_on_group(&self) -> bool {
        self.access.depends_on_group()
            || self
                .default
                .as_ref()
                .is_some_and(|acl| acl.depends_on_group())
    }
    fn plan(&self, obj: &Object, live: u32) -> Result<Vec<Effect>> {
        let mut ops = Vec::new();
        if obj.meta.is_dir() {
            let default = self.default.as_ref().map(|acl| acl.encode());
            if obj.acl(DEFAULT)? != default {
                ops.push(Effect::Acl(DEFAULT, default));
            }
        }
        let list = self.access.encode();
        let desired = self.access.mask.map(|_| &list);
        let changed = obj.acl(ACCESS)?.as_ref() != desired;
        if changed {
            // Also when the list goes away: one without a mask becomes the mode in the
            // same step. Else the old mask would be the rights of the group.
            ops.push(Effect::Acl(ACCESS, Some(list)));
        }
        let mode = self.access.stat_mode();
        if mode != live & 0o7777 || changed {
            ops.push(Effect::Mode(mode));
        }
        Ok(ops)
    }
}
pub fn equivalent(left: &Permissions, right: &Permissions, a: &SystemAccounts) -> Result<bool> {
    Ok(left == right || ClassPolicy::read(left, a)? == ClassPolicy::read(right, a)?)
}
// Class policies resolve their principals once. The ordered adapters
// consume the original rule sequence, including inheritance and audit data.
pub struct Policy<'a>(Form<'a>);
enum Form<'a> {
    Class(ClassPolicy),
    Native(&'a Permissions),
    Leaf(ClassPolicy),
}
/// Planned changes and the parts that no available identity permits.
#[derive(Default)]
pub struct Access {
    pub effects: Vec<Effect>,
    pub withheld: Vec<Problem>,
}
impl<'a> Policy<'a> {
    pub fn read(v: &'a Permissions, a: &SystemAccounts, detailed: bool) -> Result<Self> {
        let native = v.ordered() || cfg!(target_os = "macos") && v.classes.is_some();
        Ok(Self(if !detailed {
            Form::Leaf(ClassPolicy::read(v, a)?)
        } else if native {
            Form::Native(v)
        } else {
            Form::Class(ClassPolicy::read(v, a)?)
        }))
    }
    pub fn manages_mode(&self) -> bool {
        match self.0 {
            Form::Native(v) => v.classes.is_some() || v.access.is_some(),
            _ => true,
        }
    }
    pub fn managed_mode(&self, live: u32) -> u32 {
        match &self.0 {
            Form::Class(policy) | Form::Leaf(policy) => policy.access.base,
            Form::Native(v) => v.managed_mode(live),
        }
    }
    // Whether the policy grants different rights to members of the owning group.
    fn depends_on_group(&self) -> bool {
        match &self.0 {
            Form::Class(policy) | Form::Leaf(policy) => policy.depends_on_group(),
            Form::Native(v) => {
                let mut rows = v.access.iter().chain(&v.audit).flat_map(|r| &r.rows);
                let differ = |c: &Classes| c.mask.is_some() || c.base >> 3 & 7 != c.base & 7;
                v.classes.as_ref().is_some_and(differ)
                    || rows.any(|row| row.subject == Subject::Special(Special::Group))
            }
        }
    }
    /// Plan the policy under the identities the object has, or will have.
    /// `reown` marks a pending identity change, which clears special bits.
    pub fn plan(
        &self,
        obj: &Object,
        a: &SystemAccounts,
        ids: Identities,
        reown: bool,
    ) -> Result<Access> {
        let live = obj.meta.mode & 0o7777;
        let mut withheld = vec![];
        let mut effects = if ids.group == Standing::Refused && self.depends_on_group() {
            withheld.push(Problem::new(
                Component::Perms,
                "group rights left out, the group was not changed",
            ));
            match &self.0 {
                Form::Class(policy) | Form::Leaf(policy) => policy.restricted_plan(obj, live)?,
                // The mode of macOS stands beside its rules, so it can still be closed.
                Form::Native(v) if cfg!(target_os = "macos") && v.classes.is_some() => {
                    ClassPolicy::read(v, a)?.restricted_plan(obj, live)?
                }
                Form::Native(_) => vec![],
            }
        } else {
            match &self.0 {
                Form::Class(policy) => policy.plan(obj, live)?,
                Form::Native(v) => crate::rules::plan(obj, v, a, live)?,
                Form::Leaf(policy) if policy.access.base != live => {
                    if cfg!(target_os = "linux") && obj.meta.is_symlink() {
                        return Err("Linux symlink modes are immutable".into());
                    }
                    vec![Effect::Mode(policy.access.base)]
                }
                Form::Leaf(_) => vec![],
            }
        };
        #[cfg(windows)]
        if let Form::Native(Permissions {
            audit: Some(rules), ..
        }) = &self.0
        {
            match crate::rules::plan_audit(obj, rules, a) {
                Ok(change) => effects.extend(change),
                Err(err) => withheld.push(Problem::new(
                    Component::Perms,
                    format!("audit rules not changed, {err}"),
                )),
            }
        }
        let managed = self.managed_mode(live) & 0o7777;
        if reown && managed & 0o6000 != 0 && !effects.iter_mut().any(|e| e.special_bits().is_some())
        {
            effects.push(self.reinstall(managed, live));
        }
        if obj.meta.is_file() || obj.meta.is_dir() {
            for (bit, name, key, standing) in [
                (0o4000, "setuid", "owner", ids.owner),
                (0o2000, "setgid", "group", ids.group),
            ] {
                let reason = match standing {
                    Standing::Established => continue,
                    Standing::Refused => "was not changed",
                    // A folder runs nothing, but hands its group to new files.
                    Standing::Unrecorded if obj.meta.is_dir() => continue,
                    Standing::Unrecorded => "is not saved",
                };
                if obj.meta.is_dir() && bit != 0o2000 {
                    continue;
                }
                let mut stripped = false;
                for bits in effects.iter_mut().filter_map(Effect::special_bits) {
                    stripped |= *bits & bit != 0;
                    *bits &= !bit;
                }
                if stripped {
                    withheld.push(Problem::new(
                        Component::Perms,
                        format!("{name} not set, the {key} {reason}"),
                    ));
                }
            }
            let nothing = match effects.as_slice() {
                [Effect::Mode(mode)] => *mode == live,
                [Effect::Special(bits)] => *bits == live & 0o7000,
                _ => false,
            };
            if nothing && !reown {
                effects.clear();
            }
        }
        // A list can open a file that is still setuid, and on macOS taking rules
        // away can open one whose mode is still the old one.
        let bits = if cfg!(target_os = "macos") {
            0o7777
        } else {
            0o7000
        };
        if effects.iter().any(|e| matches!(e, Effect::Rules(_)))
            && let Some(&mut mode) = effects.iter_mut().find_map(Effect::special_bits)
            && live & !mode & bits != 0
        {
            effects.push(Effect::Narrow(mode));
        }
        Ok(Access { effects, withheld })
    }
    /// Ordered lists must not pass through chmod, which can rewrite them.
    pub fn keeps_rules(&self) -> bool {
        matches!(self.0, Form::Native(v) if cfg!(target_os = "freebsd")
            || cfg!(target_os = "linux") && v.access.is_some())
    }
    fn reinstall(&self, managed: u32, live: u32) -> Effect {
        if self.keeps_rules() {
            Effect::Special(managed & 0o7000)
        } else {
            Effect::Mode(live)
        }
    }
}
// Linux POSIX ACLs have no per-object audit collection. Keep audit intent
// separate even when both collections carry inheritance controls.
pub fn access_only(policy: &Permissions) -> Option<Permissions> {
    if policy.classes.is_none() && policy.access.is_none() {
        return None;
    }
    Some(Permissions {
        audit: None,
        ..policy.clone()
    })
}

/// Keep the recorded audit rules unless others were seen.
fn with_audit(mut access: Permissions, source: &Permissions) -> Permissions {
    if access.audit.is_none() {
        access.audit.clone_from(&source.audit);
    }
    access
}

pub fn merge_intent(
    left: &Permissions,
    right: &Permissions,
    kind: Kind,
    permissive: bool,
    accounts: &SystemAccounts,
) -> Result<Permissions> {
    let access = match (access_only(left), access_only(right)) {
        (Some(a), Some(b)) if a != b => {
            let native = |v: &Permissions| {
                if v.access.is_some() {
                    crate::translation::project(v, kind, permissive)
                } else {
                    Ok(v.clone())
                }
            };
            let both = native(&a)?;
            if !equivalent(&both, &native(&b)?, accounts)? {
                return Err("incompatible access requirements".into());
            }
            // Not the rules of one side, which can allow more than the other.
            both
        }
        (Some(a), _) | (_, Some(a)) => a,
        _ => Permissions::default(),
    };
    if crate::links::differ(&left.audit, &right.audit) {
        return Err("incompatible audit requirements".into());
    }
    Ok(with_audit(
        access,
        if left.audit.is_some() { left } else { right },
    ))
}

/// The live permissions do not say what the recorded ones should become.
#[derive(Debug, thiserror::Error)]
#[error("this system cannot hold them exactly, and the live ones differ")]
pub struct Incomparable;

/// Keep the recorded policy unless the live one shows an edit.
pub fn reconcile(
    original: &Permissions,
    observed: &Permissions,
    kind: Kind,
    accounts: &SystemAccounts,
) -> Result<Permissions> {
    reconcile_for(original, observed, kind, accounts, MODE_ONLY)
}
fn reconcile_for(
    original: &Permissions,
    observed: &Permissions,
    kind: Kind,
    accounts: &SystemAccounts,
    mode_only: bool,
) -> Result<Permissions> {
    if original == observed {
        return Ok(original.clone());
    }
    // What new files get cannot be seen here, so it stays as recorded.
    if mode_only && original.default.is_some() {
        let mut rest = original.clone();
        let default = rest.default.take();
        let mut updated = reconcile_for(&rest, observed, kind, accounts, mode_only)?;
        updated.default = default;
        return Ok(updated);
    }
    let project = |v, permissive| {
        Ok::<_, ()>(
            translate_for(v, kind, permissive, mode_only)
                .map_err(drop)?
                .policy,
        )
    };
    // An account can lose its name while its rules stay the same.
    #[cfg(windows)]
    if crate::rules::equal(original, observed, kind == Kind::Dir, accounts)? {
        return Ok(original.clone());
    }
    if cfg!(target_os = "macos") && (original.by_uuid() || observed.access.is_some()) {
        return Ok(with_audit(observed.clone(), original));
    }
    if observed.access.is_some() && observed.classes.is_none() {
        return Ok(observed.clone());
    }
    if let Some(access) = access_only(original) {
        if access.access.is_some() || mode_only && access.mask().is_some() {
            let restrictive = project(&access, false).ok();
            let mut permissive = project(&access, true).ok();
            let both = restrictive.is_some() && permissive.is_some();
            if restrictive.is_some() && restrictive == permissive {
                permissive = None;
            }
            for candidate in restrictive.iter().chain(&permissive) {
                if equivalent(candidate, observed, accounts)? {
                    return Ok(original.clone());
                }
            }
            // Special bits and a directly represented default ACL are copied
            // unchanged by both mappings. Only reverse edits to those fields
            // when both bounds exist and everything else still agrees.
            if both {
                let inherits = |rules: &crate::policy::Rules| {
                    rules.rows.iter().any(|row| !row.inherit.is_empty())
                };
                let direct_default = kind == Kind::Dir
                    && original.classes.is_some()
                    && !original.access.as_ref().is_some_and(inherits);
                let edit = |policy: &mut Permissions| {
                    policy.special = observed.special;
                    if direct_default {
                        policy.default.clone_from(&observed.default);
                    }
                };
                for mut candidate in restrictive.into_iter().chain(permissive) {
                    edit(&mut candidate);
                    if equivalent(&candidate, observed, accounts)? {
                        let mut updated = original.clone();
                        edit(&mut updated);
                        return Ok(updated);
                    }
                }
            }
            return Err(Incomparable.into());
        }
        if equivalent(&access, observed, accounts)? {
            let audit = observed.audit.clone();
            return Ok(with_audit(Permissions { audit, ..access }, original));
        }
    }
    Ok(with_audit(observed.clone(), original))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(unix)]
    fn a_system_with_only_modes_keeps_what_new_files_get() -> Result<()> {
        use crate::perms::sample::{folder, unix};
        use serde_json::json;
        let named = json!([{"user":7,"allow":"r-x"}, "rwxr-xr-x"]);
        let accounts = SystemAccounts::default();
        for perms in [json!("rwxr-xr-x"), named.clone()] {
            let original = folder(perms, named.clone());
            for mode in ["rwxr-xr-x", "rwx------"] {
                let live = unix(json!(mode));
                let edited = mode != "rwxr-xr-x";
                match reconcile_for(&original, &live, Kind::Dir, &accounts, true) {
                    Ok(kept) => {
                        assert_eq!(kept.default, original.default);
                        assert_eq!(kept != original, edited);
                    }
                    // The mode does not say what became of the named user.
                    Err(err) => {
                        assert!(err.is::<Incomparable>() && edited);
                        assert!(original.classes.as_ref().unwrap().mask.is_some());
                    }
                }
            }
        }
        Ok(())
    }
    #[test]
    #[cfg(unix)]
    fn edited_audit_rules_are_saved_beside_a_mode() -> Result<()> {
        use crate::perms::sample::unix;
        use serde_json::json;
        let log =
            |who: &str| unix(json!([{"who":who,"log":["read"],"on":["failure"]}, "rw-r--r--"]));
        let (old, new) = (log("everyone"), log("owner"));
        let accounts = SystemAccounts::default();
        assert_eq!(reconcile(&old, &new, Kind::File, &accounts)?, new);
        // None at all can also mean that they cannot be seen.
        let plain = unix(json!("rw-r--r--"));
        assert_eq!(reconcile(&old, &plain, Kind::File, &accounts)?, old);
        Ok(())
    }
    #[test]
    fn hard_links_never_get_the_rules_of_only_one_line() -> Result<()> {
        use crate::perms::sample::unix;
        use serde_json::json;
        let read = json!([{"who":"everyone","allow":["read","write_perms","set_owner"]}]);
        let (rules, mode) = (unix(read), unix(json!("r--r--r--")));
        let accounts = SystemAccounts::default();
        for (left, right) in [(&rules, &mode), (&mode, &rules)] {
            let merged = merge_intent(left, right, Kind::File, false, &accounts)?;
            assert_eq!(merged, mode);
        }
        Ok(())
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn a_list_that_goes_away_opens_nothing_on_the_way() -> Result<()> {
        use crate::native::put_attribute;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("item");
        let f = std::fs::File::create(&path)?;
        // A group without rights, below a mask that lets a named user in.
        let live = ClassAcl {
            base: 0o600,
            mask: Some(7),
            grants: [(Grantee::User(65534), 7)].into(),
        };
        if put_attribute(&f, ACCESS, Some(&live.encode())).is_err() {
            return Ok(());
        }
        let root = crate::native::open_directory(dir.path())?;
        let mode = || Object::inspect(&root, "item".as_ref()).map(|o| o.meta.mode & 0o777);
        assert_eq!(mode()?, 0o670);
        let obj = Object::inspect(&root, "item".as_ref())?;
        let policy = ClassPolicy::read(&Permissions::from_mode(0o600), &Default::default())?;
        for effect in policy.plan(&obj, 0o670)? {
            effect.apply(&obj)?;
            assert_eq!(mode()?, 0o600);
        }
        assert_eq!(obj.acl(ACCESS)?, None);
        Ok(())
    }
    fn acl(ids: &[u32]) -> Vec<u8> {
        let mut bytes = 2u32.to_le_bytes().to_vec();
        for (tag, id) in std::iter::once((1u16, u32::MAX))
            .chain(ids.iter().map(|&id| (2, id)))
            .chain([(4, u32::MAX), (16, u32::MAX), (32, u32::MAX)])
        {
            bytes.extend(tag.to_le_bytes());
            bytes.extend(4u16.to_le_bytes());
            bytes.extend(id.to_le_bytes());
        }
        bytes
    }
    #[test]
    fn typed_acl_separates_raw_grants_masks_and_defaults() -> Result<()> {
        let accounts = SystemAccounts::default();
        let input = crate::perms::sample::folder(
            serde_json::json!([{"user":17,"allow":"rw-"},{"group":17,"allow":"rwx"},{"limit":"r--"},"rw-rwx---"]),
            serde_json::json!("rwxr-xr-x"),
        );
        let policy = ClassPolicy::read(&input, &accounts)?;
        assert_eq!(policy.access.stat_mode(), 0o640);
        assert_eq!(policy.default.unwrap().base, 0o755);
        let record = decode_acl(&policy.access.encode(), None)?;
        let classes = input.classes.clone().unwrap();
        assert_eq!((record.base, &record.grants), (0o670, &classes.grants));
        let record = Permissions {
            classes: Some(record),
            ..Permissions::default()
        };
        assert!(!equivalent(&input, &record, &accounts)?);
        Ok(())
    }
    #[test]
    fn stored_acl_keeps_literal_ids_and_rejects_invalid_rows() -> Result<()> {
        let decoded = decode_acl(&acl(&[0, 17]), None)?;
        let expected = [0, 17].map(|id| Grant {
            group: false,
            id: Identity::Id(id),
            allow: 4,
        });
        assert_eq!(decoded.grants, expected);
        for ids in [&[0, 0][..], &[17, 0], &[u32::MAX]] {
            assert!(decode_acl(&acl(ids), None).is_err());
        }
        Ok(())
    }
}
