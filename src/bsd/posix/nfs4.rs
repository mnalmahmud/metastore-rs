//! NFSv4 ACLs on FreeBSD. Access and audit rows are independent
//! sequences on the wire. Retain their existing interleaving on writes.
use super::*;
use crate::{
    accounts::SystemAccounts,
    effect::Effect,
    entry::Kind,
    identity::{Class, Identity, Role, resolve},
    native::Object,
    ordered::{Action, Change, Dialect, Entry, replace},
    policy::{Permissions, Rule, Rules, Special, Subject},
};
unsafe extern "C" {
    fn acl_strip_np(acl: Ptr, recalculate_mask: i32) -> Ptr;
    fn acl_get_entry_type_np(entry: Ptr, ty: *mut u16) -> i32;
    fn acl_set_entry_type_np(entry: Ptr, ty: u16) -> i32;
    fn acl_get_flagset_np(entry: Ptr, set: *mut Ptr) -> i32;
    fn acl_get_flag_np(set: Ptr, flag: u16) -> i32;
    fn acl_add_flag_np(set: Ptr, flag: u16) -> i32;
    fn acl_set_flagset_np(entry: Ptr, set: Ptr) -> i32;
}
const ACTIONS: [(Action, u16); 4] = [
    (Action::Allow, 0x100),
    (Action::Deny, 0x200),
    (Action::Audit, 0x400),
    (Action::Alarm, 0x800),
];
const FLAGS: [u16; 7] = [1, 2, 4, 8, 16, 32, 128];
const MASK: u32 = 0xfff9;
fn open(file: &File) -> Result<Option<Owned>> {
    match get(file, NFS4_TYPE) {
        Ok(owner) => Ok(Some(owner)),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOATTR)
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err.into()),
    }
}
/// Whether this object can hold the recorded access and audit rules as they are.
pub fn direct(v: &Permissions, obj: &Object) -> Result<(bool, bool)> {
    let direct = v.classes.is_none() && open(obj.view()?)?.is_some();
    Ok((direct, direct))
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Principal {
    Owner,
    Group,
    Everyone,
    User(u32),
    NamedGroup(u32),
}
pub type Row = Entry<Principal>;
impl Principal {
    fn subject(&self) -> Subject {
        match self {
            Self::Owner => Subject::Special(Special::Owner),
            Self::Group => Subject::Special(Special::Group),
            Self::Everyone => Subject::Special(Special::Everyone),
            Self::User(id) => Subject::User(Identity::Id(*id)),
            Self::NamedGroup(id) => Subject::Group(Identity::Id(*id)),
        }
    }
}
fn render(row: &Row, a: &SystemAccounts) -> Result<Rule> {
    let subject = match row.principal {
        Principal::User(id) => {
            Class::User.check_observation(id)?;
            Subject::User(Identity::observed(id, a.user_name_checked(id)?)?)
        }
        Principal::NamedGroup(id) => {
            Class::Group.check_observation(id)?;
            Subject::Group(Identity::observed(id, a.group_name_checked(id)?)?)
        }
        _ => row.principal.subject(),
    };
    Dialect::Nfs4.decode(subject, row.action, row.mask, row.flags)
}
fn read(native: &Owned, dir: bool) -> Result<Vec<Row>> {
    let mut rows = vec![];
    let mut entry = std::ptr::null_mut();
    let mut next = 0;
    // SAFETY: entry, perm and flags borrow the ACL for one iteration.
    // Allocated qualifiers contain exactly one native user or group ID.
    unsafe {
        while checked(acl_get_entry(native.0, next, &mut entry))? != 0 {
            next = 1;
            let mut tag = 0;
            checked(acl_get_tag_type(entry, &mut tag))?;
            let subject = match tag {
                1 => Principal::Owner,
                4 => Principal::Group,
                64 => Principal::Everyone,
                2 | 8 => {
                    let qualifier = Owned::new(acl_get_qualifier(entry))?;
                    let id = qualifier.0.cast::<u32>().read_unaligned();
                    if tag == 2 {
                        Principal::User(id)
                    } else {
                        Principal::NamedGroup(id)
                    }
                }
                _ => return Err("unrecognized NFSv4 subject".into()),
            };
            let mut ty = 0;
            checked(acl_get_entry_type_np(entry, &mut ty))?;
            let action = ACTIONS
                .iter()
                .find(|r| r.1 == ty)
                .ok_or("unknown ACL action")?
                .0;
            let mut perm = std::ptr::null_mut();
            let mut flags = std::ptr::null_mut();
            checked(acl_get_permset(entry, &mut perm))?;
            checked(acl_get_flagset_np(entry, &mut flags))?;
            let mut mask = 0;
            for bit in (0..16).map(|i| 1u32 << i).filter(|bit| MASK & bit != 0) {
                if checked(acl_get_perm_np(perm, bit))? != 0 {
                    mask |= bit;
                }
            }
            let mut attr = 0;
            for flag in FLAGS {
                if checked(acl_get_flag_np(flags, flag))? != 0 {
                    attr |= flag;
                }
            }
            let row = Dialect::Nfs4.decode(subject.subject(), action, mask, attr.into())?;
            let row = Entry::compile(Dialect::Nfs4, dir, &row, subject)?;
            if (row.action, row.mask, row.flags) != (action, mask, attr.into()) {
                return Err("unsupported NFSv4 entry flags".into());
            }
            rows.push(row);
        }
    }
    Ok(rows)
}
/// The list, if it says more than the mode.
fn list(file: &File) -> Result<Option<Owned>> {
    let Some(native) = open(file)? else {
        return Ok(None);
    };
    let mut trivial = 0;
    // SAFETY: the owned native ACL lives through the query.
    checked(unsafe { acl_is_trivial_np(native.0, &mut trivial) })?;
    Ok((trivial == 0).then_some(native))
}
pub fn nontrivial(file: &File) -> Result<bool> {
    Ok(list(file)?.is_some())
}
pub fn snapshot(file: &File) -> Result<Option<Acl>> {
    let native = list(file)?;
    native
        .map(|native| Ok(Acl(read(&native, false)?)))
        .transpose()
}
pub fn clear(file: &File) -> Result<()> {
    let live = open(file)?.ok_or("missing NFSv4 candidate ACL")?;
    // SAFETY: acl_strip_np returns a new allocation. Both ACLs remain
    // owned throughout installation on the private candidate.
    unsafe {
        let stripped = Owned::new(acl_strip_np(live.0, 0))?;
        checked(acl_set_fd_np(file.as_raw_fd(), stripped.0, NFS4_TYPE))?;
    }
    Ok(())
}
/// Leave only a mode, and that only for the owner. What a rule denied could be
/// open as soon as it is gone, so the others wait for the mode that follows.
pub fn close(file: &File, dir: bool) -> Result<()> {
    let live = open(file)?.ok_or("NFSv4 ACL unavailable")?;
    let mut rows = read(&live, dir)?;
    rows.retain(|row| row.action == Action::Deny || row.principal == Principal::Owner);
    Acl(rows).write(file, dir)?;
    clear(file)
}
pub fn capture(obj: &Object, a: &SystemAccounts) -> Result<Option<Permissions>> {
    let dir = obj.meta.is_dir();
    let Some(f) = obj.visible()? else {
        return Ok(None);
    };
    let Some(native) = list(f)? else {
        return Ok(None);
    };
    let rows = read(&native, dir)?;
    let (events, access): (Vec<_>, Vec<_>) = rows.into_iter().partition(|row| row.action.event());
    let rules = |rows: Vec<Row>| -> Result<Rules> {
        Ok(Rules {
            rows: rows
                .iter()
                .map(|row| render(row, a))
                .collect::<Result<_>>()?,
            ..Rules::default()
        })
    };
    let policy = Permissions {
        special: obj.meta.mode & 0o7000,
        access: Some(rules(access)?),
        audit: (!events.is_empty()).then(|| rules(events)).transpose()?,
        ..Permissions::default()
    };
    policy.validate(if dir { Kind::Dir } else { Kind::File })?;
    Ok(Some(policy))
}
fn principal(row: &Rule, accounts: &SystemAccounts) -> Result<Principal> {
    Ok(match &row.subject {
        Subject::Special(Special::Owner) => Principal::Owner,
        Subject::Special(Special::Group) => Principal::Group,
        Subject::Special(Special::Everyone) => Principal::Everyone,
        Subject::User(id) => Principal::User(resolve(accounts, Role::Owner, id)?),
        Subject::Group(id) => Principal::NamedGroup(resolve(accounts, Role::Group, id)?),
        _ => return Err("unsupported NFSv4 principal".into()),
    })
}
pub fn plan(
    obj: &Object,
    v: &Permissions,
    accounts: &SystemAccounts,
    live: u32,
) -> Result<Vec<Effect>> {
    let controlled = |rules: &Rules| !rules.controls.is_empty();
    if v.classes.is_some() || v.access.iter().chain(&v.audit).any(controlled) {
        return Err("incompatible NFSv4 fallback or controls".into());
    }
    let dir = obj.meta.is_dir();
    let native = open(obj.view()?)?.ok_or("NFSv4 ACL unavailable")?;
    let before = read(&native, dir)?;
    let mut after = before.clone();
    for (rules, audit) in [(&v.access, false), (&v.audit, true)] {
        let Some(rules) = rules else {
            continue;
        };
        replace(
            &mut after,
            audit,
            Dialect::Nfs4.compile_rows(dir, &rules.rows, |row| principal(row, accounts))?,
        )?;
    }
    let mode = v.managed_mode(live);
    // Not chmod before the list, as ZFS starts a new list for every new mode.
    let special = (mode != live & 0o7777).then_some(Effect::Special(mode & 0o7000));
    let mut ops = Vec::from_iter(special);
    ops.extend(Change::new(Acl(before), Acl(after), dir).map(Effect::Rules));
    Ok(ops)
}
/// Set only these mode bits and keep the list, which ZFS throws away on chmod.
pub fn set_special(f: &File, bits: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mode = || -> Result<u32> { Ok(f.metadata()?.mode() & 0o7777) };
    let current = mode()?;
    if current & 0o7000 == bits {
        return Ok(());
    }
    let dir = f.metadata()?.is_dir();
    let native = open(f)?.ok_or("NFSv4 ACL unavailable")?;
    let acl = Acl(read(&native, dir)?);
    // Without the list some could get more access, so leave none for a moment.
    crate::native::change_mode(f, bits)?;
    if let Err(err) = acl.write(f, dir) {
        // Its owner has to be able to repair it.
        let owner = crate::native::change_mode(f, current & 0o700);
        return crate::execution::finish(Err(err), owner);
    }
    if mode()? & 0o7000 != bits || acl.again(f, dir)? != acl {
        return Err("special bit or access list verification failed".into());
    }
    Ok(())
}
#[derive(PartialEq, Eq)]
pub struct Acl(Vec<Row>);
impl Acl {
    pub fn again(&self, file: &File, dir: bool) -> Result<Self> {
        let live = open(file)?.ok_or("NFSv4 ACL unavailable")?;
        Ok(Self(read(&live, dir)?))
    }
    pub fn write(&self, file: &File, _: bool) -> Result<()> {
        // SAFETY: libc owns the ACL storage. No entry pointer is retained
        // across acl_create_entry. Qualifiers are copied synchronously.
        unsafe {
            let mut acl = Owned::new(acl_init(self.0.len().try_into()?))?;
            for row in &self.0 {
                let (action, mask, flags) = (row.action, row.mask, row.flags);
                let mut entry = std::ptr::null_mut();
                checked(acl_create_entry(&mut acl.0, &mut entry))?;
                let (tag, id) = match row.principal {
                    Principal::Owner => (1, None),
                    Principal::Group => (4, None),
                    Principal::Everyone => (64, None),
                    Principal::User(id) => (2, Some(id)),
                    Principal::NamedGroup(id) => (8, Some(id)),
                };
                checked(acl_set_tag_type(entry, tag))?;
                if let Some(id) = id {
                    checked(acl_set_qualifier(entry, &id))?;
                }
                checked(acl_set_entry_type_np(
                    entry,
                    ACTIONS
                        .iter()
                        .find(|r| r.0 == action)
                        .ok_or("invalid action")?
                        .1,
                ))?;
                let mut perm = std::ptr::null_mut();
                let mut attrs = std::ptr::null_mut();
                checked(acl_get_permset(entry, &mut perm))?;
                checked(acl_clear_perms(perm))?;
                for bit in (0..16).map(|i| 1u32 << i).filter(|b| mask & b != 0) {
                    checked(acl_add_perm(perm, bit))?;
                }
                checked(acl_set_permset(entry, perm))?;
                checked(acl_get_flagset_np(entry, &mut attrs))?;
                for flag in FLAGS {
                    if flags & u32::from(flag) != 0 {
                        checked(acl_add_flag_np(attrs, flag))?;
                    }
                }
                checked(acl_set_flagset_np(entry, attrs))?;
            }
            checked(acl_set_fd_np(file.as_raw_fd(), acl.0, NFS4_TYPE))?;
        }
        Ok(())
    }
}
