#![forbid(unsafe_code)]
//! Merge management intent before planning any changes on a multiply linked inode.
use crate::{
    Result,
    accounts::SystemAccounts,
    entry::Entry,
    fields::Fields,
    identity::{Identity, Role, resolve},
};

/// Whether both sides record a value and the values disagree.
pub fn differ<T: PartialEq>(left: &Option<T>, right: &Option<T>) -> bool {
    matches!((left, right), (Some(a), Some(b)) if a != b)
}
pub fn merge(state: &mut Entry, other: &Entry, a: &SystemAccounts, permissive: bool) -> Result<()> {
    if state.kind != other.kind {
        return Err("incompatible type requirements".into());
    }
    for role in Role::ALL {
        let mine = state.identity_mut(role);
        let theirs = other.identity(role);
        if let (Some(left), Some(right)) = (&*mine, theirs)
            && left != right
            && resolve(a, role, left)? != resolve(a, role, right)?
        {
            return Err(format!("incompatible {} requirements", role.key()).into());
        }
        if mine.is_none() {
            mine.clone_from(theirs);
        }
    }
    match (&state.permissions, &other.permissions) {
        (Some(left), Some(right)) if left != right => {
            state.permissions = Some(crate::permission_plan::merge_intent(
                left, right, state.kind, permissive, a,
            )?);
        }
        (None, theirs) => state.permissions.clone_from(theirs),
        _ => (),
    }
    // Unix keeps these for Windows and only converts them if it has none of its own.
    if let (Some(left), Some(right)) = (&state.windows, &other.windows) {
        let used = cfg!(windows) || state.permissions.is_none();
        let same = left.same_accounts(right);
        #[cfg(windows)]
        let same =
            same || crate::rules::equal(left, right, state.kind == crate::entry::Kind::Dir, a)?;
        if used && !same {
            return Err("incompatible access requirements".into());
        }
    } else if state.windows.is_none() {
        state.windows.clone_from(&other.windows);
    }
    // An account can have got another name since then.
    let mine = state.windows_owner.as_ref().map(Identity::key);
    if cfg!(windows) && differ(&mine, &other.windows_owner.as_ref().map(Identity::key)) {
        return Err("incompatible owner requirements".into());
    }
    if state.windows_owner.is_none() {
        state.windows_owner.clone_from(&other.windows_owner);
    }
    if differ(&state.time, &other.time) {
        return Err("incompatible time requirements".into());
    }
    state.time = state.time.or(other.time);
    state.flags.merge(other.flags)?;
    state.security.merge(&other.security)?;
    state.xattrs = state.xattrs.merge(&other.xattrs)?;
    let unknown = state.unknown.or(other.unknown);
    state.unknown = Fields::ALL.missing(state).and(unknown);
    Ok(())
}
pub struct HardLinks<'a> {
    pub first: &'a std::path::Path,
    pub seen: u64,
    pub others: Vec<(&'a std::path::Path, crate::file_id::PathIds)>,
    pub links: u64,
    pub conflict: Option<String>,
}

#[test]
fn unknown_rules_stay_unknown_unless_another_name_has_them() -> Result<()> {
    use crate::perms_json::sample::windows;
    let entry = || Entry::new(std::path::Path::new("a"), crate::entry::Kind::File);
    let accounts = SystemAccounts::default();
    for known in [false, true] {
        let (mut state, mut other) = (entry()?, entry()?);
        other.unknown = Fields::WINDOWS_PERMS;
        if known {
            state.windows = Some(windows(serde_json::json!("inherit")));
        }
        merge(&mut state, &other, &accounts, false)?;
        assert_eq!(state.unknown.contains(Fields::WINDOWS_PERMS), !known);
    }
    Ok(())
}
