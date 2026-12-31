//! Record everything about one object that this system can show.
#![forbid(unsafe_code)]
use crate::{
    Result,
    accounts::SystemAccounts,
    attributes::Space,
    entry::{Entry, Kind},
    fields::Fields,
    identity::{Class, Identity, Role},
    inspection::Notice,
    native::Object,
    permissions::{ACCESS, DEFAULT, decode_acl},
    policy::Permissions,
    security::Label,
    snapshot::Entries,
    time::Time,
};
use std::path::Path;

pub fn capture(
    obj: &Object,
    p: &Path,
    a: &SystemAccounts,
    history: &Entries,
    fields: Fields,
    notices: &mut Vec<Notice>,
) -> Result<Entry> {
    let m = &obj.meta;
    let mut e = Entry::new(p, Kind::from_mode(m.mode)?)?;
    // Windows has no such numbers. Its owner goes into `windows_owner`.
    let numbered = cfg!(unix);
    if numbered && fields.records(Role::Owner, m.is_file(), m.mode) {
        Class::User.check_observation(m.uid)?;
        e.owner = Some(Identity::observed(m.uid, a.user_name_checked(m.uid)?)?);
    }
    if numbered && fields.records(Role::Group, m.is_file(), m.mode) {
        Class::Group.check_observation(m.gid)?;
        e.group = Some(Identity::observed(m.gid, a.group_name_checked(m.gid)?)?);
    }
    if numbered && (!m.is_symlink() || cfg!(any(target_os = "freebsd", target_os = "macos"))) {
        e.permissions = Some(Permissions::from_mode(m.mode));
    }
    if fields.contains(Fields::TIME) {
        let time = Time::new(m.modified);
        e.time = Some(time).filter(|time| time.has_date());
        if e.time.is_none() {
            notices.push(Notice::Undated(time));
        }
    }
    if !e.kind.regular() && cfg!(not(target_os = "linux")) {
        return Ok(e);
    }
    // Access lists need several reads, so skip them unless they are kept.
    if fields.contains(Fields::PERMS) && e.kind.detailed() {
        *e.sides_mut().0 = match permissions(obj, a) {
            #[cfg(windows)]
            Err(err) if err.is::<crate::rules::Odd>() => {
                notices.push(Notice::Rules("access list", err.to_string()));
                e.unknown.set(Fields::WINDOWS_PERMS, true);
                None
            }
            result => Some(result?),
        };
        // An NFS server need not show its rules for the log, so keep those that are
        // recorded.
        #[cfg(target_os = "linux")]
        if let Some(policy) = &mut e.permissions
            && fields.contains(Fields::LOG)
            && policy.access.is_some()
            && policy.audit.is_none()
            && history.kind(p) == Some(e.kind)
            && !crate::rules::direct(policy, obj)?.1
        {
            policy.audit = history.load(p)?.permissions.and_then(|v| v.audit);
        }
        #[cfg(windows)]
        if let Some(policy) = &mut e.windows
            && fields.contains(Fields::LOG)
        {
            let why = match crate::rules::audit(obj, a) {
                Ok(Some(rules)) => {
                    policy.audit = (rules != Default::default()).then_some(rules);
                    None
                }
                Ok(None) => Some(Notice::Unreadable("audit rules")),
                Err(err) if err.is::<crate::rules::Odd>() => {
                    Some(Notice::Rules("audit rules", err.to_string()))
                }
                Err(err) => return Err(err),
            };
            // Keep what cannot be seen now, and only then say so. Rules that are there
            // but cannot be saved are always worth a word.
            if let Some(why) = why {
                if history.kind(p) == Some(e.kind) {
                    policy.audit = history.load(p)?.windows.and_then(|v| v.audit);
                }
                if policy.audit.is_some() || matches!(why, Notice::Rules(..)) {
                    notices.push(why);
                }
            }
        }
    }
    #[cfg(windows)]
    if fields.contains(Fields::WINDOWS_OWNER) {
        let sid = crate::rules::owner(obj.view()?)?;
        e.windows_owner = Some(crate::rules::identity(sid, a)?.0);
    }
    if e.kind.regular() && fields.intersects(Fields::all_flags()) {
        let flags = readable(notices, "flags", crate::flags::capture(obj))?;
        e.unknown.set(Fields::FLAGS, flags.is_none());
        e.flags = flags.unwrap_or_default();
    }
    let spaces = Space::ALL
        .into_iter()
        .filter(|s| fields.contains(s.field()));
    let spaces = Vec::from_iter(spaces.filter(|s| s.fits(e.kind)));
    let Some(f) = obj.visible()? else {
        for space in spaces.iter().filter(|s| crate::xattrs::supported(**s)) {
            notices.push(Notice::Incomplete(space.key()));
            e.unknown.set(space.field(), true);
        }
        for label in Label::ALL {
            if crate::security::supported(label) && fields.contains(label.field()) {
                notices.push(Notice::Unreadable(label.key()));
                e.unknown.set(label.field(), true);
            }
        }
        return Ok(e);
    };
    crate::native::capture(f, a, fields, &mut e, notices)?;
    if !spaces.is_empty() {
        let found =
            crate::xattrs::capture(f, p, history, e.kind, &spaces, &mut e.unknown, notices)?;
        e.xattrs = found;
        e.xattrs.keep(|space, _| spaces.contains(&space));
    }
    e.unknown = fields.missing(&e).and(e.unknown);
    Ok(e)
}
fn permissions(obj: &Object, a: &SystemAccounts) -> Result<Permissions> {
    if let Some(policy) = crate::rules::capture(obj, a)? {
        return Ok(policy);
    }
    let mut policy = Permissions::from_mode(obj.meta.mode);
    if let Some(raw) = obj.acl(ACCESS)? {
        policy.classes = Some(decode_acl(&raw, Some(a))?);
    }
    if obj.meta.is_dir()
        && let Some(raw) = obj.acl(DEFAULT)?
    {
        policy.default = Some(decode_acl(&raw, Some(a))?.into());
    }
    Ok(policy)
}
/// Without permission to read a value, say so and leave it out.
pub fn readable<T>(
    notices: &mut Vec<Notice>,
    what: &'static str,
    result: Result<T>,
) -> Result<Option<T>> {
    match result {
        Err(err) if crate::report::denied(err.as_ref()) => {
            notices.push(Notice::Unreadable(what));
            Ok(None)
        }
        result => result.map(Some),
    }
}
