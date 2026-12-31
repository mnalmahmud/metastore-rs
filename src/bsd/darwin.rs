//! Darwin extended ACLs use UUID qualifiers independent of mode fallback.
//! Keep UUIDs neutral, including those with no local account mapping.
use super::sys::{Owned, Ptr, checked};
use crate::{
    Result,
    accounts::SystemAccounts,
    effect::Effect,
    identity::Uuid,
    native::Object,
    ordered::{Action, Change, Dialect, Entry},
    policy::{Controls, Permissions, Rule, Rules, Subject},
};
use std::{
    ffi::{CStr, c_void},
    fs::File,
    io,
    os::fd::AsRawFd,
    ptr::null_mut,
};
const EXTENDED: i32 = 0x100;
const PROTECTED: u32 = 1 << 17;
const ENTRY_FLAGS: [u32; 5] = [16, 32, 64, 128, 256];
unsafe extern "C" {
    // <membership.h> uses uuid_t (16 bytes) and 32-bit uid_t/id_t.
    fn acl_get_fd_np(fd: i32, ty: i32) -> Ptr;
    fn acl_get_link_np(path: *const std::ffi::c_char, ty: i32) -> Ptr;
    fn acl_set_fd_np(fd: i32, acl: Ptr, ty: i32) -> i32;
    fn acl_init(count: i32) -> Ptr;
    fn acl_get_entry(acl: Ptr, id: i32, entry: *mut Ptr) -> i32;
    fn acl_create_entry(acl: *mut Ptr, entry: *mut Ptr) -> i32;
    fn acl_get_tag_type(entry: Ptr, tag: *mut u32) -> i32;
    fn acl_set_tag_type(entry: Ptr, tag: u32) -> i32;
    fn acl_get_qualifier(entry: Ptr) -> Ptr;
    fn acl_set_qualifier(entry: Ptr, id: *const c_void) -> i32;
    fn acl_get_permset_mask_np(entry: Ptr, bits: *mut u64) -> i32;
    fn acl_set_permset_mask_np(entry: Ptr, bits: u64) -> i32;
    fn acl_get_flagset_np(obj: Ptr, set: *mut Ptr) -> i32;
    fn acl_get_flag_np(set: Ptr, flag: u32) -> i32;
    fn acl_add_flag_np(set: Ptr, flag: u32) -> i32;
    fn acl_set_flagset_np(obj: Ptr, set: Ptr) -> i32;
}
fn uuid(row: &Rule) -> Result<[u8; 16]> {
    match row.subject {
        Subject::Uuid(uuid) => Ok(uuid.0.to_be_bytes()),
        _ => Err("Darwin rules need a UUID".into()),
    }
}
/// Whether this object can hold the recorded access and audit rules as they are.
pub fn direct(v: &Permissions, obj: &Object) -> Result<(bool, bool)> {
    // Disks such as FAT have no access lists.
    // SAFETY: the descriptor is borrowed for the call.
    let lists =
        unsafe { libc::fpathconf(obj.handle.as_raw_fd(), libc::_PC_EXTENDED_SECURITY_NP) } != 0;
    Ok((lists && v.by_uuid(), false))
}
/// Rules stand beside the mode here.
pub fn capture(obj: &Object, _: &SystemAccounts) -> Result<Option<Permissions>> {
    Ok(Some(Permissions {
        access: obj.rules()?,
        ..Permissions::from_mode(obj.meta.mode)
    }))
}
pub fn snapshot(f: &File) -> Result<Option<Acl>> {
    let acl = Acl::observe(f, false)?;
    Ok((acl != Acl::default()).then_some(acl))
}
pub fn clear(f: &File) -> Result<()> {
    Acl::default().write(f, false)
}
pub fn read(f: &File, dir: bool) -> Result<Option<Rules>> {
    // SAFETY: the file handle remains live during the call.
    decode(
        Owned::new(unsafe { acl_get_fd_np(f.as_raw_fd(), EXTENDED) }),
        dir,
    )
}
/// Read the list of a file that cannot be opened. Links are not followed.
pub fn read_path(path: &CStr, dir: bool) -> Result<Option<Rules>> {
    // SAFETY: the path remains live during the call.
    decode(
        Owned::new(unsafe { acl_get_link_np(path.as_ptr(), EXTENDED) }),
        dir,
    )
}
fn decode(acl: io::Result<Owned>, dir: bool) -> Result<Option<Rules>> {
    let mut rules = Rules::default();
    // SAFETY: the owned ACL guards all borrowed entry pointers, and the
    // allocated qualifier is a guid_t.
    unsafe {
        let owner = match acl {
            Ok(o) => o,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOENT | libc::ENOATTR | libc::ENOTSUP)
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let mut flags = null_mut();
        checked(acl_get_flagset_np(owner.0, &mut flags))?;
        let protected = checked(acl_get_flag_np(flags, PROTECTED))? != 0;
        let mut entry = null_mut();
        let mut next = 0;
        loop {
            if acl_get_entry(owner.0, next, &mut entry) != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINVAL) {
                    return Err(err.into());
                }
                break;
            }
            next = -1;
            let mut tag = 0;
            checked(acl_get_tag_type(entry, &mut tag))?;
            let action = match tag {
                1 => Action::Allow,
                2 => Action::Deny,
                _ => return Err("unknown Darwin action".into()),
            };
            let id = Owned::new(acl_get_qualifier(entry))?;
            let bytes = id.0.cast::<[u8; 16]>().read_unaligned();
            let subject = Subject::Uuid(Uuid(u128::from_be_bytes(bytes)));
            let mut mask = 0u64;
            checked(acl_get_permset_mask_np(entry, &mut mask))?;
            checked(acl_get_flagset_np(entry, &mut flags))?;
            let mut bits = 0;
            for flag in ENTRY_FLAGS {
                if checked(acl_get_flag_np(flags, flag))? != 0 {
                    bits |= flag;
                }
            }
            let row = Dialect::Darwin.decode(subject, action, mask.try_into()?, bits)?;
            Dialect::Darwin.encode(dir, &row)?;
            rules.rows.push(row);
        }
        rules.controls.set(Controls::CLOSED, protected);
    }
    Ok((rules != Rules::default()).then_some(rules))
}
#[derive(PartialEq, Eq, Default)]
pub struct Acl {
    protected: bool,
    entries: Vec<Entry<[u8; 16]>>,
}
impl Acl {
    fn compile(rules: Option<&Rules>, dir: bool) -> Result<Self> {
        let Some(rules) = rules else {
            return Ok(Self::default());
        };
        let protected = !rules.controls.is_empty();
        if protected && rules.controls != Controls::CLOSED {
            return Err("unrepresentable Darwin inheritance controls".into());
        }
        Ok(Self {
            protected,
            entries: Dialect::Darwin.compile_rows(dir, &rules.rows, uuid)?,
        })
    }
    fn observe(f: &File, dir: bool) -> Result<Self> {
        Self::compile(read(f, dir)?.as_ref(), dir)
    }
    pub fn again(&self, f: &File, dir: bool) -> Result<Self> {
        Self::observe(f, dir)
    }
    pub fn write(&self, file: &File, _: bool) -> Result<()> {
        let entries = &self.entries;
        // SAFETY: entry allocation updates the owned pointer in place.
        // Each UUID is a 16-byte array copied before the call returns.
        unsafe {
            let mut acl = Owned::new(acl_init(entries.len().try_into()?))?;
            let mut set = null_mut();
            if self.protected {
                checked(acl_get_flagset_np(acl.0, &mut set))?;
                checked(acl_add_flag_np(set, PROTECTED))?;
                checked(acl_set_flagset_np(acl.0, set))?;
            }
            for row in entries {
                let mut entry = null_mut();
                checked(acl_create_entry(&mut acl.0, &mut entry))?;
                let (action, mask, flags) = (row.action, row.mask, row.flags);
                checked(acl_set_tag_type(
                    entry,
                    if action == Action::Deny { 2 } else { 1 },
                ))?;
                checked(acl_set_qualifier(entry, row.principal.as_ptr().cast()))?;
                checked(acl_set_permset_mask_np(entry, mask.into()))?;
                checked(acl_get_flagset_np(entry, &mut set))?;
                for bit in ENTRY_FLAGS {
                    if flags & bit != 0 {
                        checked(acl_add_flag_np(set, bit))?;
                    }
                }
                checked(acl_set_flagset_np(entry, set))?;
            }
            checked(acl_set_fd_np(file.as_raw_fd(), acl.0, EXTENDED))?;
        }
        Ok(())
    }
}
pub fn plan(obj: &Object, v: &Permissions, _: &SystemAccounts, live: u32) -> Result<Vec<Effect>> {
    if v.mask().is_some() || v.default.is_some() || v.audit.is_some() {
        return Err("unrepresentable Darwin ACL composition".into());
    }
    let mode = v.mode().ok_or("missing base mode")?;
    let dir = obj.meta.is_dir();
    let before = Acl::compile(obj.rules()?.as_ref(), dir)?;
    let after = Acl::compile(v.access.as_ref(), dir)?;
    let mut ops = Vec::from_iter(Change::new(before, after, dir).map(Effect::Rules));
    ops.extend((mode != live & 0o7777).then_some(Effect::Mode(mode)));
    Ok(ops)
}
