//! Access lists of FreeBSD.
pub mod nfs4;
use super::sys::{Owned, Ptr, checked};
use crate::{
    Result,
    permissions::{ACCESS, DEFAULT},
};
use std::{collections::BTreeMap, fs::File, io, os::fd::AsRawFd};

// Values of sys/acl.h. The opaque native layout is never serialized.
const ACCESS_TYPE: i32 = 2;
const DEFAULT_TYPE: i32 = 3;
const NFS4_TYPE: i32 = 4;
unsafe extern "C" {
    fn acl_get_fd_np(fd: i32, kind: i32) -> Ptr;
    fn acl_set_fd_np(fd: i32, acl: Ptr, kind: i32) -> i32;
    fn acl_delete_fd_np(fd: i32, kind: i32) -> i32;
    fn acl_get_entry(acl: Ptr, id: i32, entry: *mut Ptr) -> i32;
    fn acl_get_tag_type(entry: Ptr, tag: *mut u32) -> i32;
    fn acl_get_qualifier(entry: Ptr) -> Ptr;
    fn acl_get_permset(entry: Ptr, set: *mut Ptr) -> i32;
    fn acl_get_perm_np(set: Ptr, perm: u32) -> i32;
    fn acl_is_trivial_np(acl: Ptr, trivial: *mut i32) -> i32;
    fn acl_init(count: i32) -> Ptr;
    fn acl_create_entry(acl: *mut Ptr, entry: *mut Ptr) -> i32;
    fn acl_set_tag_type(entry: Ptr, tag: u32) -> i32;
    fn acl_set_qualifier(entry: Ptr, id: *const u32) -> i32;
    fn acl_clear_perms(set: Ptr) -> i32;
    fn acl_add_perm(set: Ptr, perm: u32) -> i32;
    fn acl_set_permset(entry: Ptr, set: Ptr) -> i32;
}
fn kind(key: &str) -> Result<i32> {
    match key {
        ACCESS => Ok(ACCESS_TYPE),
        DEFAULT => Ok(DEFAULT_TYPE),
        _ => Err("invalid ACL family".into()),
    }
}
fn get(file: &File, ty: i32) -> io::Result<Owned> {
    // SAFETY: the descriptor is borrowed for the call, result is owned.
    Owned::new(unsafe { acl_get_fd_np(file.as_raw_fd(), ty) })
}
/// An empty value stands for an NFSv4 list that says more than the mode. Only
/// `nfs4` can read it, but any file can go back to a mode.
pub fn acl(file: &File, key: &str) -> Result<Option<Vec<u8>>> {
    let native = match get(file, kind(key)?) {
        Ok(v) => v,
        Err(e) if e.raw_os_error() == Some(libc::ENOATTR) => return Ok(None),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
            let listed = key == ACCESS && nfs4::nontrivial(file)?;
            return Ok(listed.then(Vec::new));
        }
        Err(e) => return Err(e.into()),
    };
    let mut rows = BTreeMap::new();
    let mut entry = std::ptr::null_mut();
    let mut next = 0;
    // SAFETY: entry and permission pointers borrow native. The qualifier
    // is allocated by libc for a user/group tag and holds one native ID.
    unsafe {
        while checked(acl_get_entry(native.0, next, &mut entry))? != 0 {
            next = 1;
            let mut tag = 0;
            checked(acl_get_tag_type(entry, &mut tag))?;
            let id = if matches!(tag, 2 | 8) {
                let q = Owned::new(acl_get_qualifier(entry))?;
                q.0.cast::<u32>().read_unaligned()
            } else {
                u32::MAX
            };
            let mut set = std::ptr::null_mut();
            checked(acl_get_permset(entry, &mut set))?;
            let mut bits = 0u16;
            for bit in [1, 2, 4] {
                if checked(acl_get_perm_np(set, bit))? != 0 {
                    bits |= bit as u16;
                }
            }
            if rows.insert((u16::try_from(tag)?, id), bits).is_some() {
                return Err("duplicate ACL entry".into());
            }
        }
    }
    if rows.is_empty()
        || key == ACCESS
            && rows.len() == 3
            && [1, 4, 32]
                .iter()
                .all(|&tag| rows.contains_key(&(tag, u32::MAX)))
    {
        return Ok(None);
    }
    let mut raw = 2u32.to_le_bytes().to_vec();
    for ((tag, id), bits) in rows {
        raw.extend(tag.to_le_bytes());
        raw.extend(bits.to_le_bytes());
        raw.extend(id.to_le_bytes());
    }
    crate::permissions::decode_acl(&raw, None)?;
    Ok(Some(raw))
}
pub fn set_acl(f: &File, key: &str, value: Option<&[u8]>) -> Result<()> {
    let ty = kind(key)?;
    let mode;
    let raw = match value {
        Some(v) => v,
        None if key == DEFAULT => {
            // SAFETY: fd is borrowed and type is ACL_TYPE_DEFAULT.
            checked(unsafe { acl_delete_fd_np(f.as_raw_fd(), ty) })?;
            return Ok(());
        }
        None if nfs4::nontrivial(f)? => return nfs4::clear(f),
        None => {
            use std::os::unix::fs::MetadataExt;
            mode = crate::permissions::encode_acl(
                &crate::policy::Classes {
                    base: f.metadata()?.mode() & 0o777,
                    ..Default::default()
                },
                &Default::default(),
            )?;
            &mode
        }
    };
    crate::permissions::decode_acl(raw, None)?;
    let rows = raw[4..].as_chunks::<8>().0;
    // SAFETY: acl_create_entry can replace the owned pointer. All entry
    // pointers and permission sets expire before the next allocation.
    unsafe {
        let mut acl = Owned::new(acl_init(rows.len().try_into()?))?;
        for row in rows {
            let tag = u16::from_le_bytes(row[..2].try_into()?) as u32;
            let bits = u16::from_le_bytes(row[2..4].try_into()?) as u32;
            let id = u32::from_le_bytes(row[4..].try_into()?);
            let mut entry = std::ptr::null_mut();
            checked(acl_create_entry(&mut acl.0, &mut entry))?;
            checked(acl_set_tag_type(entry, tag))?;
            if matches!(tag, 2 | 8) {
                checked(acl_set_qualifier(entry, &id))?;
            }
            let mut set = std::ptr::null_mut();
            checked(acl_get_permset(entry, &mut set))?;
            checked(acl_clear_perms(set))?;
            for bit in [1, 2, 4] {
                if bits & bit != 0 {
                    checked(acl_add_perm(set, bit))?;
                }
            }
            checked(acl_set_permset(entry, set))?;
        }
        checked(acl_set_fd_np(f.as_raw_fd(), acl.0, ty))?;
    }
    Ok(())
}
