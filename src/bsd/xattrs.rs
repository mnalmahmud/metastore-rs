//! BSD extattr and Darwin xattr names never share a native prefix.
use crate::{
    Result,
    attributes::{Attributes, Namespace, Space},
    batch::{self, AttributeChange, Store},
    change::Change,
    inspection::Notice,
    report::{denied, unsupported},
};
use std::{collections::BTreeMap, fs::File, io};
fn reserved(key: &[u8]) -> bool {
    matches!(
        key,
        b"posix1e.acl_access" | b"posix1e.acl_default" | b"nfs4.acl"
    ) || key.starts_with(b"mac.")
        || key.starts_with(b"mac_")
}
#[cfg(target_os = "macos")]
const SPACES: &[Space] = &[Space::User, Space::Apple];
#[cfg(target_os = "freebsd")]
const SPACES: &[Space] = &[Space::User, Space::System];
#[cfg(any(target_os = "openbsd", target_os = "dragonfly"))]
const SPACES: &[Space] = &[];
pub fn supported(space: Space) -> bool {
    SPACES.contains(&space)
}
/// Whether a recorded attribute that this inspection missed stays recorded.
pub fn preserve(space: Space, key: &[u8], limited: bool) -> bool {
    limited && allowed(space, key)
}
fn allowed(ns: Space, k: &[u8]) -> bool {
    if cfg!(target_os = "macos") {
        match k {
            b"com.apple.FinderInfo" | b"com.apple.metadata:_kMDItemUserTags" => ns == Space::Apple,
            b"com.apple.system.Security"
            | b"com.apple.ResourceFork"
            | b"com.apple.provenance"
            | b"com.apple.macl"
            | b"com.apple.quarantine"
            // The address of a download is private, but snapshots are often published.
            | b"com.apple.metadata:kMDItemWhereFroms"
            // Changes whenever somebody opens the file.
            | b"com.apple.lastuseddate#PS"
            | b"com.apple.rootless"
            | b"com.apple.decmpfs" => false,
            _ => ns == Space::User,
        }
    } else {
        ns == Space::User || !reserved(k)
    }
}
#[cfg(target_os = "macos")]
mod sys {
    use super::Space;
    use rustix::{
        buffer::spare_capacity,
        fs::{self, XattrFlags},
        io::Errno,
    };
    use std::{fs::File, io};
    pub fn list(f: &File, _: Space) -> io::Result<Vec<Vec<u8>>> {
        let mut names = Vec::with_capacity(fs::flistxattr_query(f)?);
        if names.capacity() != 0 {
            fs::flistxattr(f, spare_capacity(&mut names))?;
        }
        let names = names.split(|&c| c == 0).filter(|name| !name.is_empty());
        Ok(names.map(<[u8]>::to_vec).collect())
    }
    pub fn get(f: &File, _: Space, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let size = match fs::fgetxattr_query(f, key) {
            Err(Errno::NOATTR) => return Ok(None),
            size => size?,
        };
        let mut value = Vec::with_capacity(size);
        // No room would ask for the size again.
        if size != 0 {
            fs::fgetxattr(f, key, spare_capacity(&mut value))?;
        }
        Ok(Some(value))
    }
    pub fn put(f: &File, _: Space, key: &[u8], value: Option<&[u8]>) -> io::Result<()> {
        Ok(match value {
            Some(value) => fs::fsetxattr(f, key, value, XattrFlags::empty()),
            None => fs::fremovexattr(f, key),
        }?)
    }
}
// The crate `xattr` returns no error if only root may see the system attributes,
// so they would count as missing. rustix has none of these calls.
#[cfg(target_os = "freebsd")]
mod sys {
    use super::Space;
    use std::{ffi::CString, fs::File, io, os::fd::AsRawFd};
    fn space(ns: Space) -> i32 {
        if ns == Space::User {
            libc::EXTATTR_NAMESPACE_USER
        } else {
            libc::EXTATTR_NAMESPACE_SYSTEM
        }
    }
    fn failure() -> io::Error {
        let err = io::Error::last_os_error();
        // An O_PATH descriptor reads no attributes. It is only used for a file
        // that cannot be read.
        if err.raw_os_error() == Some(libc::EBADF) {
            return io::ErrorKind::PermissionDenied.into();
        }
        err
    }
    fn fetch(mut call: impl FnMut(*mut libc::c_void, usize) -> isize) -> io::Result<Vec<u8>> {
        let size = usize::try_from(call(std::ptr::null_mut(), 0)).map_err(|_| failure())?;
        // One more byte shows whether the value has grown.
        let mut data = vec![0; size + 1];
        let read = call(data.as_mut_ptr().cast(), data.len());
        if usize::try_from(read).map_err(|_| failure())? != size {
            return Err(io::Error::other("attribute changed during read"));
        }
        data.truncate(size);
        Ok(data)
    }
    pub fn list(f: &File, ns: Space) -> io::Result<Vec<Vec<u8>>> {
        // SAFETY: fetch supplies either a null size probe or a writable buffer.
        let bytes = fetch(|ptr, size| unsafe {
            libc::extattr_list_fd(f.as_raw_fd(), space(ns), ptr, size)
        })?;
        let mut keys = vec![];
        let mut rest = bytes.as_slice();
        while let Some((&len, names)) = rest.split_first() {
            let split = names.split_at_checked(len.into());
            let (key, next) = split.ok_or_else(|| io::Error::other("short extattr name"))?;
            keys.push(key.to_owned());
            rest = next;
        }
        Ok(keys)
    }
    pub fn get(f: &File, ns: Space, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let key = CString::new(key)?;
        // SAFETY: key and descriptor outlive both calls, fetch owns the buffer.
        match fetch(|ptr, size| unsafe {
            libc::extattr_get_fd(f.as_raw_fd(), space(ns), key.as_ptr(), ptr, size)
        }) {
            Err(e) if e.raw_os_error() == Some(libc::ENOATTR) => Ok(None),
            value => value.map(Some),
        }
    }
    pub fn put(f: &File, ns: Space, key: &[u8], value: Option<&[u8]>) -> io::Result<()> {
        let key = CString::new(key)?;
        let (fd, ns) = (f.as_raw_fd(), space(ns));
        // SAFETY: value and name are live for this synchronous syscall.
        let n = unsafe {
            match value {
                Some(v) => {
                    libc::extattr_set_fd(fd, ns, key.as_ptr(), v.as_ptr().cast(), v.len()) as isize
                }
                None => libc::extattr_delete_fd(fd, ns, key.as_ptr()) as isize,
            }
        };
        (n >= 0).ok_or_else(io::Error::last_os_error)
    }
}
#[cfg(any(target_os = "openbsd", target_os = "dragonfly"))]
mod sys {
    use super::*;
    pub fn list(_: &File, _: Space) -> io::Result<Vec<Vec<u8>>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn get(_: &File, _: Space, _: &[u8]) -> io::Result<Option<Vec<u8>>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn put(_: &File, _: Space, _: &[u8], _: Option<&[u8]>) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
fn observe(f: &File, ns: Space) -> io::Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut values = BTreeMap::new();
    for k in sys::list(f, ns)? {
        if allowed(ns, &k) {
            let v =
                sys::get(f, ns, &k)?.ok_or_else(|| io::Error::other("attribute disappeared"))?;
            if values.insert(k, v).is_some() {
                return Err(io::Error::other("duplicate attribute"));
            }
        }
    }
    Ok(values)
}
pub fn capture(
    f: &File,
    _: &std::path::Path,
    _: &crate::snapshot::Entries,
    _: crate::entry::Kind,
    spaces: &[Space],
    unknown: &mut crate::fields::Fields,
    notices: &mut Vec<Notice>,
) -> Result<Attributes> {
    let mut out = Attributes::default();
    for &space in SPACES.iter().filter(|space| spaces.contains(space)) {
        match observe(f, space) {
            Ok(values) => out.insert(space, Namespace::complete(values)?),
            Err(e) if denied(&e) => {
                notices.push(Notice::Incomplete(space.key()));
                unknown.set(space.field(), true);
            }
            Err(e) if unsupported(&e) => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}
/// One namespace of an open object.
struct Target<'a>(&'a File, Space);
impl Store for Target<'_> {
    fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        sys::get(self.0, self.1, key)
    }
    fn put(&self, key: &[u8], value: Option<&[u8]>, _: bool) -> io::Result<()> {
        sys::put(self.0, self.1, key, value)
    }
}
#[derive(PartialEq, Eq)]
pub struct Batch(Space, batch::Batch);
impl Batch {
    pub fn apply(&self, f: &File) -> Result<()> {
        self.1.apply(&Target(f, self.0))
    }
}
/// Every change with the full name of its attribute.
pub fn changes(Batch(space, batch): &Batch) -> impl Iterator<Item = (String, &AttributeChange)> {
    let named = |c: &AttributeChange| crate::snapshot::encode(&space.full(&c.key));
    batch.changes().map(move |c| (named(c), c))
}
/// Plan every namespace on its own, so one that is hidden or unsupported
/// leaves the others in place.
pub fn plan(f: &File, x: &Attributes) -> Vec<Result<Vec<Change>>> {
    SPACES
        .iter()
        .filter_map(|&space| Some(plan_namespace(f, space, x.get(space)?)))
        .collect()
}
fn plan_namespace(f: &File, ns: Space, values: &Namespace) -> Result<Vec<Change>> {
    let live = match observe(f, ns) {
        Err(e) if unsupported(&e) && values.is_empty() => BTreeMap::new(),
        Err(e) if unsupported(&e) => {
            return Err(crate::report::Unsupported(format!("{} attributes", ns.key())).into());
        }
        result => result?,
    };
    if !values.iter().all(|(name, _)| allowed(ns, name.as_bytes())) {
        return Err("reserved or ambiguous attribute".into());
    }
    let batch = batch::Batch::between(live, values, |name| Some(name.to_vec()));
    Ok(Vec::from_iter(batch.map(|b| Change::Attr(Batch(ns, b)))))
}
#[cfg(target_os = "freebsd")]
#[test]
fn mac_storage_is_never_a_generic_system_attribute() {
    for name in [b"mac_biba".as_slice(), b"mac_mls", b"mac_lomac"] {
        assert!(!allowed(Space::System, name));
        assert!(allowed(Space::User, name));
    }
}
