//! Native interfaces that need platform-specific ABI types.
use std::{fs::File, io, os::fd::AsRawFd};

pub fn pseudo(file: &File) -> io::Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: the buffer matches the target's syscall and is read only on success.
    let data = unsafe {
        let rc = libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr());
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        stat.assume_init()
    };
    let name = data.f_fstypename.map(|b| b as u8);
    Ok(matches!(
        name.split(|b| *b == 0).next().unwrap_or_default(),
        b"devfs"
            | b"procfs"
            | b"fdesc"
            | b"fdescfs"
            | b"sysfs"
            | b"autofs"
            | b"linprocfs"
            | b"linsysfs"
    ))
}
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
mod owned {
    use std::io;
    pub type Ptr = *mut std::ffi::c_void;
    unsafe extern "C" {
        fn acl_free(ptr: Ptr) -> i32;
    }
    /// An access list or qualifier that the C library allocated.
    pub struct Owned(pub Ptr);
    impl Owned {
        pub fn new(p: Ptr) -> io::Result<Self> {
            if p.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(p))
            }
        }
    }
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: only returned, owned allocations enter this wrapper.
            unsafe {
                acl_free(self.0);
            }
        }
    }
    pub fn checked(rc: i32) -> io::Result<i32> {
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc)
        }
    }
}
#[cfg(target_os = "freebsd")]
pub use super::posix::{acl, set_acl};
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub use owned::*;
#[cfg(not(target_os = "freebsd"))]
pub fn set_acl(_: &File, _: &str, _: Option<&[u8]>) -> crate::Result<()> {
    Err("POSIX ACL not supported on this platform".into())
}
#[cfg(not(target_os = "freebsd"))]
pub fn acl(_file: &File, _key: &str) -> crate::Result<Option<Vec<u8>>> {
    Ok(None)
}
