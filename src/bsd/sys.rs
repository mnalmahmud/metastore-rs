//! Native interfaces that need platform-specific ABI types.
use std::{fs::File, io};

pub fn pseudo(file: &File) -> io::Result<bool> {
    let name = rustix::fs::fstatfs(file)?.f_fstypename.map(|b| b as u8);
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
/// The mask for new files, if the system can tell without changing it.
#[cfg(target_os = "freebsd")]
pub fn umask() -> Option<u32> {
    // The last number is the process, and 0 is this one.
    let name = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_UMASK, 0];
    let mut mask = 0u16;
    let mut len = size_of_val(&mask);
    // SAFETY: both lengths are those of the live buffers, and nothing is set.
    let rc = unsafe {
        libc::sysctl(
            name.as_ptr(),
            name.len() as _,
            (&raw mut mask).cast(),
            &mut len,
            std::ptr::null(),
            0,
        )
    };
    (rc == 0 && len == size_of_val(&mask)).then_some(mask.into())
}
#[cfg(target_os = "macos")]
pub fn umask() -> Option<u32> {
    // Only macOS 27 and newer have it, so the program cannot link to it.
    // SAFETY: the name ends with a zero byte.
    let found = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"getumask".as_ptr()) };
    if found.is_null() {
        return None;
    }
    // SAFETY: sys/stat.h declares `mode_t getumask(void)`.
    let getumask: extern "C" fn() -> libc::mode_t = unsafe { std::mem::transmute(found) };
    Some(getumask().into())
}
#[cfg(not(any(target_os = "freebsd", target_os = "macos")))]
pub fn umask() -> Option<u32> {
    None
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
pub use super::freebsd_acl::{acl, set_acl};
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
