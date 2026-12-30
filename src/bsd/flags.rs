//! The file flags of the BSDs and macOS. The system and user forms stay
//! distinct, including on mixed snapshots.
use crate::{Result, native::Object};
use std::{fs::File, io, os::fd::AsRawFd};

pub const IMMUTABLE: u32 = (libc::SF_IMMUTABLE | libc::UF_IMMUTABLE) as u32;
pub const APPEND: u32 = (libc::SF_APPEND | libc::UF_APPEND) as u32;
/// Only Linux has projects and flags that a new file takes from its directory.
pub const PROJECT_INHERIT: u32 = 0;
pub const LAYOUT: u32 = 0;
/// Name, bit and whether only directories have it.
pub const FLAGS: &[(&str, u32, bool)] = &[
    ("nodump", libc::UF_NODUMP as u32, false),
    ("append", libc::SF_APPEND as u32, false),
    ("immutable", libc::SF_IMMUTABLE as u32, false),
    ("user_immutable", libc::UF_IMMUTABLE as u32, false),
    ("user_append", libc::UF_APPEND as u32, false),
    ("archived", libc::SF_ARCHIVED as u32, false),
    ("opaque", libc::UF_OPAQUE as u32, true),
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    ("user_nodelete", libc::UF_NOUNLINK as u32, false),
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    ("nodelete", libc::SF_NOUNLINK as u32, false),
    // XNU sys/stat.h defines SF_NOUNLINK outside the libc crate.
    #[cfg(target_os = "macos")]
    ("nodelete", 0x0010_0000, false),
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    ("hidden", libc::UF_HIDDEN as u32, false),
    #[cfg(target_os = "freebsd")]
    ("archive", libc::UF_ARCHIVE as u32, false),
    #[cfg(target_os = "freebsd")]
    ("readonly", libc::UF_READONLY as u32, false),
    #[cfg(target_os = "freebsd")]
    ("system", libc::UF_SYSTEM as u32, false),
];
pub fn projects(_: &File) -> Result<bool> {
    Ok(false)
}
pub fn read(f: &File) -> io::Result<Option<u32>> {
    Ok(Some(rustix::fs::fstat(f)?.st_flags))
}
pub fn write(f: &File, bits: u32) -> io::Result<()> {
    // SAFETY: this live file descriptor remains owned by the caller.
    match unsafe { libc::fchflags(f.as_raw_fd(), bits as _) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}
/// The flags of an object and which ones its filesystem has.
pub fn observe(obj: &Object) -> Result<Option<(u32, impl Fn(&str) -> bool + use<>)>> {
    Ok(Some((obj.flags()?, |_: &str| true)))
}
pub fn possible(_: &Object, _: u32, wanted: u32) -> Result<(u32, Vec<String>)> {
    Ok((wanted, vec![]))
}
