//! Calls that every Unix system has. `native` passes them on.
#[allow(unsafe_code)]
mod accounts;
pub mod lent_access;
#[allow(unsafe_code)]
mod signals;
use crate::{Result, file_id::FileStat, rules, signals::Interrupts, time::Time};
pub use accounts::{group_id, group_name, user_id, user_name};
use rustix::{
    fs::{self, Access, AtFlags, FileType, FlockOperation, Mode, OFlags},
    io::Errno,
    process::geteuid,
};
pub use signals::Handlers;
use std::{
    fs::{File, Metadata},
    io,
    os::unix::fs::MetadataExt,
    path::Path,
};

pub fn identity(m: &Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}
pub fn open_directory(path: &Path) -> io::Result<File> {
    let flags = OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC;
    Ok(fs::open(path, flags, Mode::empty())?.into())
}
/// Make a new file that only its owner can use.
pub fn create_file(dir: &File, name: &Path) -> io::Result<File> {
    let flags = OFlags::EXCL | OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    Ok(fs::openat(dir, name, flags, Mode::RUSR | Mode::WUSR)?.into())
}
pub fn remove_file(dir: &File, name: &Path) -> io::Result<()> {
    Ok(fs::unlinkat(dir, name, AtFlags::empty())?)
}
/// Replace whatever has the new name in one step.
pub fn rename(dir: &File, from: &Path, to: &Path) -> io::Result<()> {
    Ok(fs::renameat(dir, from, dir, to)?)
}
pub fn create_directory(dir: &File, name: &Path) -> io::Result<()> {
    Ok(fs::mkdirat(dir, name, Mode::RWXU)?)
}
pub fn remove_directory(dir: &File, name: &Path) -> io::Result<()> {
    Ok(fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?)
}
/// Ask a shell, which starts with the mask of this process. Not every system can
/// tell it in another way.
#[cfg(any(not(target_os = "linux"), test))]
pub fn umask_of_shell() -> Result<u32> {
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", "umask"])
        // Variables can replace the command.
        .env_clear()
        .stdin(std::process::Stdio::null())
        .output()?;
    let mask = u32::from_str_radix(str::from_utf8(&out.stdout)?.trim_ascii(), 8)?;
    if !out.status.success() || mask > 0o777 {
        return Err("no umask from /bin/sh".into());
    }
    Ok(mask)
}
/// Make sure that a new name in a directory survives a crash.
pub fn sync_directory(dir: &File) -> io::Result<()> {
    dir.sync_all()
}
/// The access list of an ordinary new file, if its mode does not say it all.
pub fn new_rules() -> Option<rules::Acl> {
    None
}
/// Whether the lock was free. `File::try_lock` lacks DragonFly.
pub fn try_lock(file: &File) -> io::Result<bool> {
    match fs::flock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(Errno::INTR | Errno::WOULDBLOCK) => Ok(false),
        Err(err) => Err(err.into()),
    }
}
/// A name as `list` gives it.
pub fn listed(name: &[u8]) -> &std::ffi::OsStr {
    std::os::unix::ffi::OsStrExt::from_bytes(name)
}
/// Pass on each name and whether it can be a directory, until told to stop.
pub fn list(dir: &File, mut each: impl FnMut(&[u8], bool) -> Result<bool>) -> Result<()> {
    // Duplicate the already readable descriptor. Opening it again would
    // require read permission after temporary mode cleanup.
    let mut names = fs::Dir::new(dir.try_clone()?)?;
    names.rewind();
    for entry in names {
        Interrupts::check()?;
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        let directory = matches!(entry.file_type(), FileType::Directory | FileType::Unknown);
        if !matches!(name, b"." | b"..") && !each(name, directory)? {
            break;
        }
    }
    Ok(())
}
/// Whether this process can look up names in a directory. Being able to list
/// them is not enough.
pub fn enterable(dir: &File) -> io::Result<bool> {
    match fs::accessat(dir, ".", Access::EXEC_OK, AtFlags::EACCESS) {
        Ok(()) => Ok(true),
        Err(Errno::ACCESS | Errno::PERM) => Ok(false),
        Err(err) => Err(err.into()),
    }
}
/// Change this time and leave the time of the last access.
pub fn modified(time: Time) -> fs::Timestamps {
    fs::Timestamps {
        last_access: fs::Timespec {
            tv_sec: 0,
            tv_nsec: fs::UTIME_OMIT as _,
        },
        last_modification: fs::Timespec {
            tv_sec: time.seconds,
            tv_nsec: time.nanoseconds.into(),
        },
    }
}
/// Whether a path led through a symbolic link.
pub fn met_link(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::ELOOP)
}
pub fn chown(file: &File, user: u32, group: u32) -> io::Result<()> {
    std::os::unix::fs::fchown(file, Some(user), Some(group))
}
pub fn owned(m: &FileStat) -> bool {
    m.uid == geteuid().as_raw()
}
pub fn is_root() -> bool {
    geteuid().is_root()
}
/// Give a file that root made to the owner of its directory.
pub fn give_to_owner(file: &File, dir: &File) -> io::Result<()> {
    if is_root() {
        let m = dir.metadata()?;
        std::os::unix::fs::fchown(file, Some(m.uid()), Some(m.gid()))?;
    }
    Ok(())
}
