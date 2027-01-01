use crate::{
    Result,
    accounts::SystemAccounts,
    change::Change,
    entry::Entry,
    fields::Fields,
    file_id::{FileId, FileStat},
    inspection::Notice,
    permission_plan::DEFAULT,
    time::Time,
};
use rustix::{
    fs::{self, Mode, OFlags, ResolveFlags, XattrFlags},
    io::Errno,
};
use std::{
    fs::File,
    mem::MaybeUninit,
    os::unix::{ffi::OsStrExt, fs::MetadataExt, io::AsRawFd},
    path::{Path, PathBuf},
};

pub use crate::unix::*;
// The task name in procfs may contain arbitrary bytes. Decode only the
// numeric field we need, independently of all other status lines.
pub fn thread_number(field: &[u8], radix: u32) -> Result<u64> {
    let status = std::fs::read("/proc/thread-self/status")?;
    let raw = status
        .split(|&b| b == b'\n')
        .find_map(|line| line.strip_prefix(field))
        .ok_or("missing thread status field")?;
    Ok(u64::from_str_radix(
        std::str::from_utf8(raw.trim_ascii())?,
        radix,
    )?)
}

fn open(root: &File, p: &Path, flags: OFlags) -> std::io::Result<File> {
    let mut remaining = p.as_os_str().as_bytes();
    let mut directory = None;
    // Linux bounds the path supplied to a single syscall. Split only at
    // component boundaries and retain the same resolution flags throughout.
    while remaining.len() >= libc::PATH_MAX as usize {
        crate::signals::Interrupts::check()?;
        let end = remaining[..libc::PATH_MAX as usize]
            .iter()
            .rposition(|&b| b == b'/')
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENAMETOOLONG))?;
        let prefix = Path::new(std::ffi::OsStr::from_bytes(&remaining[..end]));
        directory = Some(open_segment(
            directory.as_ref().unwrap_or(root),
            prefix,
            OFlags::PATH | OFlags::DIRECTORY,
        )?);
        remaining = &remaining[end + 1..];
    }
    open_segment(
        directory.as_ref().unwrap_or(root),
        Path::new(std::ffi::OsStr::from_bytes(remaining)),
        flags,
    )
}
fn open_segment(root: &File, p: &Path, flags: OFlags) -> std::io::Result<File> {
    // This opens a link itself, which is then "not a directory". Without it, the
    // error names the link.
    let itself = match flags.contains(OFlags::DIRECTORY) {
        true => OFlags::empty(),
        false => OFlags::NOFOLLOW,
    };
    Ok(fs::openat2(
        root,
        p,
        flags | OFlags::CLOEXEC | itself,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .map_err(too_old)?
    .into())
}
/// Older kernels cannot open a path without following links. A container that
/// forbids it answers something else.
fn too_old(err: Errno) -> std::io::Error {
    match err {
        Errno::NOSYS => std::io::Error::other("this needs Linux 5.6 or newer"),
        err => err.into(),
    }
}
pub fn location(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}
pub fn parent(root: &File, p: &Path) -> std::io::Result<File> {
    let dir = crate::relpath::parent_of(p);
    open(root, dir, OFlags::PATH | OFlags::DIRECTORY)
}
/// What the owner needs to reach the names in a directory.
pub const ENTER: u32 = 0o100;
/// An O_PATH handle has no fchmod. Its procfs link names the same inode.
pub fn change_mode(file: &File, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::Permissions::from_mode(mode);
    Ok(std::fs::set_permissions(location(file), mode)?)
}
// QEMU 9.2 to 10.2 leaves out STATX_MNT_ID when it runs programs of another
// processor, as in an ARM container on x86-64. fdinfo describes the already
// pinned descriptor and distinguishes bind mounts, unlike the filesystem device
// number.
fn descriptor_mount(file: &File) -> Option<u64> {
    let info = File::open(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok()?;
    if fs::fstatfs(&info).ok()?.f_type as u32 != linux_raw_sys::general::PROC_SUPER_MAGIC {
        return None;
    }
    let contents = std::io::read_to_string(info).ok()?;
    contents
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
}
fn read(st: &fs::Statx, mount: impl FnOnce() -> Option<u64>) -> (FileId, FileStat) {
    use fs::StatxFlags as Flags;
    let has = |flag: Flags| st.stx_mask & flag.bits() != 0;
    let mode = u32::from(st.stx_mode);
    let file_id = FileId {
        node: (fs::makedev(st.stx_dev_major, st.stx_dev_minor), st.stx_ino),
        mount: if has(Flags::MNT_ID) && st.stx_mnt_id != 0 {
            st.stx_mnt_id
        } else {
            mount().unwrap_or(0)
        },
        birth: has(Flags::BTIME).then_some((st.stx_btime.tv_sec, st.stx_btime.tv_nsec)),
        kind: mode & crate::entry::FORMAT,
    };
    let time = |t: fs::StatxTimestamp| (t.tv_sec, t.tv_nsec.into());
    let seen = FileStat {
        mode,
        uid: st.stx_uid,
        gid: st.stx_gid,
        links: st.stx_nlink.into(),
        len: st.stx_size,
        changed: time(st.stx_ctime),
        modified: time(st.stx_mtime),
    };
    (file_id, seen)
}
fn stat(dir: &File, name: &Path) -> rustix::io::Result<fs::Statx> {
    use fs::StatxFlags as Flags;
    fs::statx(
        dir,
        name,
        fs::AtFlags::EMPTY_PATH | fs::AtFlags::SYMLINK_NOFOLLOW,
        Flags::BASIC_STATS | Flags::MNT_ID | Flags::BTIME,
    )
}
pub fn observe(handle: &File) -> std::io::Result<(FileId, FileStat)> {
    let st = stat(handle, Path::new(""))?;
    Ok(read(&st, || descriptor_mount(handle)))
}
/// Look up one name. A kernel without mount numbers needs an open handle.
pub fn file_id_at(dir: &File, name: &Path) -> std::io::Result<FileId> {
    Ok(read(&stat(dir, name)?, || None).0)
}
pub fn pseudo_filesystem(f: &File) -> std::io::Result<bool> {
    use linux_raw_sys::general as abi;
    let magic = fs::fstatfs(f)?.f_type as u32;
    Ok(matches!(
        magic,
        abi::PROC_SUPER_MAGIC
            | abi::SYSFS_MAGIC
            | abi::CGROUP_SUPER_MAGIC
            | abi::CGROUP2_SUPER_MAGIC
            | abi::DEBUGFS_MAGIC
            | abi::SECURITYFS_MAGIC
            | abi::TRACEFS_MAGIC
            | abi::BPF_FS_MAGIC
            | abi::NSFS_MAGIC
            | abi::DEVPTS_SUPER_MAGIC
            | abi::AUTOFS_SUPER_MAGIC
            | abi::BINFMTFS_MAGIC
            | abi::SELINUX_MAGIC
            | abi::SMACK_MAGIC
            | abi::PSTOREFS_MAGIC
            | abi::EFIVARFS_MAGIC
    ))
}
pub struct Object {
    pub handle: File,
    pub file_id: FileId,
    readable: std::cell::OnceCell<File>,
    pub meta: FileStat,
    /// Set by restore, which may obtain temporary access.
    pub for_restore: bool,
}
impl Object {
    pub fn inspect(root: &File, p: &Path) -> std::io::Result<Self> {
        let handle = open(root, p, OFlags::PATH)?;
        let (file_id, meta) = observe(&handle)?;
        Ok(Self {
            file_id,
            handle,
            meta,
            readable: Default::default(),
            for_restore: false,
        })
    }
    pub fn ensure_readable(&mut self) -> Result<()> {
        if self.needs_protected_access() {
            let f = crate::lent_access::open_with_lent_access(self)?;
            self.meta = observe(&f)?.1;
            self.readable.get_or_init(|| f);
        }
        self.for_restore = true;
        Ok(())
    }
    pub fn now(&self) -> Result<FileStat> {
        Ok(observe(&self.handle)?.1)
    }
    /// A descriptor that can change the mode of this very object.
    pub fn hold(&self) -> Result<File> {
        Ok(self.handle.try_clone()?)
    }
    pub fn reopen(&self) -> std::io::Result<File> {
        File::open(location(&self.handle))
    }
    pub fn directory(&self) -> Result<&File> {
        Ok(&self.handle)
    }
    pub fn acl(&self, key: &str) -> Result<Option<Vec<u8>>> {
        attribute(self.view()?, key)
    }
    /// Whether this process can look up names here as things are.
    pub fn searchable(&self) -> bool {
        enterable(&self.handle).unwrap_or(false)
    }
    pub fn link_count(&self) -> Result<u64> {
        Ok(self.handle.metadata()?.nlink())
    }
    fn needs_protected_access(&self) -> bool {
        (self.meta.is_file() || self.meta.is_dir())
            && self.meta.mode & 0o400 == 0
            && owned(&self.meta)
    }
    /// Read what is visible without changing anything. Attribute names, ACLs
    /// and capabilities stay readable on files that cannot be opened.
    pub fn view(&self) -> Result<&File> {
        match self.access() {
            Err(err) if crate::report::denied(err.as_ref()) => Ok(&self.handle),
            result => result,
        }
    }
    pub fn access(&self) -> Result<&File> {
        if let Some(f) = self.readable.get() {
            return Ok(f);
        }
        // Never open a pipe or a device. This handle only names the object, also
        // when that is a link, and it reaches the attributes.
        if !self.meta.is_dir() && !self.meta.is_file() {
            return Ok(&self.handle);
        }
        let f = self.reopen()?;
        if self.file_id.node != identity(&f.metadata()?) {
            return Err("identity changed".into());
        }
        Ok(self.readable.get_or_init(|| f))
    }
    /// A handle for what can be seen without permission to read.
    pub fn visible(&self) -> Result<Option<&File>> {
        self.view().map(Some)
    }
    pub fn set_modified(&self, time: Time) -> std::io::Result<()> {
        // The procfs link reaches the object itself, also if that is a link.
        let (path, times) = (location(&self.handle), crate::unix::modified(time));
        Ok(fs::utimensat(fs::CWD, path, &times, fs::AtFlags::empty())?)
    }
    pub fn chown(&self, user: Option<u32>, group: Option<u32>) -> std::io::Result<()> {
        use rustix::process::{Gid, Uid};
        Ok(fs::chownat(
            &self.handle,
            "",
            user.map(Uid::from_raw),
            group.map(Gid::from_raw),
            fs::AtFlags::EMPTY_PATH | fs::AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }
    pub fn chmod(&self, mode: u32) -> Result<()> {
        if self.meta.is_symlink() {
            return Err("unsupported symlink mode".into());
        }
        change_mode(&self.handle, mode)
    }
}
/// Record what only Linux has.
pub fn capture(
    f: &File,
    a: &SystemAccounts,
    fields: Fields,
    e: &mut Entry,
    notices: &mut Vec<Notice>,
) -> Result<()> {
    if fields.contains(Fields::PROJECT) && e.kind.regular() {
        let project = crate::project::capture(f, a);
        let project = crate::capture::readable(notices, "project", project)?;
        e.unknown.set(Fields::PROJECT, project.is_none());
        e.project = project.flatten();
    }
    crate::security::capture(f, e, fields, notices)
}
// An O_PATH handle has no attribute calls of its own. Its procfs link names
// the same pinned inode, and the kernel still checks each read.
// The kernel's limit for a value or a list. Kept on the stack because every
// file needs several and musl allocates large buffers slowly.
const ATTRIBUTE_MAX: usize = 65536;
pub fn get_attribute(f: &File, key: &[u8]) -> rustix::io::Result<Vec<u8>> {
    let mut buf = [MaybeUninit::uninit(); ATTRIBUTE_MAX];
    let value = match fs::fgetxattr(f, key, &mut buf) {
        Ok((value, _)) => value.to_vec(),
        Err(Errno::BADF) => fs::getxattr(location(f), key, &mut buf)?.0.to_vec(),
        Err(err) => return Err(err),
    };
    Ok(value)
}
pub fn list_attributes(f: &File) -> rustix::io::Result<Vec<u8>> {
    let mut buf = [MaybeUninit::uninit(); ATTRIBUTE_MAX];
    let list = match fs::flistxattr(f, &mut buf) {
        Ok((list, _)) => list.to_vec(),
        Err(Errno::BADF) => fs::listxattr(location(f), &mut buf)?.0.to_vec(),
        Err(err) => return Err(err),
    };
    Ok(list)
}
pub fn attribute(f: &File, key: &str) -> Result<Option<Vec<u8>>> {
    match get_attribute(f, key.as_bytes()) {
        Ok(value) => Ok(Some(value)),
        Err(Errno::NODATA | Errno::NOTSUP) => Ok(None),
        Err(e) => Err(e.into()),
    }
}
pub fn put_attribute(f: &File, key: &str, value: Option<&[u8]>) -> Result<()> {
    match value {
        Some(value) => set_attribute(f, key.as_bytes(), value, XattrFlags::empty())?,
        None => match remove_attribute(f, key.as_bytes()) {
            Ok(()) | Err(Errno::NODATA) => (),
            Err(err) => return Err(err.into()),
        },
    }
    Ok(())
}
pub fn set_attribute(
    f: &File,
    key: &[u8],
    value: &[u8],
    flags: XattrFlags,
) -> rustix::io::Result<()> {
    match fs::fsetxattr(f, key, value, flags) {
        Err(Errno::BADF) => fs::setxattr(location(f), key, value, flags),
        result => result,
    }
}
pub fn remove_attribute(f: &File, key: &[u8]) -> rustix::io::Result<()> {
    match fs::fremovexattr(f, key) {
        Err(Errno::BADF) => fs::removexattr(location(f), key),
        result => result,
    }
}
/// Open a regular file without following a link or touching a device.
pub fn open_regular(dir: &File, name: &Path, write: bool) -> Result<Option<File>> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let handle: File = match fs::openat(dir, name, flags, Mode::empty()) {
        Ok(f) => f.into(),
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !handle.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    let access = if write {
        OFlags::WRONLY
    } else {
        OFlags::RDONLY
    };
    let file = fs::open(location(&handle), access | OFlags::CLOEXEC, Mode::empty())?;
    Ok(Some(file.into()))
}
/// Read the calling thread's mask without changing process-wide state.
pub fn probe_umask() -> Result<u32> {
    Ok(u32::try_from(thread_number(b"Umask:", 8)?)?)
}
pub fn inherits_acl(dir: &File) -> Result<bool> {
    Ok(attribute(dir, DEFAULT)?.is_some())
}
/// Make a change that only Linux has.
pub fn apply(change: &Change, f: &File) -> Result<()> {
    use crate::security::{CAPABILITY, Label};
    match change {
        Change::Special(bits) => super::rules::set_special(f, *bits),
        Change::Narrow(mode) => super::rules::set_special(f, f.metadata()?.mode() & mode & 0o7000),
        Change::Project(before, after) => crate::project::assign(f, *before, *after),
        Change::Label(label, _, value) => {
            let mut value = value.clone();
            if *label == Label::Selinux {
                value.iter_mut().for_each(|v| v.push(0));
            }
            put_attribute(f, label.key(), value.as_deref())
        }
        Change::Capabilities(value) => put_attribute(f, CAPABILITY, value.as_deref()),
        _ => unreachable!("handled for every system"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_id::PathIds;
    #[test]
    fn a_kernel_that_is_too_old_is_named() {
        assert!(too_old(Errno::NOSYS).to_string().contains("Linux 5.6"));
        // Such as in a container.
        let err = too_old(Errno::PERM);
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }
    #[test]
    fn fdinfo_agrees_with_mount_observation() -> Result<()> {
        let dir = File::open(".")?;
        let observed = FileId::read(&dir)?;
        assert_ne!(observed.mount, 0);
        assert_eq!(descriptor_mount(&dir), Some(observed.mount));
        Ok(())
    }
    #[test]
    fn parent_replacement_with_same_target_is_detected() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = File::open(d.path())?;
        let path = Path::new("parent/item");
        let old = d.path().join("parent");
        let replacement = d.path().join("replacement");
        std::fs::create_dir(&old)?;
        std::fs::create_dir(&replacement)?;
        File::create(old.join("item"))?;
        std::fs::hard_link(old.join("item"), replacement.join("item"))?;
        let (before, _) = PathIds::inspect(&root, path)?;
        std::fs::rename(&old, d.path().join("moved"))?;
        std::fs::rename(&replacement, &old)?;
        let (after, _) = PathIds::inspect(&root, path)?;
        assert_eq!(before.target, after.target);
        assert_ne!(before.parent, after.parent);
        assert!(before.reopen(&root, path).is_err());
        Ok(())
    }
}
