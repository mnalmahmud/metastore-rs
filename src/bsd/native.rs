//! BSD and Darwin use component-relative descriptors. Special files are
//! inspected through their parent without opening devices or following links.
pub use super::sys::{acl as attribute, pseudo as pseudo_filesystem, set_acl as put_attribute};
pub use crate::unix::*;
use crate::{
    Result,
    accounts::SystemAccounts,
    change::Change,
    entry::Entry,
    fields::Fields,
    file_id::{FileId, FileStat},
    inspection::Notice,
    time::Time,
};
use rustix::{
    fs::{self, AtFlags, Mode, OFlags},
    io::Errno,
};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};
/// Open a regular file without following a link or touching a device.
pub fn open_regular(dir: &File, name: &Path, write: bool) -> Result<Option<File>> {
    let stat = match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(m) => m,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err("expected a regular file".into());
    }
    let access = if write {
        OFlags::WRONLY
    } else {
        OFlags::RDONLY
    };
    let flags = access | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file = File::from(fs::openat(dir, name, flags, Mode::empty())?);
    if identity(&file.metadata()?) != (stat.st_dev as u64, stat.st_ino as u64) {
        return Err("file replaced during open".into());
    }
    Ok(Some(file))
}
/// Only called after inspection workers have joined. Query the mask with a
/// restrictive temporary value and restore it before any fallible work.
pub fn probe_umask() -> Result<u32> {
    let mask = rustix::process::umask(Mode::from_raw_mode(0o777));
    rustix::process::umask(mask);
    Ok(mask.as_raw_mode() as u32)
}
pub fn inherits_acl(dir: &File) -> Result<bool> {
    use crate::permission_plan::{ACCESS, DEFAULT};
    // The empty one is an NFSv4 list, which can also be for new files.
    Ok(attribute(dir, DEFAULT)?.is_some() || attribute(dir, ACCESS)?.is_some_and(|v| v.is_empty()))
}
/// Opens a folder that this process may enter but not list, only to look up names
/// in it. The other BSDs have nothing like that.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
const SEARCH: Option<OFlags> = Some(OFlags::from_bits_retain(libc::O_SEARCH as _));
#[cfg(not(any(target_os = "freebsd", target_os = "macos")))]
const SEARCH: Option<OFlags> = None;
pub fn parent(root: &File, path: &Path) -> io::Result<File> {
    let mut dir = root.try_clone()?;
    for component in path.parent().unwrap_or(Path::new(".")).components() {
        match component {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(name) => {
                let name = Path::new(name);
                let mut found = open(&dir, name, OFlags::DIRECTORY);
                if let (Err(Errno::ACCESS), Some(flags)) = (&found, SEARCH) {
                    found = open(&dir, name, OFlags::DIRECTORY | flags);
                }
                dir = found.map_err(|err| {
                    // Each system has another number for this. Use that of Linux.
                    match file_id_at(&dir, name) {
                        Ok(found) if found.kind == libc::S_IFLNK as u32 => Errno::LOOP,
                        _ => err,
                    }
                })?
            }
            _ => return Err(io::Error::other("non-relative path")),
        }
    }
    Ok(dir)
}
fn read(st: &fs::Stat) -> (FileId, FileStat) {
    #[cfg(target_os = "dragonfly")]
    let birth = None;
    #[cfg(not(target_os = "dragonfly"))]
    let birth = Some((st.st_birthtime as i64, st.st_birthtime_nsec as u32));
    let file_id = FileId {
        node: (st.st_dev as u64, st.st_ino as u64),
        mount: st.st_dev as u64,
        birth,
        kind: st.st_mode as u32 & crate::entry::FORMAT,
    };
    let seen = FileStat {
        mode: st.st_mode as u32,
        uid: st.st_uid,
        gid: st.st_gid,
        links: st.st_nlink as u64,
        len: st.st_size as u64,
        changed: (st.st_ctime as i64, st.st_ctime_nsec as i64),
        modified: (st.st_mtime as i64, st.st_mtime_nsec as i64),
    };
    (file_id, seen)
}
pub fn observe(handle: &File) -> io::Result<(FileId, FileStat)> {
    Ok(read(&fs::fstat(handle)?))
}
/// Look up one name without opening it.
pub fn file_id_at(dir: &File, name: &Path) -> io::Result<FileId> {
    Ok(read(&fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?).0)
}
/// What the owner needs to reach the names in a directory. Not every system can
/// open one without reading it.
pub const ENTER: u32 = 0o500;
pub fn change_mode(file: &File, mode: u32) -> Result<()> {
    let mode = Mode::from_raw_mode(mode as _);
    // An O_PATH descriptor has no fchmod.
    #[cfg(target_os = "freebsd")]
    fs::chmodat(file, "", mode, AtFlags::EMPTY_PATH)?;
    #[cfg(not(target_os = "freebsd"))]
    fs::fchmod(file, mode)?;
    Ok(())
}
fn open(dir: &File, name: &Path, extra: OFlags) -> rustix::io::Result<File> {
    let flags = OFlags::NOFOLLOW | OFlags::CLOEXEC | extra;
    fs::openat(dir, name, flags, Mode::empty()).map(File::from)
}
const READ: OFlags = OFlags::RDONLY.union(OFlags::NONBLOCK);
/// Opens what cannot be read, only to look at its metadata.
#[cfg(target_os = "freebsd")]
const LOOK: Option<OFlags> = Some(OFlags::from_bits_retain(libc::O_PATH as _));
/// The others have no such descriptor, as `O_EVTONLY` of macOS also needs
/// read permission. `stat` shows everything except access lists.
#[cfg(not(target_os = "freebsd"))]
const LOOK: Option<OFlags> = None;
pub struct Object {
    /// The object, or its parent if `leaf` is set.
    pub handle: File,
    pub file_id: FileId,
    pub meta: FileStat,
    /// The name of an object without a descriptor of its own.
    leaf: Option<PathBuf>,
    /// A file or directory that this process may not read.
    closed: bool,
    /// Set by restore, which may obtain temporary access.
    pub for_restore: bool,
}
impl Object {
    pub fn inspect(root: &File, p: &Path) -> io::Result<Self> {
        let dir = parent(root, p)?;
        let name = p.file_name().map(Path::new).unwrap_or(Path::new("."));
        let (file_id, meta) = read(&fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?);
        let mut closed = false;
        let file = if meta.is_file() || meta.is_dir() {
            match open(&dir, name, READ) {
                // macOS says the second one for folders such as Documents.
                Err(err) if crate::report::denied(&err) => {
                    closed = true;
                    LOOK.map(|flags| open(&dir, name, flags)).transpose()?
                }
                result => Some(result?),
            }
        } else {
            None
        };
        if let Some(file) = &file
            && FileId::read(file)? != file_id
        {
            return Err(io::Error::other("object changed during open"));
        }
        let (handle, leaf) = match file {
            Some(file) => (file, None),
            None => (dir, Some(name.to_owned())),
        };
        Ok(Self {
            handle,
            file_id,
            meta,
            leaf,
            closed,
            for_restore: false,
        })
    }
    fn stat(&self) -> Result<fs::Stat> {
        let state = match &self.leaf {
            Some(name) => fs::statat(&self.handle, name, AtFlags::SYMLINK_NOFOLLOW)?,
            None => fs::fstat(&self.handle)?,
        };
        if !self.file_id.is(read(&state).0) {
            return Err("object replaced".into());
        }
        Ok(state)
    }
    pub fn now(&self) -> Result<FileStat> {
        Ok(read(&self.stat()?).1)
    }
    pub fn flags(&self) -> Result<u32> {
        Ok(self.stat()?.st_flags)
    }
    pub fn link_count(&self) -> Result<u64> {
        Ok(self.now()?.links)
    }
    pub fn ensure_readable(&mut self) -> Result<()> {
        self.meta = self.now()?;
        if self.closed && self.meta.mode & 0o400 == 0 && owned(&self.meta) {
            let readable = crate::lent_access::open_with_lent_access(self)?;
            if FileId::read(&readable)? != self.file_id {
                return Err("protected object changed".into());
            }
            self.handle = readable;
            self.leaf = None;
            self.closed = false;
            self.meta = self.now()?;
        }
        self.for_restore = true;
        Ok(())
    }
    /// A descriptor that can change the mode of this very object. Without
    /// one, open the name under a moment of read access and check what came.
    pub fn hold(&self) -> Result<File> {
        let Some(name) = &self.leaf else {
            return Ok(self.handle.try_clone()?);
        };
        let mode = self.now()?.mode & 0o7777;
        let change = |bits: u32| {
            let bits = Mode::from_raw_mode(bits as _);
            fs::chmodat(&self.handle, name, bits, AtFlags::SYMLINK_NOFOLLOW)
        };
        change(mode | 0o400)?;
        let opened = open(&self.handle, name, READ)
            .map_err(io::Error::from)
            .and_then(|file| {
                if FileId::read(&file)? != self.file_id {
                    return Err(io::Error::other("object changed during open"));
                }
                Ok(file)
            });
        let cleanup = || {
            match &opened {
                Ok(file) => change_mode(file, mode)?,
                // The name can lead to another object by now.
                Err(_) => {
                    self.now()?;
                    change(mode)?
                }
            }
            if self.now()?.mode & 0o7777 != mode {
                return Err("temporary read restoration mismatch".into());
            }
            Ok(())
        };
        let cleaned = cleanup();
        crate::execution::combine_errors(opened.map_err(Into::into), cleaned)
    }
    /// Open the same object for reading, never through a name that could
    /// lead elsewhere by now without the caller noticing.
    pub fn reopen(&self) -> io::Result<File> {
        #[cfg(target_os = "freebsd")]
        return Ok(open(
            &self.handle,
            Path::new(""),
            READ | OFlags::EMPTY_PATH,
        )?);
        #[cfg(not(target_os = "freebsd"))]
        {
            let Some(name) = &self.leaf else {
                return self.handle.try_clone();
            };
            let file = open(&self.handle, name, READ)?;
            if FileId::read(&file)? != self.file_id {
                return Err(io::Error::other("object changed during open"));
            }
            Ok(file)
        }
    }
    pub fn directory(&self) -> Result<&File> {
        self.access()
    }
    /// Only root can look up names in a closed directory.
    pub fn searchable(&self) -> bool {
        rustix::process::geteuid().is_root()
    }
    /// Read what is visible without changing anything.
    pub fn view(&self) -> Result<&File> {
        if self.leaf.is_some() {
            return if self.closed {
                Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
            } else {
                Err("special object has no data descriptor".into())
            };
        }
        Ok(&self.handle)
    }
    pub fn access(&self) -> Result<&File> {
        if self.closed {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
        }
        self.view()
    }
    pub fn acl(&self, key: &str) -> Result<Option<Vec<u8>>> {
        // Without a descriptor there are no access lists here.
        if self.leaf.is_some() && self.closed {
            return Ok(None);
        }
        attribute(self.view()?, key)
    }
    /// The access list, by name if the object cannot be opened.
    #[cfg(target_os = "macos")]
    pub fn rules(&self) -> Result<Option<crate::permissions::Rules>> {
        use std::os::unix::ffi::OsStrExt;
        let dir = self.meta.is_dir();
        let Some(name) = &self.leaf else {
            return super::macos_rules::read(&self.handle, dir);
        };
        let mut path = fs::getpath(&self.handle)?.into_bytes();
        path.push(b'/');
        path.extend(name.as_os_str().as_bytes());
        let path = std::ffi::CString::new(path)?;
        let rules = super::macos_rules::read_path(&path, dir)?;
        let found = fs::statat(fs::CWD, &path, AtFlags::SYMLINK_NOFOLLOW)?;
        if read(&found).0 != self.file_id {
            return Err("object replaced".into());
        }
        Ok(rules)
    }
    /// A handle for what can be seen without permission to read. Most systems
    /// have none for a closed file.
    pub fn visible(&self) -> Result<Option<&File>> {
        match self.leaf {
            Some(_) => Ok(None),
            None => self.view().map(Some),
        }
    }
    pub fn chown(&self, user: Option<u32>, group: Option<u32>) -> io::Result<()> {
        use rustix::process::{Gid, Uid};
        let (user, group) = (user.map(Uid::from_raw), group.map(Gid::from_raw));
        match &self.leaf {
            Some(name) => fs::chownat(&self.handle, name, user, group, AtFlags::SYMLINK_NOFOLLOW)?,
            // An O_PATH descriptor has no fchown.
            #[cfg(target_os = "freebsd")]
            None => fs::chownat(&self.handle, "", user, group, AtFlags::EMPTY_PATH)?,
            #[cfg(not(target_os = "freebsd"))]
            None => fs::fchown(&self.handle, user, group)?,
        }
        Ok(())
    }
    pub fn set_modified(&self, time: Time) -> io::Result<()> {
        let times = crate::unix::modified(time);
        match &self.leaf {
            Some(name) => {
                fs::utimensat(&self.handle, name, &times, AtFlags::SYMLINK_NOFOLLOW)?;
            }
            // An O_PATH descriptor has no futimens.
            #[cfg(target_os = "freebsd")]
            None => fs::utimensat(&self.handle, "", &times, AtFlags::EMPTY_PATH)?,
            #[cfg(not(target_os = "freebsd"))]
            None => fs::futimens(&self.handle, &times)?,
        }
        Ok(())
    }
    pub fn chmod(&self, mode: u32) -> Result<()> {
        let Some(name) = &self.leaf else {
            return change_mode(&self.handle, mode);
        };
        let mode = Mode::from_raw_mode(mode as _);
        Ok(fs::chmodat(
            &self.handle,
            name,
            mode,
            AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }
}
/// Record what only this system has.
pub fn capture(
    _f: &File,
    _: &SystemAccounts,
    _fields: Fields,
    _e: &mut Entry,
    _notices: &mut Vec<Notice>,
) -> Result<()> {
    #[cfg(target_os = "freebsd")]
    {
        super::labels::capture(_f, _fields, _e, _notices)?;
    }
    Ok(())
}
/// Make a change that only this system has.
pub fn apply(change: &Change, _f: &File) -> Result<()> {
    match change {
        #[cfg(target_os = "freebsd")]
        Change::Special(bits) => crate::rules::set_special(_f, *bits),
        #[cfg(target_os = "freebsd")]
        Change::Narrow(mode) => crate::rules::set_special(_f, mode & 0o7000 & observe(_f)?.1.mode),
        #[cfg(target_os = "macos")]
        Change::Narrow(mode) => change_mode(_f, mode & 0o7777 & observe(_f)?.1.mode),
        #[cfg(target_os = "freebsd")]
        Change::Label(label, before, after) => {
            let after = after.as_deref().ok_or("such a label cannot be removed")?;
            super::labels::apply(_f, *label, before.as_deref(), after)
        }
        _ => unreachable!("never planned on this system"),
    }
}
