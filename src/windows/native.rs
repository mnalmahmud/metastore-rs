//! Open one name at a time inside a folder that is already open. Longer paths
//! would go through a junction in the middle.
pub use super::{
    accounts::{group_id, group_name, name, sid, user_id, user_name},
    signals::Handlers,
};
use super::{checked, later, rules, status};
use crate::{
    Result,
    accounts::SystemAccounts,
    change::Change,
    entry::Entry,
    fields::Fields,
    file_id::{FileId, FileStat},
    inspection::Notice,
    signals::Interrupts,
    time::Time,
};
use std::{
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io,
    mem::offset_of,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path},
    ptr::{null, null_mut},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
            FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION,
            FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
            FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation, FileRenameInformationEx,
            NtCreateFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_INVALID_FUNCTION, ERROR_INVALID_LEVEL,
            ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED,
            ERROR_SHARING_VIOLATION, ERROR_STOPPED_ON_SYMLINK, NTSTATUS, OBJ_CASE_INSENSITIVE,
            RtlNtStatusToDosError, UNICODE_STRING,
        },
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
            FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FULL_DIR_INFO, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
            FILE_INFO_BY_HANDLE_CLASS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
            FILE_WRITE_ATTRIBUTES, FileAttributeTagInfo, FileBasicInfo, FileDispositionInfo,
            FileDispositionInfoEx, FileFullDirectoryInfo, FileFullDirectoryRestartInfo, FileIdInfo,
            FileStandardInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
            READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

/// The right to see and set audit rules, from winnt.h.
pub(super) const ACCESS_SYSTEM_SECURITY: u32 = 1 << 24;
/// Enough to look at a file and to open names inside a folder.
const LOOK: u32 = FILE_READ_ATTRIBUTES;

fn nt(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: this only looks the number up.
    super::status(unsafe { RtlNtStatusToDosError(status) })
}
/// Read one kind of fixed information.
pub(super) fn information<T: Default>(f: &File, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
    let mut out = T::default();
    let size = size_of::<T>() as u32;
    // SAFETY: each caller names the class that fills a `T`, which holds only
    // numbers.
    checked(unsafe {
        GetFileInformationByHandleEx(f.as_raw_handle(), class, (&raw mut out).cast(), size)
    })?;
    Ok(out)
}
pub(super) fn set_information<T>(
    f: &File,
    class: FILE_INFO_BY_HANDLE_CLASS,
    value: &T,
) -> io::Result<()> {
    let size = size_of::<T>() as u32;
    // SAFETY: each caller names the class that reads a `T`.
    checked(unsafe {
        SetFileInformationByHandle(f.as_raw_handle(), class, (&raw const *value).cast(), size)
    })
}
/// A single name. Others would open a hidden stream or leave the folder.
fn single(name: &Path) -> io::Result<Vec<u16>> {
    let name: Vec<u16> = name.as_os_str().encode_wide().collect();
    let special = [b':', b'\\', b'/', 0].map(u16::from);
    if name.is_empty() || name.iter().any(|unit| special.contains(unit)) {
        let message = "Windows does not allow this file name";
        return Err(io::Error::new(io::ErrorKind::InvalidInput, message));
    }
    Ok(name)
}
/// Open or create one name in a folder, or with `.` the folder itself once
/// more. A link is opened itself and not followed.
fn at(
    dir: &File,
    name: &Path,
    access: u32,
    create: bool,
    options: u32,
    security: *const c_void,
) -> io::Result<File> {
    let mut name = match name.as_os_str() == "." {
        true => vec![],
        false => single(name)?,
    };
    let len = u16::try_from(name.len() * 2).map_err(io::Error::other)?;
    let text = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: name.as_mut_ptr(),
    };
    let object = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.as_raw_handle(),
        ObjectName: &text,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: security.cast(),
        SecurityQualityOfService: null(),
    };
    // Only reading and writing have to wait. Do not ask for that right without
    // need, as an owner who is locked out does not have it.
    let (access, options) =
        match access & !(LOOK | READ_CONTROL | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY) {
            0 => (access, options),
            _ => (access | SYNCHRONIZE, options | FILE_SYNCHRONOUS_IO_NONALERT),
        };
    let mut handle = null_mut();
    let mut block = IO_STATUS_BLOCK::default();
    // SAFETY: every pointer is null or to something above that is alive, and
    // the new handle belongs to nobody else.
    unsafe {
        nt(NtCreateFile(
            &mut handle,
            access,
            &object,
            &mut block,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            if create { FILE_CREATE } else { FILE_OPEN },
            FILE_OPEN_REPARSE_POINT | FILE_OPEN_FOR_BACKUP_INTENT | options,
            null(),
            0,
        ))?;
        Ok(File::from_raw_handle(handle))
    }
}
fn open(dir: &File, name: &Path, access: u32) -> io::Result<File> {
    at(dir, name, access, false, 0, null())
}

/// Open the same file or folder once more, with the rights that one change needs.
pub(super) fn reopen_with(f: &File, access: u32) -> io::Result<File> {
    open(f, Path::new("."), access)
}

/// Windows counts steps of 100 nanoseconds from the year 1601.
const TICKS_PER_SECOND: i64 = 10_000_000;
const SECONDS_1601_TO_1970: i64 = 11_644_473_600;
/// Seconds since 1970 and nanoseconds.
fn time(ticks: i64) -> (i64, i64) {
    (
        ticks.div_euclid(TICKS_PER_SECOND) - SECONDS_1601_TO_1970,
        ticks.rem_euclid(TICKS_PER_SECOND) * 100,
    )
}
/// The file type as in a Unix mode.
fn kind(attributes: u32, tag: u32) -> u32 {
    // Marks links and junctions, everything that leads to another name.
    const SURROGATE: u32 = 0x2000_0000;
    match tag {
        _ if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 => (),
        // The special files of WSL.
        0x8000_0023 => return 0o140000,
        0x8000_0024 => return 0o010000,
        0x8000_0025 => return 0o020000,
        0x8000_0026 => return 0o060000,
        tag if tag & SURROGATE != 0 => return 0o120000,
        // Such as a file that OneDrive has not downloaded yet.
        _ => (),
    }
    match attributes & FILE_ATTRIBUTE_DIRECTORY {
        0 => 0o100000,
        _ => 0o040000,
    }
}
pub fn observe(f: &File) -> io::Result<(FileId, FileStat)> {
    let basic: FILE_BASIC_INFO = information(f, FileBasicInfo)?;
    let standard: FILE_STANDARD_INFO = information(f, FileStandardInfo)?;
    let mut tag = 0;
    if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        tag = information::<FILE_ATTRIBUTE_TAG_INFO>(f, FileAttributeTagInfo)?.ReparseTag;
    }
    let (volume, number) = match information::<FILE_ID_INFO>(f, FileIdInfo) {
        Ok(id) => (
            id.VolumeSerialNumber,
            u128::from_le_bytes(id.FileId.Identifier),
        ),
        // FAT and some network drives only have the older form.
        Err(_) => {
            let mut old = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: the call fills the whole structure, which holds only numbers.
            checked(unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut old) })?;
            let number = u64::from(old.nFileIndexHigh) << 32 | u64::from(old.nFileIndexLow);
            (old.dwVolumeSerialNumber.into(), number.into())
        }
    };
    let (seconds, nanoseconds) = time(basic.CreationTime);
    let kind = kind(basic.FileAttributes, tag);
    let file_id = FileId {
        // NTFS uses only the lower half. ReFS has the folder in the upper one and
        // counts from a small number in both, so they do not get mixed up.
        node: (
            volume,
            number as u64 ^ ((number >> 64) as u64).rotate_left(32),
        ),
        mount: volume,
        birth: Some((seconds, nanoseconds as u32)),
        kind,
    };
    let seen = FileStat {
        // Access lists say who may do what, so this only says "private".
        mode: kind | if kind == 0o040000 { 0o700 } else { 0o600 },
        uid: 0,
        gid: 0,
        links: standard.NumberOfLinks.into(),
        len: standard.EndOfFile as u64,
        changed: time(basic.ChangeTime),
        modified: time(basic.LastWriteTime),
    };
    Ok((file_id, seen))
}
/// Look up one name without opening its contents.
pub fn file_id_at(dir: &File, name: &Path) -> io::Result<FileId> {
    FileId::read(&open(dir, name, LOOK)?)
}
pub fn open_directory(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .access_mode(LOOK | READ_CONTROL | FILE_LIST_DIRECTORY)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}
pub fn parent(root: &File, path: &Path) -> io::Result<File> {
    let mut dir = root.try_clone()?;
    for component in path.parent().unwrap_or(Path::new(".")).components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(name) => {
                dir = open(&dir, Path::new(name), LOOK)?;
                match observe(&dir)?.1 {
                    m if m.is_dir() => (),
                    m if m.is_symlink() => status(ERROR_STOPPED_ON_SYMLINK)?,
                    _ => return Err(io::ErrorKind::NotADirectory.into()),
                }
            }
            _ => return Err(io::Error::other("non-relative path")),
        }
    }
    Ok(dir)
}
/// Whether a path led through a symbolic link.
pub fn met_link(err: &io::Error) -> bool {
    err.raw_os_error() == Some(ERROR_STOPPED_ON_SYMLINK as i32)
}
/// Open a regular file without following a link or touching a device.
pub fn open_regular(dir: &File, name: &Path, write: bool) -> Result<Option<File>> {
    let look = match open(dir, name, LOOK) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        look => look?,
    };
    if !observe(&look)?.1.is_file() {
        return Err("expected a regular file".into());
    }
    let access = match write {
        true => FILE_GENERIC_WRITE | LOOK,
        false => FILE_GENERIC_READ,
    };
    let file = open(dir, name, access)?;
    if FileId::read(&file)? != FileId::read(&look)? {
        return Err("file replaced during open".into());
    }
    Ok(Some(file))
}
/// Make a new file that only this user, administrators and the system can use.
pub fn create_file(dir: &File, name: &Path) -> io::Result<File> {
    let access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC;
    let private = rules::private_descriptor()?;
    at(dir, name, access, true, FILE_NON_DIRECTORY_FILE, private.0)
}
fn remove(dir: &File, name: &Path, kind: u32) -> io::Result<()> {
    let file = at(dir, name, DELETE, false, kind, null())?;
    // The name goes at once, even while another program has the file open.
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    match set_information(&file, FileDispositionInfoEx, &info) {
        Err(err) if unknown(&err) => {
            let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
            set_information(&file, FileDispositionInfo, &info)
        }
        answer => answer,
    }
}
/// Network drives do not know the newer ways to rename and delete.
fn unknown(err: &io::Error) -> bool {
    let codes = [
        ERROR_INVALID_FUNCTION,
        ERROR_NOT_SUPPORTED,
        ERROR_INVALID_PARAMETER,
        ERROR_INVALID_LEVEL,
    ];
    codes
        .map(|code| Some(code as i32))
        .contains(&err.raw_os_error())
}
pub fn remove_file(dir: &File, name: &Path) -> io::Result<()> {
    remove(dir, name, FILE_NON_DIRECTORY_FILE)
}
pub fn create_directory(dir: &File, name: &Path) -> io::Result<()> {
    at(dir, name, LOOK, true, FILE_DIRECTORY_FILE, null())?;
    Ok(())
}
pub fn remove_directory(dir: &File, name: &Path) -> io::Result<()> {
    remove(dir, name, FILE_DIRECTORY_FILE)
}
/// Replace whatever has the new name in one step, even while it is being read.
pub fn rename(dir: &File, from: &Path, to: &Path) -> io::Result<()> {
    let file = open(dir, from, DELETE)?;
    let name = single(to)?;
    let start = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let len = start + name.len() * 2;
    let size = len.max(size_of::<FILE_RENAME_INFORMATION>());
    let mut data = vec![0_u64; size.div_ceil(8)];
    let info: *mut FILE_RENAME_INFORMATION = data.as_mut_ptr().cast();
    let set = |flags, class| {
        let mut block = IO_STATUS_BLOCK::default();
        // SAFETY: the buffer is aligned and has room for the structure and for
        // the name, which begins at its last field. Without a folder in it, the
        // file stays in its own. The first flag is also what the old way reads.
        unsafe {
            (*info).Anonymous.Flags = flags;
            (*info).FileNameLength = (name.len() * 2) as u32;
            let target = info.byte_add(start).cast();
            std::ptr::copy_nonoverlapping(name.as_ptr(), target, name.len());
            nt(NtSetInformationFile(
                file.as_raw_handle(),
                &mut block,
                info.cast(),
                size as u32,
                class,
            ))
        }
    };
    let posix = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
    match set(posix, FileRenameInformationEx) {
        Err(err) if unknown(&err) => set(FILE_RENAME_REPLACE_IF_EXISTS, FileRenameInformation),
        answer => answer,
    }
}
/// Make sure that a new name in a directory survives a crash.
pub fn sync_directory(dir: &File) -> io::Result<()> {
    // Windows wants the right to change what it writes to disk.
    match reopen_with(dir, FILE_ADD_FILE)?.sync_all() {
        // A server writes its folders when it wants to.
        Err(err) if unknown(&err) => Ok(()),
        answer => answer,
    }
}
/// The access list of an ordinary new file, if its mode does not say it all.
pub fn new_rules() -> Option<rules::Acl> {
    Some(rules::Acl::INHERITED)
}
/// Whether the lock was free.
pub fn try_lock(file: &File) -> io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(err)) => Err(err),
    }
}
/// A name as `list` gives it. Windows allows some that are no text.
pub fn listed(name: &[u8]) -> &OsStr {
    // SAFETY: `list` took these bytes from a whole name.
    unsafe { OsStr::from_encoded_bytes_unchecked(name) }
}
/// Pass on each name and whether it can be a directory, until told to stop.
pub fn list(dir: &File, mut each: impl FnMut(&[u8], bool) -> Result<bool>) -> Result<()> {
    let mut data = vec![0_u64; 8192];
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        Interrupts::check()?;
        let size = size_of_val(data.as_slice()) as u32;
        // SAFETY: the buffer is aligned and has the size that is passed.
        let answer = checked(unsafe {
            GetFileInformationByHandleEx(dir.as_raw_handle(), class, data.as_mut_ptr().cast(), size)
        });
        if let Err(err) = answer {
            let end = [ERROR_NO_MORE_FILES, ERROR_FILE_NOT_FOUND].map(|code| Some(code as i32));
            return if end.contains(&err.raw_os_error()) {
                Ok(())
            } else {
                Err(err.into())
            };
        }
        class = FileFullDirectoryInfo;
        let mut at = 0;
        loop {
            // SAFETY: Windows put a record here, aligned to eight bytes, with
            // the name after it.
            let (info, name) = unsafe {
                let info: *const FILE_FULL_DIR_INFO = data.as_ptr().byte_add(at).cast();
                let name = (&raw const (*info).FileName).cast::<u16>();
                let len = (*info).FileNameLength as usize / 2;
                (&*info, std::slice::from_raw_parts(name, len))
            };
            let name = OsString::from_wide(name);
            // For a link this field holds its tag.
            let directory = kind(info.FileAttributes, info.EaSize) == 0o040000;
            if name != "." && name != ".." && !each(name.as_encoded_bytes(), directory)? {
                return Ok(());
            }
            match info.NextEntryOffset {
                0 => break,
                next => at += next as usize,
            }
        }
    }
}
/// Windows normally lets everyone pass through a folder.
pub fn enterable(_: &File) -> io::Result<bool> {
    Ok(true)
}
pub fn pseudo_filesystem(_: &File) -> io::Result<bool> {
    Ok(false)
}
/// An administrator's lock must not keep out the others who use the folder.
pub fn give_to_owner(file: &File, _: &File) -> Result<()> {
    rules::Acl::INHERITED.write(file, false)
}
pub fn owned(_: &FileStat) -> bool {
    false
}
pub fn is_root() -> bool {
    false
}

// What is left of Unix modes: every file is private, and its rules say who else
// has access.
pub const ENTER: u32 = 0o500;
pub fn probe_umask() -> Result<u32> {
    Ok(0o077)
}
pub fn inherits_acl(_: &File) -> Result<bool> {
    Ok(false)
}
pub fn change_mode(_: &File, mode: u32) -> Result<()> {
    match mode {
        0o600 => Ok(()),
        _ => Err(later("Unix modes")),
    }
}
// The owner is always 0 here, so nobody asks to keep a different one.
pub fn chown(_: &File, _: u32, _: u32) -> Result<()> {
    Err(later("changing owners"))
}
pub fn attribute(_: &File, _: &str) -> Result<Option<Vec<u8>>> {
    Ok(None)
}
pub fn put_attribute(_: &File, _: &str, _: Option<&[u8]>) -> Result<()> {
    Err(later("Unix access lists"))
}

pub struct Object {
    pub handle: File,
    pub file_id: FileId,
    pub meta: FileStat,
    /// The contents of this file or folder may not be read.
    closed: bool,
    /// Set by restore. Each change then asks for the right it needs, as an owner
    /// may repair the rules of a file without being able to read it.
    pub for_restore: bool,
}
impl Object {
    pub fn inspect(root: &File, p: &Path) -> io::Result<Self> {
        let dir = parent(root, p)?;
        let name = p.file_name().map_or(Path::new("."), Path::new);
        let mut handle = open(&dir, name, LOOK)?;
        let (file_id, meta) = observe(&handle)?;
        // Rules can be readable while the contents are not.
        let mut closed = true;
        let mut wanted = vec![(LOOK | READ_CONTROL, true)];
        if meta.is_dir() {
            wanted.insert(0, (LOOK | READ_CONTROL | FILE_LIST_DIRECTORY, false));
        } else if meta.is_file() {
            wanted.insert(0, (FILE_GENERIC_READ, false));
        }
        for (access, without) in wanted {
            match open(&dir, name, access) {
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => continue,
                // Another program has it for itself, but its rules can still be read.
                Err(err) if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => continue,
                file => handle = file?,
            }
            if FileId::read(&handle)? != file_id {
                return Err(io::Error::other("object changed during open"));
            }
            closed = without;
            break;
        }
        Ok(Self {
            handle,
            file_id,
            meta,
            closed,
            for_restore: false,
        })
    }
    pub fn now(&self) -> Result<FileStat> {
        let (file_id, seen) = observe(&self.handle)?;
        if !self.file_id.is(file_id) {
            return Err("object replaced".into());
        }
        Ok(seen)
    }
    pub fn link_count(&self) -> Result<u64> {
        Ok(self.now()?.links)
    }
    pub fn ensure_readable(&mut self) -> Result<()> {
        self.for_restore = true;
        Ok(())
    }
    pub fn directory(&self) -> Result<&File> {
        Ok(&self.handle)
    }
    pub fn searchable(&self) -> bool {
        true
    }
    /// Read what is visible without changing anything.
    pub fn view(&self) -> Result<&File> {
        Ok(&self.handle)
    }
    pub fn visible(&self) -> Result<Option<&File>> {
        self.view().map(Some)
    }
    pub fn access(&self) -> Result<&File> {
        if self.closed && !self.for_restore {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
        }
        self.view()
    }
    pub fn acl(&self, _: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    pub fn chown(&self, _: Option<u32>, _: Option<u32>) -> Result<()> {
        Err(later("changing owners"))
    }
    pub fn set_modified(&self, time: Time) -> Result<()> {
        let seconds = time.seconds.checked_add(SECONDS_1601_TO_1970);
        let ticks = seconds
            .and_then(|n| n.checked_mul(TICKS_PER_SECOND))
            .and_then(|n| n.checked_add(i64::from(time.nanoseconds) / 100))
            // Zero and less have other meanings.
            .filter(|n| *n > 0)
            .ok_or("Windows cannot store this time")?;
        let info = FILE_BASIC_INFO {
            LastWriteTime: ticks,
            ..Default::default()
        };
        let writer = reopen_with(&self.handle, FILE_WRITE_ATTRIBUTES)?;
        Ok(set_information(&writer, FileBasicInfo, &info)?)
    }
    pub fn chmod(&self, _: u32) -> Result<()> {
        Err(later("Unix modes"))
    }
}
/// Record what only this system has.
pub fn capture(
    _: &File,
    _: &SystemAccounts,
    _: Fields,
    _: &mut Entry,
    _: &mut Vec<Notice>,
) -> Result<()> {
    Ok(())
}
/// Make a change that only this system has.
pub fn apply(change: &Change, f: &File) -> Result<()> {
    match change {
        Change::WindowsOwner(before, after) => rules::set_owner(f, before, after),
        _ => unreachable!("never planned on this system"),
    }
}
