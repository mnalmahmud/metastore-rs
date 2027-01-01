//! One locking and replacement procedure for every system. The native
//! modules supply access lists, the creation mask and safe opens.
#![forbid(unsafe_code)]
use crate::{
    Result,
    file_id::{FileId, FileStat},
    native::{self, change_mode, observe},
    permission_plan::ACCESS,
    report::warn,
    rules,
    signals::Interrupts,
};
use std::{
    fs::File,
    io::{self, Read, Seek},
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
pub enum Publication {
    Published,
    Unchanged,
}
type Id = (u64, u64);
fn id(f: &File) -> io::Result<Id> {
    Ok(FileId::read(f)?.node)
}
fn lookup(dir: &File, name: &Path) -> Result<Option<Id>> {
    match native::file_id_at(dir, name) {
        Ok(found) => Ok(Some(found.node)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}
fn mode(f: &File) -> io::Result<u32> {
    Ok(observe(f)?.1.mode & 0o7777)
}
/// What a command does with the snapshot file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    Read,
    /// Replace it, which takes the lock.
    Replace,
    /// Only keep it out of what is recorded.
    LeaveOut,
}
/// Replacing one name of a file would leave the others behind.
fn single(file: File) -> Result<File> {
    if observe(&file)?.1.links != 1 {
        return Err("expected a file with a single link for writing".into());
    }
    Ok(file)
}
// An inherited default ACL can only make a new snapshot stricter. The
// candidate already carries it, and its named entries are removed later.
fn ordinary_mode(parent: &File, initial: u32, mask: u32) -> Result<u32> {
    let permitted = 0o666 & !mask;
    if native::inherits_acl(parent)? {
        return Ok(permitted & initial & 0o600);
    }
    Ok((permitted & 0o066) | (permitted & initial & 0o600))
}
/// Without an answer, the new snapshot is private and a message says so.
fn mask_or_private(probed: Result<u32>, name: &Path) -> u32 {
    probed.unwrap_or_else(|_| {
        let text = "only you can read it, as the umask is unknown. Use chmod to change that";
        warn(Some(name), text);
        0o077
    })
}
/// The access list of the snapshot file itself.
#[derive(PartialEq, Eq)]
enum OwnAcl {
    Posix(Vec<u8>),
    Rules(rules::Acl),
}
impl OwnAcl {
    fn read(f: &File) -> Result<Option<Self>> {
        Ok(match rules::current_acl(f)? {
            Some(acl) => Some(Self::Rules(acl)),
            None => native::attribute(f, ACCESS)?.map(Self::Posix),
        })
    }
    fn write(&self, f: &File) -> Result<()> {
        match self {
            Self::Posix(raw) => native::put_attribute(f, ACCESS, Some(raw)),
            Self::Rules(acl) => acl.write(f, false),
        }
    }
    /// Leave only what the mode says.
    fn clear(self, f: &File) -> Result<()> {
        match self {
            Self::Posix(_) => native::put_attribute(f, ACCESS, None),
            Self::Rules(_) => rules::clear(f),
        }
    }
}
struct Candidate<'a> {
    parent: &'a File,
    name: PathBuf,
    file: File,
    id: Id,
}
impl<'a> Candidate<'a> {
    fn new(parent: &'a File) -> Result<Self> {
        for n in 0..256 {
            let name = PathBuf::from(format!(".metastore.{}.{}", std::process::id(), n));
            match native::create_file(parent, &name) {
                Ok(file) => {
                    let id = id(&file)?;
                    return Ok(Self {
                        parent,
                        name,
                        file,
                        id,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err("no free private snapshot name".into())
    }
    fn verify(&self) -> Result<()> {
        if lookup(self.parent, &self.name)? != Some(self.id) || observe(&self.file)?.1.links != 1 {
            return Err("snapshot candidate replaced".into());
        }
        Ok(())
    }
}
impl Drop for Candidate<'_> {
    fn drop(&mut self) {
        if self.verify().is_ok()
            && let Err(e) = native::remove_file(self.parent, &self.name)
        {
            warn(None, format_args!("cannot remove a temporary file: {e}"));
        }
    }
}
#[derive(PartialEq, Eq)]
struct Stamp {
    seen: FileStat,
    flags: Option<u32>,
    acl: Option<OwnAcl>,
}
impl Stamp {
    fn read(f: &File) -> Result<Self> {
        let acl = OwnAcl::read(f)?;
        let mut seen = observe(f)?.1;
        let mut flags = None;
        // UFS may advance ctime during an otherwise read-only ACL inspection.
        // Compare what else it would have shown instead.
        if cfg!(target_os = "freebsd") {
            seen.changed = (0, 0);
            flags = crate::flag_bits::read(f)?;
        }
        Ok(Self { seen, flags, acl })
    }
}
pub struct Destination {
    dir: File,
    name: PathBuf,
    lock: Option<File>,
    lock_id: Option<Id>,
    lock_dir: File,
    /// The folders of the snapshot and of its lock.
    folders: [Id; 2],
    lock_name: PathBuf,
    pub reserved: Vec<PathBuf>,
    pub original: Option<File>,
    prior: Option<Id>,
    stamp: Option<Stamp>,
}
impl Destination {
    pub fn open(p: &Path, usage: Usage) -> Result<Self> {
        let writer = usage == Usage::Replace;
        let base = crate::relpath::parent_of(p).canonicalize()?;
        let dir = native::open_directory(&base)?;
        let name = PathBuf::from(p.file_name().ok_or("invalid snapshot path")?);
        let (lock_base, lock_name) = crate::selection::lock_location(&base, name.as_os_str())?;
        let lock_dir = native::open_directory(&lock_base)?;
        let reserved = vec![base.join(&name), lock_base.join(&lock_name)];
        let lock = if writer {
            let handle = match native::create_file(&lock_dir, &lock_name) {
                Ok(f) => {
                    // A lock made with sudo must not lock out the owner.
                    // Without this the lock still works, so ignore a refusal.
                    let _ = native::give_to_owner(&f, &lock_dir);
                    f
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    // NFS grants an exclusive lock only on a writable handle.
                    native::open_regular(&lock_dir, &lock_name, true)
                        .and_then(|f| single(f.ok_or("file disappeared")?))
                        .map_err(|err| {
                            let path = lock_base.join(&lock_name);
                            format!("cannot open the lock {}: {err}", path.display())
                        })?
                }
                Err(err) => return Err(err.into()),
            };
            loop {
                Interrupts::check()?;
                if native::try_lock(&handle)? {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            if lookup(&lock_dir, &lock_name)? != Some(id(&handle)?) {
                return Err("lock replaced".into());
            }
            Some(handle)
        } else {
            None
        };
        let prior = lookup(&dir, &name)?;
        let mut stamp = None;
        let file = match usage {
            Usage::LeaveOut => None,
            Usage::Read => native::open_regular(&dir, &name, false)?,
            Usage::Replace => native::open_regular(&dir, &name, false)?
                .map(single)
                .transpose()?,
        };
        let original = if let Some(f) = file {
            let (found, before) = observe(&f)?;
            if writer {
                stamp = Some(Stamp::read(&f)?);
            }
            let mut tmp = tempfile::tempfile()?;
            copy_snapshot(&f, &tmp)?;
            let mut changed = before.changed != observe(&f)?.1.changed;
            // FreeBSD can advance ctime on a read. Compare the pinned
            // file against the private replay on that path, without
            // requiring an ordinary reader to inspect the destination ACL.
            if changed && cfg!(target_os = "freebsd") {
                let stable = || -> io::Result<bool> {
                    let now = observe(&f)?.1;
                    Ok((now.len, now.modified) == (before.len, before.modified))
                };
                changed = !stable()? || !equal(&f, &tmp)? || !stable()?;
            }
            if prior != Some(found.node) || changed || writer && stamp != Some(Stamp::read(&f)?) {
                return Err("snapshot changed during copy".into());
            }
            tmp.rewind()?;
            Some(tmp)
        } else {
            None
        };
        Ok(Self {
            folders: [id(&dir)?, id(&lock_dir)?],
            lock_id: lock.as_ref().map(id).transpose()?,
            dir,
            name,
            lock,
            lock_dir,
            lock_name,
            reserved,
            original,
            prior,
            stamp,
        })
    }
    pub fn is_snapshot_or_lock(&self, id: Id) -> bool {
        self.prior == Some(id) || self.lock_id == Some(id)
    }
    /// Whether writing the snapshot or its lock changes the time of this folder.
    pub fn touches(&self, folder: Id) -> bool {
        self.folders.contains(&folder)
    }
    fn check_lock(&self) -> Result<()> {
        let (lock, seen) = observe(self.lock.as_ref().ok_or("writer lock required")?)?;
        if seen.links != 1 || lookup(&self.lock_dir, &self.lock_name)? != Some(lock.node) {
            return Err("lock changed".into());
        }
        Ok(())
    }
    fn check(&self) -> Result<Option<File>> {
        self.check_lock()?;
        let current = native::open_regular(&self.dir, &self.name, false)?
            .map(single)
            .transpose()?;
        match (&current, &self.original) {
            (Some(f), Some(old)) => {
                if Some(id(f)?) != self.prior {
                    return Err("snapshot inode changed".into());
                }
                if Some(Stamp::read(f)?) != self.stamp {
                    return Err("snapshot metadata changed".into());
                }
                if !equal(f, old)? {
                    return Err("snapshot contents changed".into());
                }
                if observe(f)?.1.links != 1
                    || Some(Stamp::read(f)?) != self.stamp
                    || lookup(&self.dir, &self.name)? != self.prior
                {
                    return Err("snapshot changed during comparison".into());
                }
            }
            (None, None) if self.prior.is_none() => (),
            _ => return Err("destination changed".into()),
        }
        self.check_lock()?;
        Ok(current)
    }
    pub fn publish(&self, bytes: &File, private: bool) -> Result<Publication> {
        self.publish_with(
            bytes,
            private,
            |from, to| native::rename(&self.dir, from, to),
            native::sync_directory,
        )
    }
    fn publish_with(
        &self,
        bytes: &File,
        private: bool,
        rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<Publication> {
        Interrupts::check()?;
        let prior = self.check()?;
        let mut mode = 0o600;
        let mut expected_acl = None;
        if let Some(old) = &prior {
            let live = self::mode(old)?;
            mode = live & if private { 0o600 } else { 0o777 };
            let existing_acl = OwnAcl::read(old)?;
            // What only root can see must not stay with somebody else.
            let foreign = private && native::is_root() && observe(old)?.1.uid != 0;
            let adequate = !private || existing_acl.is_none() && !foreign;
            if !private {
                expected_acl = existing_acl;
            }
            if adequate && mode == live && equal(old, bytes)? {
                self.check()?;
                return Ok(Publication::Unchanged);
            }
        }
        crate::open_file_limit::require_handles(&self.dir, 2)?;
        let tmp = Candidate::new(&self.dir)?;
        let meta = observe(&tmp.file)?.1;
        if let Some(old) = prior {
            let old = observe(&old)?.1;
            if private && meta.uid == 0 && old.uid != 0 {
                // As for a first save, only root may see what only root can read.
                warn(
                    Some(&self.name),
                    "now belongs to root, as it says what only root may see",
                );
            } else if (meta.uid, meta.gid) != (old.uid, old.gid) {
                // The candidate is still empty and private.
                native::chown(&tmp.file, old.uid, old.gid)
                    .map_err(|e| format!("cannot preserve snapshot ownership: {e}"))?;
            }
        } else if private {
            mode &= meta.mode;
        } else {
            // One made with sudo must not lock out the owner either. A private
            // one stays with root, as it shows what only root can see.
            let _ = native::give_to_owner(&tmp.file, &self.dir);
            let mask = mask_or_private(native::probe_umask(), &self.name);
            mode = ordinary_mode(&self.dir, meta.mode, mask)?;
            expected_acl = native::new_rules().map(OwnAcl::Rules);
        }
        if let Some(acl) = OwnAcl::read(&tmp.file)? {
            acl.clear(&tmp.file)?;
        }
        change_mode(&tmp.file, mode & 0o600)?;
        if OwnAcl::read(&tmp.file)?.is_some() || self::mode(&tmp.file)? != mode & 0o600 {
            return Err("snapshot candidate is not private".into());
        }
        tmp.verify()?;
        copy_snapshot(bytes, &tmp.file)?;
        change_mode(&tmp.file, mode)?;
        if let Some(acl) = &expected_acl {
            acl.write(&tmp.file)?;
        }
        if self::mode(&tmp.file)? != mode {
            return Err("snapshot mode mismatch".into());
        }
        if OwnAcl::read(&tmp.file)? != expected_acl {
            return Err("snapshot ACL mismatch".into());
        }
        tmp.file.sync_all()?;
        self.check()?;
        tmp.verify()?;
        Interrupts::check()?;
        if let Err(err) = rename(&tmp.name, &self.name) {
            match lookup(&self.dir, &self.name) {
                Ok(Some(id)) if id == tmp.id && equal(&tmp.file, bytes).unwrap_or(false) => (),
                Ok(id) if id == self.prior && self.check().is_ok() && tmp.verify().is_ok() => {
                    return Err(format!("destination unchanged: {err}").into());
                }
                _ => return Err(format!("publication uncertain: {err}").into()),
            }
        }
        sync(&self.dir).map_err(|e| format!("published, durability uncertain: {e}"))?;
        Interrupts::check().map_err(|e| format!("published and synchronized, {e}"))?;
        Ok(Publication::Published)
    }
}

fn copy_snapshot(mut source: &File, mut target: &File) -> io::Result<()> {
    use io::Write;
    source.rewind()?;
    let mut remaining = source.metadata()?.len();
    let mut buf = [0; 65536];
    while remaining > 0 {
        crate::signals::Interrupts::check()?;
        let n = remaining.min(buf.len() as u64) as usize;
        source.read_exact(&mut buf[..n])?;
        target.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    if source.read(&mut buf[..1])? != 0 {
        return Err(io::Error::other("snapshot grew during copy"));
    }
    Ok(())
}
fn equal(mut a: &File, mut b: &File) -> Result<bool> {
    a.rewind()?;
    b.rewind()?;
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let mut x = [0; 16384];
    let mut y = [0; 16384];
    loop {
        crate::signals::Interrupts::check()?;
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(b.read(&mut y)? == 0);
        }
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
    }
}

#[cfg(test)]
#[path = "storage_tests.rs"]
mod tests;
