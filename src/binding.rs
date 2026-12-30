//! What identifies an object, what `stat` shows of it, and the pairing of an
//! object with the directory it was found in.
#![forbid(unsafe_code)]
use crate::{
    Result,
    entry::Kind,
    native::{Object, evidence_at, observe, parent},
};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

// Birth time is stable across chmod, xattr and ownership changes. Some
// filesystems omit it, so keep absence distinct from the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub node: (u64, u64),
    pub mount: u64,
    pub birth: Option<(i64, u32)>,
    /// The file type as in a Unix mode.
    pub kind: u32,
}
impl Evidence {
    pub fn read(handle: &File) -> io::Result<Self> {
        observe(handle).map(|(evidence, _)| evidence)
    }
    /// Whether this is still the same object. macOS, FreeBSD and some network
    /// drives move the birth back when a file gets an older time. A new file is
    /// always born later.
    pub fn is(self, live: Self) -> bool {
        let birth = match (self.birth, live.birth) {
            (Some(then), Some(now)) if now < then => live.birth,
            _ => self.birth,
        };
        Self { birth, ..self } == live
    }
}
/// The parts of `stat` that planning and change detection use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u64,
    pub len: u64,
    pub changed: (i64, i64),
    pub modified: (i64, i64),
}
impl Observation {
    fn is(&self, kind: Kind) -> bool {
        Kind::from_mode(self.mode).is_ok_and(|found| found == kind)
    }
    pub fn is_dir(&self) -> bool {
        self.is(Kind::Dir)
    }
    pub fn is_file(&self) -> bool {
        self.is(Kind::File)
    }
    pub fn is_symlink(&self) -> bool {
        self.is(Kind::Symlink)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub parent: Evidence,
    pub target: Evidence,
}
impl Binding {
    // Resolve the last component through the same parent whose identity
    // we record. A replacement parent can contain a link to the old inode.
    pub fn inspect(root: &File, path: &Path) -> io::Result<(Self, Object)> {
        Folder::default().inspect(root, path)
    }
    pub fn reopen(self, root: &File, path: &Path) -> Result<Object> {
        let (binding, obj) = Self::inspect(root, path)?;
        if !self.parent.is(binding.parent) || !self.target.is(binding.target) {
            return Err("parent or target replaced".into());
        }
        Ok(obj)
    }
}

/// The directory opened last, for passes that visit siblings in a row. Only
/// for looking. Every change first reopens its object from the root.
#[derive(Default)]
pub struct Folder(Option<(PathBuf, File, Evidence)>);
impl Folder {
    fn open(&mut self, root: &File, path: &Path) -> io::Result<(&File, Evidence)> {
        let name = path.parent().unwrap_or(Path::new(""));
        if self.0.as_ref().is_none_or(|(open, ..)| open != name) {
            let dir = parent(root, path)?;
            let evidence = Evidence::read(&dir)?;
            self.0 = Some((name.to_owned(), dir, evidence));
        }
        let (_, dir, evidence) = self.0.as_ref().expect("an open directory");
        Ok((dir, *evidence))
    }
    pub fn inspect(&mut self, root: &File, path: &Path) -> io::Result<(Binding, Object)> {
        let (dir, parent) = self.open(root, path)?;
        let obj = Object::inspect(dir, last(path))?;
        let target = obj.evidence;
        Ok((Binding { parent, target }, obj))
    }
    /// Look an object up without opening it.
    pub fn evidence(&mut self, root: &File, path: &Path) -> io::Result<Evidence> {
        let (dir, _) = self.open(root, path)?;
        evidence_at(dir, last(path))
    }
}
fn last(path: &Path) -> &Path {
    path.file_name().map_or(Path::new("."), Path::new)
}
