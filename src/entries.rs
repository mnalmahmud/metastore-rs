//! Validated entry bodies stay in a private, seekable spool. Only the
//! path index and the records currently being processed need to be resident.
#![forbid(unsafe_code)]
use crate::{
    Result,
    attributes::Space,
    entry::{Entry, Kind},
    signals::Interrupts,
    snapshot::{below, display, in_scope},
};
use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tempfile::{SpooledTempFile, spooled_tempfile};

const RESIDENT_BYTES: usize = 4 << 20;
struct Slot {
    offset: u64,
    len: usize,
    kind: Kind,
    private: bool,
}
pub struct Entries {
    index: crate::path_index::Paths<Slot>,
    /// Entries whose names this system misreads. They are only kept for others.
    misread: Vec<Entry>,
    /// The folders above, if these are only some of the entries.
    above: Vec<Entry>,
    /// How many lines the first one leaves out.
    pub left_out: usize,
    data: Mutex<Spool>,
}
struct Spool {
    file: SpooledTempFile,
    end: u64,
    /// Whether the file stands at its end, so the next record needs no seek.
    at_end: bool,
}
impl Entries {
    pub fn new() -> Self {
        Self::with_limit(RESIDENT_BYTES)
    }
    fn with_limit(limit: usize) -> Self {
        Self {
            index: Default::default(),
            misread: vec![],
            above: vec![],
            left_out: 0,
            data: Mutex::new(Spool {
                file: spooled_tempfile(limit),
                end: 0,
                at_end: true,
            }),
        }
    }
    pub fn len(&self) -> usize {
        self.index.len()
    }
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &Path> + ExactSizeIterator {
        self.index.iter().map(|(p, _)| p)
    }
    pub fn contains_key(&self, p: &Path) -> bool {
        self.index.contains_key(p)
    }
    pub fn kind(&self, p: &Path) -> Option<Kind> {
        self.index.get(p).map(|s| s.kind)
    }
    pub fn directory(&self, p: &Path) -> bool {
        self.kind(p) == Some(Kind::Dir)
    }
    pub fn has_private(&self) -> bool {
        self.index.iter().any(|(_, s)| s.private) || self.misread.iter().any(is_private)
    }
    pub fn load(&self, p: &Path) -> Result<Entry> {
        Interrupts::check()?;
        let slot = self.index.get(p).ok_or("missing indexed entry")?;
        let mut data = self.data.lock().map_err(|_| "entry spool unavailable")?;
        data.at_end = false;
        data.file.seek(SeekFrom::Start(slot.offset))?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(slot.len)?;
        bytes.resize(slot.len, 0);
        data.file.read_exact(&mut bytes)?;
        drop(data);
        Ok(serde_json::from_slice(&bytes)?)
    }
    /// Keep only these paths and everything below them.
    pub fn within(&self, roots: &[PathBuf], dir: &Path) -> Result<Self> {
        let mut kept = Self::new();
        for p in self.keys().filter(|p| in_scope(roots, p)) {
            kept.insert(p.to_owned(), &self.load(p)?)?;
        }
        let above = self.keys().filter(|p| {
            let holds = |root: &PathBuf| root.starts_with(p) || *p == Path::new(".");
            !in_scope(roots, p) && roots.iter().any(holds)
        });
        kept.above = above.map(|p| self.load(p)).collect::<Result<_>>()?;
        kept.misread.clone_from(&self.misread);
        kept.misread_within(roots);
        for root in roots {
            let misread = |e: &Entry| below(std::slice::from_ref(root), e.path.bytes());
            if root != Path::new(".") && !kept.covers(root) && !kept.misread.iter().any(misread) {
                let reason = match dir.join(root).symlink_metadata() {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => "no such file",
                    _ => "not in the snapshot",
                };
                return Err(format!("{}: {reason}", display(root)).into());
            }
        }
        Ok(kept)
    }
    /// What is recorded for this folder, also if it is only above these entries.
    #[cfg(any(windows, test))]
    pub fn folder(&self, p: &Path) -> Result<Option<Entry>> {
        if self.contains_key(p) {
            return self.load(p).map(Some);
        }
        Ok(self.above.iter().find(|e| e.path.path() == p).cloned())
    }
    /// Something that is not a folder, but has paths below it or is the top. The
    /// index has what is in a folder right after it.
    pub fn misplaced(&self) -> Option<&Path> {
        let mut before = None;
        self.keys().find_map(|p| {
            let above = before.replace(p).filter(|q| p.starts_with(q));
            let top = (p == Path::new(".")).then_some(p);
            above.or(top).filter(|p| !self.directory(p))
        })
    }
    /// Whether the path or anything below it is recorded.
    pub fn covers(&self, p: &Path) -> bool {
        self.contains_key(p) || self.index.has_descendant(p)
    }
    fn misread_within(&mut self, roots: &[PathBuf]) {
        self.misread.retain(|e| below(roots, e.path.bytes()));
    }
    pub fn misread(&self) -> &[Entry] {
        &self.misread
    }
    /// Keep an entry that this system cannot use.
    pub fn keep_misread(&mut self, e: Entry) {
        self.misread.push(e);
    }
    /// Whether no file has the name of one of its folders.
    pub fn fits(&self, misread: &Entry) -> bool {
        let path = misread.path.bytes();
        let ends = (0..path.len()).filter(|&n| path[n] == b'/');
        // A name that is impossible here belongs to no file here.
        let mut folders = ends.filter_map(|n| crate::bytes::os_str(&path[..n]).ok());
        folders.all(|q| self.kind(q.as_ref()).is_none_or(|kind| kind == Kind::Dir))
    }
    pub fn insert(&mut self, p: PathBuf, e: &Entry) -> Result<()> {
        Interrupts::check()?;
        let private = is_private(e);
        let data = self.data.get_mut().map_err(|_| "entry spool unavailable")?;
        let bytes = serde_json::to_vec(e)?;
        let offset = data.end;
        // A failed write leaves the position unknown.
        if !std::mem::replace(&mut data.at_end, false) {
            data.file.seek(SeekFrom::Start(offset))?;
        }
        data.file.write_all(&bytes)?;
        data.end += bytes.len() as u64;
        data.at_end = true;
        // Publish the new offset only once the entire record has been written.
        self.index.insert(
            p,
            Slot {
                offset,
                len: bytes.len(),
                kind: e.kind,
                private,
            },
        );
        Ok(())
    }
}
fn is_private(e: &Entry) -> bool {
    // Confirmed absence of capabilities reveals nothing privileged.
    e.security.labels.values().any(Option::is_some)
        || e.windows.iter().chain(&e.permissions).any(|v| v.logs())
        || matches!(e.security.capabilities, Some(Some(_)))
        || [Space::Trusted, Space::System]
            .into_iter()
            .any(|space| e.xattrs.get(space).is_some_and(|v| !v.is_empty()))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::attributes::Namespace;
    #[test]
    fn folders_above_a_part_are_still_known() -> Result<()> {
        let mut entries = Entries::new();
        for (path, kind) in [
            (".", Kind::Dir),
            ("a", Kind::Dir),
            ("a/b", Kind::File),
            ("c", Kind::Dir),
        ] {
            entries.insert(path.into(), &Entry::new(path.as_ref(), kind)?)?;
        }
        let part = entries.within(&["a/b".into()], Path::new("/"))?;
        assert_eq!(Vec::from_iter(part.keys()), [Path::new("a/b")]);
        for (path, known) in [(".", true), ("a", true), ("a/b", true), ("c", false)] {
            assert_eq!(part.folder(path.as_ref())?.is_some(), known, "{path}");
        }
        Ok(())
    }
    #[test]
    fn forced_spill_preserves_order_and_replacements() -> Result<()> {
        let mut entries = Entries::with_limit(64);
        let entry = |path: &str, kind| Entry::new(Path::new(path), kind);
        for (path, kind) in [("a", Kind::Dir), ("a/b", Kind::File), ("a-b", Kind::File)] {
            entries.insert(path.into(), &entry(path, kind)?)?;
        }
        assert!(entries.data.lock().unwrap().file.is_rolled());
        assert!(!entries.has_private());
        let mut changed = entry("a/b", Kind::File)?;
        let values = [(b"a".to_vec(), vec![0])].into();
        changed
            .xattrs
            .insert(Space::Trusted, Namespace::partial(values)?);
        entries.insert("a/b".into(), &changed)?;
        assert!(entries.has_private());
        // Only root sees what is logged.
        let mut logged = entry("a", Kind::Dir)?;
        logged.permissions = Some(crate::perms_json::sample::unix(serde_json::json!([
            {"who":"everyone","log":["read"],"on":["success"]}, "rwx------"
        ])));
        assert!(is_private(&logged));
        let mut dump = vec![];
        crate::snapshot::write(
            &crate::snapshot::Header::new(false),
            crate::fields::Fields::ALL,
            &entries,
            &mut dump,
        )?;
        let (_, parsed) = crate::snapshot::parse(&dump[..])?;
        assert_eq!(parsed.load(Path::new("a/b"))?, changed);
        assert!(parsed.directory(Path::new("a")));
        Ok(())
    }
}
