//! Match stored components by filesystem lookup, never by guessing a
//! filesystem's Unicode normalization or case conversion rules.
#![forbid(unsafe_code)]
use crate::{
    Result,
    binding::{Evidence, Folder},
    native::Object,
    snapshot::display,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs::File,
    path::{Path, PathBuf},
};

type Key<'a> = (&'a Path, (u64, u64));

#[derive(Default)]
pub struct Spellings<'a> {
    // Only restore may briefly open a directory its owner cannot read.
    temporary: bool,
    first: HashMap<Key<'a>, &'a Path>,
    literal: HashMap<&'a Path, HashSet<OsString>>,
    previous: Option<&'a Path>,
    folder: Folder,
}

impl<'a> Spellings<'a> {
    pub fn new(temporary: bool) -> Self {
        Self {
            temporary,
            ..Self::default()
        }
    }
    // Two lookups of the same inode can represent different hard links.
    // Only enumerate the parent when we actually need to distinguish them.
    fn names(&mut self, root: &File, parent: &'a Path) -> Result<&HashSet<OsString>> {
        if let std::collections::hash_map::Entry::Vacant(slot) = self.literal.entry(parent) {
            let mut obj = Object::inspect(root, crate::relpath::or_top(parent))?;
            if self.temporary {
                obj.prepare()?;
            }
            let mut names = HashSet::new();
            crate::native::list(obj.access()?, |name, _| {
                names.insert(crate::native::listed(name).to_owned());
                Ok(true)
            })?;
            slot.insert(names);
        }
        Ok(&self.literal[parent])
    }

    // Snapshots can omit parent records. Check each prefix once that is not `seen`
    // by itself,
    // while traversing the component-ordered entry index.
    pub fn prefixes(
        &mut self,
        root: &File,
        p: &'a Path,
        seen: impl Fn(&Path) -> bool,
    ) -> Result<()> {
        for q in p.ancestors().skip(1) {
            if q.is_empty() || seen(q) || self.previous.is_some_and(|prev| prev.starts_with(q)) {
                break;
            }
            self.lookup(root, q)?;
        }
        self.previous = Some(p);
        Ok(())
    }

    pub fn lookup(&mut self, root: &File, p: &'a Path) -> Result<()> {
        // Missing or inaccessible historical entries are classified
        // by selection and binding inspection.
        self.folder
            .evidence(root, p)
            .map_or(Ok(()), |found| self.record(root, p, found))
    }

    pub fn record(&mut self, root: &File, p: &'a Path, found: Evidence) -> Result<()> {
        let Some(name) = p.file_name() else {
            return Ok(());
        };
        let parent = p.parent().unwrap();
        let key = (parent, found.node);
        if let Some(&other) = self.first.get(&key) {
            if other == p {
                return Ok(());
            }
            let names = self.names(root, parent)?;
            if !names.contains(name) || !names.contains(other.file_name().unwrap()) {
                return Err(
                    format!("{} and {}: spelling collision", display(other), display(p)).into(),
                );
            }
        } else {
            self.first.insert(key, p);
        }
        Ok(())
    }

    pub fn prefer(&mut self, root: &File, path: &mut PathBuf, obj: &Object) -> Result<()> {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let Some(&stored) = self.first.get(&(parent, obj.evidence.node)) else {
            return Ok(());
        };
        if stored != path {
            let name = stored.file_name().unwrap();
            // A literal sibling already accounts for this stored spelling.
            if !self.names(root, stored.parent().unwrap())?.contains(name) {
                path.pop();
                crate::relpath::push(path, name);
                if Object::inspect(root, path)?.evidence != obj.evidence {
                    return Err(format!("{}: directory entry changed", display(path)).into());
                }
            }
        }
        Ok(())
    }
}
