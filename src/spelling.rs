//! Match stored components by filesystem lookup, never by guessing a
//! filesystem's Unicode normalization or case conversion rules. Only to tell the
//! hard links of one file apart, which no lookup can, compare without either.
#![forbid(unsafe_code)]
use crate::{
    Result,
    file_id::{FileId, Folder},
    native::Object,
    snapshot::display,
};
use gix::utils::str::precompose;
use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs::File,
    path::{Path, PathBuf},
};

type Key<'a> = (&'a Path, (u64, u64));

#[derive(Default)]
pub struct Spellings<'a> {
    // Only restore may briefly open a directory its owner cannot read.
    lend_access: bool,
    first: HashMap<Key<'a>, &'a Path>,
    /// For files with several recorded names, which name in the folder is whose.
    links: HashMap<(&'a Path, OsString), &'a Path>,
    literal: HashMap<&'a Path, Option<HashSet<OsString>>>,
    previous: Option<&'a Path>,
    folder: Folder,
}

/// The name in the folder that this one means there.
fn literal<'n>(names: &'n HashSet<OsString>, name: &OsStr) -> Option<&'n OsString> {
    let folded = |name: &OsStr| precompose(name.to_string_lossy()).to_lowercase();
    names.get(name).or_else(|| {
        let wanted = folded(name);
        names.iter().find(|name| folded(name) == wanted)
    })
}

impl<'a> Spellings<'a> {
    pub fn new(lend_access: bool) -> Self {
        Self {
            lend_access,
            ..Self::default()
        }
    }
    // Two lookups of the same inode can represent different hard links.
    // Only enumerate the parent when we actually need to distinguish them. Without
    // permission to do so there is nothing, and each name counts as it is written.
    fn names(&mut self, root: &File, parent: &'a Path) -> Result<Option<&HashSet<OsString>>> {
        if let std::collections::hash_map::Entry::Vacant(slot) = self.literal.entry(parent) {
            let mut obj = Object::inspect(root, crate::relpath::or_top(parent))?;
            if self.lend_access {
                let _ = obj.ensure_readable();
            }
            let mut names = HashSet::new();
            let listed = obj.access().and_then(|dir| {
                crate::native::list(dir, |name, _| {
                    names.insert(crate::native::listed(name).to_owned());
                    Ok(true)
                })
            });
            slot.insert(match listed {
                Err(err) if crate::report::denied(err.as_ref()) => None,
                listed => listed.map(|()| Some(names))?,
            });
        }
        Ok(self.literal[parent].as_ref())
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
        // by selection and inspection.
        self.folder
            .file_id(root, p)
            .map_or(Ok(()), |found| self.record(root, p, found))
    }

    pub fn record(&mut self, root: &File, p: &'a Path, found: FileId) -> Result<()> {
        let (Some(parent), Some(_)) = (p.parent(), p.file_name()) else {
            return Ok(());
        };
        let key = (parent, found.node);
        if let Some(&other) = self.first.get(&key) {
            if other == p {
                return Ok(());
            }
            for q in [other, p] {
                let name = q.file_name().unwrap();
                let Some(names) = self.names(root, parent)? else {
                    return Ok(());
                };
                let taken = match literal(names, name).cloned() {
                    Some(name) => self.links.insert((parent, name), q).is_some_and(|o| o != q),
                    None => true,
                };
                if taken {
                    return Err(format!(
                        "{} and {}: spelling collision",
                        display(other),
                        display(p)
                    )
                    .into());
                }
            }
        } else {
            self.first.insert(key, p);
        }
        Ok(())
    }

    pub fn prefer(&mut self, root: &File, path: &mut PathBuf, obj: &Object) -> Result<()> {
        let (Some(parent), Some(own)) = (path.parent(), path.file_name()) else {
            return Ok(());
        };
        let Some(&first) = self.first.get(&(parent, obj.file_id.node)) else {
            return Ok(());
        };
        if first == path {
            return Ok(());
        }
        let own = own.to_owned();
        let known = self.links.get(&(parent, own.clone()));
        let stored = *known.unwrap_or(&first);
        if stored != path {
            let name = stored.file_name().unwrap();
            // The link count of a folder says how many are in it.
            let single = obj.meta.is_dir() || obj.meta.links < 2;
            // A literal sibling already accounts for this stored spelling, and
            // another hard link can be the one that it means.
            let names = self.names(root, stored.parent().unwrap())?;
            if names.is_some_and(|names| {
                !names.contains(name) && (single || literal(names, name) == Some(&own))
            }) {
                path.pop();
                crate::relpath::push(path, name);
                if Object::inspect(root, path)?.file_id != obj.file_id {
                    return Err(format!("{}: directory entry changed", display(path)).into());
                }
            }
        }
        Ok(())
    }
}
