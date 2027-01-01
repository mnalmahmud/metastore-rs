#![forbid(unsafe_code)]
//! Store pending names for a whole traversal in one reusable buffer.
//! A directory iterator and its entries are released before descending.
use crate::{Result, file_id::FileId, native::Object, signals::Interrupts};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs::File,
    ops::Range,
    path::{Path, PathBuf},
};

#[derive(Default)]
pub struct Traversal {
    // Only restore may briefly open a directory its owner cannot read.
    lend_access: bool,
    names: Vec<u8>,
    ancestors: HashSet<(u64, u64)>,
}

struct Frame<T> {
    children: Range<usize>,
    id: FileId,
    state: T,
    empty: bool,
}

impl Traversal {
    pub fn new(lend_access: bool) -> Self {
        Self {
            lend_access,
            ..Self::default()
        }
    }
    // Keep a single path and one small frame per active ancestor. A skipped
    // object never reaches finish. A finished child can update its parent.
    pub fn postorder<T>(
        mut self,
        root: &Path,
        dirs_only: bool,
        mut inaccessible: impl FnMut(&Path, FileId) -> Result<()>,
        mut enter: impl FnMut(&mut PathBuf) -> Result<Option<(Object, T)>>,
        mut finish: impl FnMut(&Path, FileId, T, bool, Option<&mut T>) -> Result<()>,
    ) -> Result<()> {
        let mut stack: Vec<Frame<T>> = Vec::new();
        let mut path = root.to_owned();
        loop {
            Interrupts::check()?;
            let depth = stack.len();
            if let Some((mut obj, state)) = enter(&mut path)? {
                let id = obj.file_id;
                if obj.meta.is_dir() {
                    if !self.ancestors.insert(id.node) {
                        return Err("directory cycle".into());
                    }
                    let start = stack.last().map_or_default(|f| f.children.end);
                    if self.lend_access {
                        // What stays closed is reported below.
                        let _ = obj.ensure_readable();
                    }
                    // Windows can also refuse only when it comes to the list.
                    let listed = obj
                        .access()
                        .and_then(|dir| Ok((dir, self.list(dir, start, dirs_only)?)));
                    let children = match listed {
                        Ok((dir, range)) => {
                            if range.is_empty() {
                                range
                            } else {
                                // A read handle can enumerate names without
                                // granting lookup permission for children.
                                if crate::native::enterable(dir)? {
                                    range
                                } else {
                                    inaccessible(&path, id)?;
                                    start..start
                                }
                            }
                        }
                        Err(err) if crate::report::denied(err.as_ref()) => {
                            inaccessible(&path, id)?;
                            start..start
                        }
                        Err(err) => return Err(err),
                    };
                    stack.push(Frame {
                        empty: children.is_empty(),
                        children,
                        id,
                        state,
                    });
                } else {
                    finish(
                        &path,
                        id,
                        state,
                        false,
                        stack.last_mut().map(|f| &mut f.state),
                    )?;
                }
            }
            if stack.len() == depth {
                path.pop();
                if path.is_empty() {
                    path.push(".");
                }
            }
            // Descend to the next sibling or finalize exhausted ancestors.
            while let Some(frame) = stack.last_mut() {
                if let Some(name) = self.next(&mut frame.children)? {
                    if path == Path::new(".") {
                        path.clear();
                    }
                    crate::relpath::push(&mut path, &name);
                    break;
                }
                Interrupts::check()?;
                let done = stack.pop().unwrap();
                self.ancestors.remove(&done.id.node);
                finish(
                    &path,
                    done.id,
                    done.state,
                    done.empty,
                    stack.last_mut().map(|f| &mut f.state),
                )?;
                path.pop();
                if path.is_empty() {
                    path.push(".");
                }
            }
            if stack.is_empty() {
                return Ok(());
            }
            // The next iteration processes the child just appended.
        }
    }

    // Child lists start just beyond the parent list. Siblings reuse the
    // same space. Only the active ranges are ever read.
    fn list(&mut self, dir: &File, start: usize, dirs_only: bool) -> Result<Range<usize>> {
        self.names.truncate(start);
        crate::native::list(dir, |name, directory| {
            if directory || !dirs_only {
                let len = u32::try_from(name.len())?.to_le_bytes();
                self.names.try_reserve(len.len() + name.len())?;
                self.names.extend_from_slice(&len);
                self.names.extend_from_slice(name);
            }
            Ok(true)
        })?;
        Ok(start..self.names.len())
    }

    fn next(&self, range: &mut Range<usize>) -> Result<Option<OsString>> {
        let Some((len, rest)) = self.names[range.clone()].split_first_chunk() else {
            return Ok(None);
        };
        let name = &rest[..u32::from_le_bytes(*len) as usize];
        range.start += len.len() + name.len();
        Ok(Some(crate::native::listed(name).to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn child_lists_preserve_pending_siblings() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut walk = Traversal::default();
        for name in ["alpha", "beta", "gamma"] {
            let dir = temp.path().join(name);
            std::fs::create_dir(&dir)?;
            File::create(dir.join("leaf"))?;
        }
        let root = crate::native::open_directory(temp.path())?;
        let mut parents = walk.list(&root, 0, true)?;
        let mut seen = Vec::new();
        while let Some(name) = walk.next(&mut parents)? {
            let child = crate::native::open_directory(&temp.path().join(&name))?;
            let mut files = walk.list(&child, parents.end, false)?;
            assert_eq!(walk.next(&mut files)?.unwrap(), "leaf");
            assert!(walk.next(&mut files)?.is_none());
            seen.push(name);
        }
        seen.sort();
        assert_eq!(seen, ["alpha", "beta", "gamma"]);
        Ok(())
    }
}
