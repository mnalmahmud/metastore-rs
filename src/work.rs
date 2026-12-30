//! Queued work names an entry by its position in the immutable path index
//! and keeps the binding observed for it.
#![forbid(unsafe_code)]
use crate::{Result, binding::Binding, entries::Entries, signals::Interrupts};
use std::path::Path;

#[derive(Default)]
pub struct Work(Vec<(usize, Option<Binding>)>);
impl Work {
    // Every admitted row can produce at most one finalization row. Secure
    // the memory and descriptors before creating parents.
    pub fn finalization(&self, root: &std::fs::File) -> Result<Self> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(self.0.len())?;
        if !self.0.is_empty() {
            crate::budget::require_handles(root, 4)?;
        }
        Ok(Self(rows))
    }
    pub fn push(&mut self, index: usize, binding: Option<Binding>) {
        self.0.push((index, binding));
    }
    /// Pair the queued positions with their paths in one forward pass.
    pub fn replay<'a>(
        &self,
        entries: &'a Entries,
    ) -> impl Iterator<Item = Result<(usize, &'a Path, Option<Binding>)>> {
        let mut paths = entries.keys();
        let mut next = 0;
        self.0.iter().map(move |&(index, binding)| {
            Interrupts::check()?;
            let skip = index.checked_sub(next).ok_or("unordered work")?;
            next = index + 1;
            let path = paths.nth(skip).ok_or("missing work entry")?;
            Ok((index, path, binding))
        })
    }
    /// The same pass from the last entry to the first.
    pub fn replay_back<'a>(
        &self,
        entries: &'a Entries,
    ) -> impl Iterator<Item = Result<(&'a Path, Option<Binding>)>> {
        let mut paths = entries.keys();
        let mut end = entries.len();
        self.0.iter().rev().map(move |&(index, binding)| {
            Interrupts::check()?;
            let skip = end.checked_sub(index + 1).ok_or("unordered work")?;
            end = index;
            let path = paths.nth_back(skip).ok_or("missing work entry")?;
            Ok((path, binding))
        })
    }
}
pub enum Comparison {
    Missing,
    /// Something else has the name now.
    Other(crate::entry::Kind),
    Present(Binding),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{Entry, Kind};
    #[test]
    fn sparse_positions_replay_in_both_directions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = crate::native::open_directory(temp.path())?;
        let (id, _) = Binding::inspect(&root, Path::new("."))?;
        let mut entries = Entries::new();
        for name in ["a", "a-b", "a/b", "b", "b/c", "c"] {
            entries.insert(name.into(), &Entry::new(name.as_ref(), Kind::Dir)?)?;
        }
        let mut work = Work::default();
        work.push(1, Some(id));
        work.push(2, None);
        work.push(4, Some(id));
        let forward = work.replay(&entries).collect::<Result<Vec<_>>>()?;
        assert_eq!(
            forward,
            [
                (1, Path::new("a/b"), Some(id)),
                (2, Path::new("a-b"), None),
                (4, Path::new("b/c"), Some(id))
            ]
        );
        let back = work.replay_back(&entries).collect::<Result<Vec<_>>>()?;
        assert!(
            back.into_iter()
                .eq(forward.iter().rev().map(|r| (r.1, r.2)))
        );
        Ok(())
    }
}
