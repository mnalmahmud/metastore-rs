//! The entries that a pass still has to visit, by their position in the immutable
//! path index, with the IDs observed for each.
#![forbid(unsafe_code)]
use crate::{Result, entries::Entries, file_id::PathIds, signals::Interrupts};
use std::path::Path;

#[derive(Default)]
pub struct Positions(Vec<(usize, Option<PathIds>)>);
impl Positions {
    // Every admitted row can produce at most one finalization row. Secure
    // the memory and descriptors before creating parents.
    pub fn finalization(&self, root: &std::fs::File) -> Result<Self> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(self.0.len())?;
        if !self.0.is_empty() {
            crate::open_file_limit::require_handles(root, 4)?;
        }
        Ok(Self(rows))
    }
    pub fn push(&mut self, index: usize, ids: Option<PathIds>) {
        self.0.push((index, ids));
    }
    /// Pair the positions with their paths in one forward pass.
    pub fn replay<'a>(
        &self,
        entries: &'a Entries,
    ) -> impl Iterator<Item = Result<(usize, &'a Path, Option<PathIds>)>> {
        let mut paths = entries.keys();
        let mut next = 0;
        self.0.iter().map(move |&(index, ids)| {
            Interrupts::check()?;
            let skip = index.checked_sub(next).ok_or("unordered work")?;
            next = index + 1;
            let path = paths.nth(skip).ok_or("missing work entry")?;
            Ok((index, path, ids))
        })
    }
    /// The same pass from the last entry to the first.
    pub fn replay_back<'a>(
        &self,
        entries: &'a Entries,
    ) -> impl Iterator<Item = Result<(&'a Path, Option<PathIds>)>> {
        let mut paths = entries.keys();
        let mut end = entries.len();
        self.0.iter().rev().map(move |&(index, ids)| {
            Interrupts::check()?;
            let skip = end.checked_sub(index + 1).ok_or("unordered work")?;
            end = index;
            let path = paths.nth_back(skip).ok_or("missing work entry")?;
            Ok((path, ids))
        })
    }
}
pub enum Comparison {
    Missing,
    /// Something else has the name now.
    Other(crate::entry::Kind),
    Present(PathIds),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{Entry, Kind};
    #[test]
    fn sparse_positions_replay_in_both_directions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = crate::native::open_directory(temp.path())?;
        let (id, _) = PathIds::inspect(&root, Path::new("."))?;
        let mut entries = Entries::new();
        for name in ["a", "a-b", "a/b", "b", "b/c", "c"] {
            entries.insert(name.into(), &Entry::new(name.as_ref(), Kind::Dir)?)?;
        }
        let mut positions = Positions::default();
        positions.push(1, Some(id));
        positions.push(2, None);
        positions.push(4, Some(id));
        let forward = positions.replay(&entries).collect::<Result<Vec<_>>>()?;
        assert_eq!(
            forward,
            [
                (1, Path::new("a/b"), Some(id)),
                (2, Path::new("a-b"), None),
                (4, Path::new("b/c"), Some(id))
            ]
        );
        let back = positions
            .replay_back(&entries)
            .collect::<Result<Vec<_>>>()?;
        assert!(
            back.into_iter()
                .eq(forward.iter().rev().map(|r| (r.1, r.2)))
        );
        Ok(())
    }
}
