//! Tree order and borrowed lookups by path.
#![forbid(unsafe_code)]
use std::{borrow::Borrow, cmp::Ordering, collections::BTreeMap, ops::Bound, path::Path};

/// Compare normalized relative paths by component, in one pass over their
/// bytes. `Path` splits both sides into components for every comparison.
trait Key {
    fn bytes(&self) -> &[u8];
}
fn key(p: &Path) -> &[u8] {
    let raw = p.as_os_str().as_encoded_bytes();
    if raw == b"." { b"" } else { raw }
}
/// Look at a path once, not at each of the many comparisons.
fn normal(p: &Path) -> &Path {
    let raw = p.as_os_str().as_encoded_bytes();
    debug_assert!(
        !raw.starts_with(b"./") && !raw.ends_with(b"/") && !raw.windows(2).any(|w| w == b"//"),
        "unnormalized path {p:?}"
    );
    p
}
impl Key for &Path {
    fn bytes(&self) -> &[u8] {
        key(self)
    }
}
impl Ord for dyn Key + '_ {
    fn cmp(&self, other: &Self) -> Ordering {
        let (a, b) = (self.bytes(), other.bytes());
        // A separator sorts before every byte that a name can contain.
        let rank = |c: u8| if c == b'/' { 0 } else { c };
        a.iter()
            .zip(b)
            .find(|(x, y)| x != y)
            .map_or_else(|| a.len().cmp(&b.len()), |(x, y)| rank(*x).cmp(&rank(*y)))
    }
}
impl PartialOrd for dyn Key + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for dyn Key + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes()
    }
}
impl Eq for dyn Key + '_ {}
struct Stored(Box<Path>);
impl Key for Stored {
    fn bytes(&self) -> &[u8] {
        key(&self.0)
    }
}
impl<'a> Borrow<dyn Key + 'a> for Stored {
    fn borrow(&self) -> &(dyn Key + 'a) {
        self
    }
}
impl Ord for Stored {
    fn cmp(&self, other: &Self) -> Ordering {
        (self as &dyn Key).cmp(other as &dyn Key)
    }
}
impl PartialOrd for Stored {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Stored {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes()
    }
}
impl Eq for Stored {}

#[derive(PartialEq, Eq)]
pub struct Paths<V>(BTreeMap<Stored, V>);
impl<V> Default for Paths<V> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}
impl<V> std::fmt::Debug for Paths<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paths").field("len", &self.len()).finish()
    }
}
impl<V> Paths<V> {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn get(&self, p: &Path) -> Option<&V> {
        self.0.get(&normal(p) as &dyn Key)
    }
    pub fn contains_key(&self, p: &Path) -> bool {
        self.0.contains_key(&normal(p) as &dyn Key)
    }
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&Path, &V)> + ExactSizeIterator {
        self.0.iter().map(|(k, v)| (&*k.0, v))
    }
    pub fn descendants<'a>(&'a self, p: &'a Path) -> impl Iterator<Item = (&'a Path, &'a V)> {
        self.0
            .range::<dyn Key, _>((Bound::Excluded(&normal(p) as &dyn Key), Bound::Unbounded))
            .take_while(move |(q, _)| q.0.starts_with(p))
            .map(|(q, v)| (&*q.0, v))
    }
    pub fn has_descendant(&self, p: &Path) -> bool {
        self.0
            .range::<dyn Key, _>((Bound::Included(&normal(p) as &dyn Key), Bound::Unbounded))
            .next()
            .is_some_and(|(q, _)| q.0.starts_with(p))
    }
    pub fn insert(&mut self, p: impl Into<Box<Path>>, value: V) {
        let p = p.into();
        normal(&p);
        self.0.insert(Stored(p), value);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_keep_component_order_and_replacements() {
        let mut paths = Paths::default();
        for (i, p) in ["a-b", "a/b", "a"].iter().enumerate() {
            paths.insert(Path::new(p), i);
        }
        assert!(paths.has_descendant(Path::new("a")));
        paths.insert(Path::new("a/b"), 9);
        assert_eq!(paths.iter().map(|(_, v)| *v).collect::<Vec<_>>(), [2, 9, 0]);
        assert_eq!(paths.get(Path::new("a/b")), Some(&9));
    }
    #[test]
    fn byte_order_matches_component_order() {
        let names = [
            ".", "!", "a", "a!", "a/b", "a-b", "a/b/c", "a/b!", "a/bc", "b", "A", "\u{e9}",
            "a/\u{1}",
        ];
        for a in names {
            for b in names {
                let (p, q) = (&Path::new(a), &Path::new(b));
                assert_eq!((p as &dyn Key).cmp(q as &dyn Key), p.cmp(q), "{a} {b}");
            }
        }
    }
}
