//! Validated tree-relative paths compare in snapshot byte order. Only
//! command arguments accept redundant components.
#![forbid(unsafe_code)]
use crate::{
    Result,
    bytes::{RawBytes, os_str},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "RawBytes", into = "RawBytes")]
pub struct RelPath(RawBytes);

impl TryFrom<RawBytes> for RelPath {
    type Error = Box<dyn std::error::Error>;
    fn try_from(bytes: RawBytes) -> Result<Self> {
        Self::recorded(bytes)
    }
}
impl From<RelPath> for RawBytes {
    fn from(path: RelPath) -> Self {
        path.0
    }
}

/// The folder of a path. The top of the tree is `.` and never empty.
pub fn parent_of(p: &Path) -> &Path {
    or_top(p.parent().unwrap_or(p))
}
pub fn or_top(p: &Path) -> &Path {
    if p.is_empty() { Path::new(".") } else { p }
}
/// Whether Windows would take a name in this path for something else: `a:b` is a
/// hidden stream of `a`, `a\b` is two names, and a dot or space at the end is dropped.
fn misread_on_windows(path: &[u8]) -> bool {
    let special = |b: &u8| *b < 32 || br#"\:*?"<>|"#.contains(b);
    path != b"."
        && path
            .split(|&b| b == b'/')
            .any(|name| name.iter().any(special) || matches!(name.last(), Some(b'.' | b' ')))
}
/// Whether this path must not be used here. Only the snapshot can name it.
pub fn misread(path: &[u8]) -> bool {
    cfg!(windows) && (os_str(path).is_err() || misread_on_windows(path))
}
impl RelPath {
    /// Any path in the tree of some system, which may be `misread` here.
    fn recorded(raw: RawBytes) -> Result<Self> {
        let bytes = raw.as_bytes();
        if bytes.contains(&0)
            || bytes != b"."
                && bytes
                    .split(|&b| b == b'/')
                    .any(|part| matches!(part, b"" | b"." | b".."))
        {
            return Err("invalid relative path".into());
        }
        Ok(Self(raw))
    }
    pub fn strict(bytes: Vec<u8>) -> Result<Self> {
        if misread(&bytes) {
            return Err("invalid relative path".into());
        }
        Self::recorded(bytes.into())
    }

    fn normalize(path: &Path) -> Result<Self> {
        let mut bytes = Vec::with_capacity(path.as_os_str().len());
        for component in path.components() {
            match component {
                Component::CurDir => continue,
                Component::Normal(name) => {
                    if !bytes.is_empty() {
                        bytes.push(b'/');
                    }
                    bytes.extend_from_slice(name.as_encoded_bytes());
                }
                _ => {
                    let path = crate::snapshot::display(path);
                    let reason = "must be in this folder and relative to it";
                    return Err(format!("{path}: {reason}").into());
                }
            }
        }
        if bytes.is_empty() {
            bytes.push(b'.');
        }
        Self::strict(bytes)
            .map_err(|err| format!("{}: {err}", crate::snapshot::display(path)).into())
    }

    pub fn into_path(self) -> PathBuf {
        self.path().into()
    }

    pub fn bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
    /// Empty if Windows misreads it because it is no text.
    pub fn path(&self) -> &Path {
        Path::new(os_str(self.bytes()).unwrap_or_default())
    }
}

/// Add a name to a path in the tree. `PathBuf::push` would put `\` before it on
/// Windows, but these paths are the same on every system.
pub fn push(path: &mut PathBuf, name: &OsStr) {
    let path = path.as_mut_os_string();
    if !path.is_empty() {
        path.push("/");
    }
    path.push(name);
}

pub fn command_roots(args: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut roots = args
        .iter()
        .map(|arg| {
            if arg.is_empty() {
                return Err("a path is empty".into());
            }
            RelPath::normalize(arg)
        })
        .collect::<Result<Vec<_>>>()?;
    // Check every argument, including ones made redundant by ".".
    if roots.iter().any(|r| r.path() == Path::new(".")) {
        return Ok(vec![".".into()]);
    }
    roots.sort_unstable_by(|a, b| a.path().cmp(b.path()));
    roots.dedup_by(|child, parent| child.path().starts_with(parent.path()));
    roots.sort_unstable();
    Ok(roots.into_iter().map(RelPath::into_path).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_that_windows_misreads_are_known() {
        for name in [
            "a:b", "C:", r"a\b", "a.", "a ", "a?", "a\n", "a:b/c", "a/b.",
        ] {
            assert!(misread_on_windows(name.as_bytes()), "{name:?}");
        }
        for name in [".", ".git", "a.b", "a b", "é", "CON", "a/.b/c"] {
            assert!(!misread_on_windows(name.as_bytes()), "{name:?}");
        }
    }
    #[test]
    fn roots_are_reduced_by_component_then_sorted_by_bytes() -> Result<()> {
        let args = ["a/c", "a-b", "a/b", "./a", "a", "z//file", "z-b"].map(PathBuf::from);
        assert_eq!(
            command_roots(&args)?,
            ["a", "a-b", "z-b", "z/file"].map(PathBuf::from)
        );
        for invalid in ["", "../a", "/a", "a/../b"] {
            assert!(command_roots(&[".".into(), invalid.into()]).is_err());
        }
        assert!(RelPath::strict(b"a//b".to_vec()).is_err());
        Ok(())
    }
}
