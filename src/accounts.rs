//! Account lookups, shared by inspection workers within a command.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::{
    Result,
    bytes::RawBytes,
    identity::{Identity, Role},
    native,
    project::Projects,
};

/// Accounts of another system, read from its files. The first line for a name
/// or a number counts, as in the C library.
struct Database {
    names: HashMap<u32, RawBytes>,
    ids: HashMap<Vec<u8>, u32>,
}
impl Database {
    fn read(path: &Path) -> io::Result<Self> {
        let failed = |err: &dyn std::fmt::Display| {
            io::Error::other(format!("{}: {err}", crate::snapshot::display(path)))
        };
        let data = std::fs::read(path).map_err(|err| failed(&err))?;
        let (mut names, mut ids) = (HashMap::new(), HashMap::new());
        for (n, line) in data.split(|&b| b == b'\n').enumerate() {
            let line = line.trim_ascii_start();
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            // Lines with + and - only refer to a network service.
            if line.is_empty() || matches!(line[0], b'#' | b'+' | b'-') {
                continue;
            }
            let mut fields = line.split(|&b| b == b':');
            let name = fields.next().unwrap_or_default();
            let id = fields.nth(1).and_then(|id| str::from_utf8(id).ok());
            // macOS writes the last numbers as negative ones.
            let negative = |id: &str| Some(id.parse::<i32>().ok()?.cast_unsigned());
            let id = id.and_then(|id| id.parse().ok().or_else(|| negative(id)));
            let (false, Some(id)) = (name.is_empty() || name.contains(&0), id) else {
                return Err(failed(&format_args!("invalid line {}", n + 1)));
            };
            // To the kernel, this number means "no change".
            if id == u32::MAX {
                continue;
            }
            names.entry(id).or_insert_with(|| RawBytes::from(name));
            ids.entry(name.to_vec()).or_insert(id);
        }
        Ok(Self { names, ids })
    }
}
struct Files {
    dir: PathBuf,
    users: Database,
    groups: Database,
}
impl Files {
    fn of(&self, role: Role) -> &Database {
        match role {
            Role::Owner => &self.users,
            _ => &self.groups,
        }
    }
}

#[derive(Default)]
pub struct SystemAccounts {
    /// Used in place of this system's accounts.
    files: Option<Arc<Files>>,
    /// Who is who on the other kind of system, from the snapshot.
    pub aliases: Arc<crate::aliases::Aliases>,
    user_names: Mutex<Cache<u32, Option<RawBytes>>>,
    group_names: Mutex<Cache<u32, Option<RawBytes>>>,
    user_ids: Mutex<Cache<Vec<u8>, Option<u32>>>,
    group_ids: Mutex<Cache<Vec<u8>, Option<u32>>>,
    #[cfg(windows)]
    sid_names: Mutex<Cache<String, Option<(String, bool)>>>,
    #[cfg(windows)]
    sids: Mutex<Cache<String, Option<String>>>,
    pub projects: std::sync::OnceLock<std::result::Result<Projects, String>>,
}

type Cache<K, V> = HashMap<K, V>;
fn cached<K: std::hash::Hash + Eq, V: Clone>(
    cache: &Mutex<Cache<K, V>>,
    key: K,
    f: impl FnOnce(&K) -> io::Result<V>,
) -> io::Result<V> {
    // Serialize misses in this lookup direction, so workers cannot cache
    // different answers for the same key. Errors never imply absence.
    let mut cache = cache
        .lock()
        .map_err(|_| io::Error::other("account cache unavailable"))?;
    if let Some(v) = cache.get(&key) {
        return Ok(v.clone());
    }
    let v = f(&key)?;
    cache.insert(key, v.clone());
    Ok(v)
}

impl SystemAccounts {
    pub fn new(dir: Option<&Path>) -> io::Result<Self> {
        let read = |dir: &Path| -> io::Result<_> {
            Ok(Arc::new(Files {
                dir: dir.into(),
                users: Database::read(&dir.join("passwd"))?,
                groups: Database::read(&dir.join("group"))?,
            }))
        };
        Ok(Self {
            files: dir.map(read).transpose()?,
            ..Self::default()
        })
    }
    /// The same accounts without anything looked up so far.
    pub fn again(&self) -> Self {
        Self {
            files: self.files.clone(),
            aliases: self.aliases.clone(),
            ..Self::default()
        }
    }
    pub fn directory(&self) -> &Path {
        self.files.as_ref().map_or(Path::new("/etc"), |f| &f.dir)
    }

    pub fn name(&self, role: Role, id: u32) -> Result<Option<RawBytes>> {
        if role == Role::Project {
            return Ok(Projects::of(self)?.name(id).map(Into::into));
        }
        if let Some(files) = &self.files {
            return Ok(files.of(role).names.get(&id).cloned());
        }
        let (cache, find): (_, fn(_) -> _) = match role {
            Role::Owner => (&self.user_names, native::user_name),
            _ => (&self.group_names, native::group_name),
        };
        Ok(cached(cache, id, |id| find(*id))?)
    }
    pub fn id(&self, role: Role, name: &[u8]) -> Result<Option<u32>> {
        if role == Role::Project {
            return Ok(Projects::of(self)?.id(name));
        }
        if let Some(files) = &self.files {
            return Ok(files.of(role).ids.get(name).copied());
        }
        let (cache, find): (_, fn(&[u8]) -> _) = match role {
            Role::Owner => (&self.user_ids, native::user_id),
            _ => (&self.group_ids, native::group_id),
        };
        Ok(cached(cache, name.to_vec(), |name| find(name))?)
    }
    /// The number together with its name, if it has one.
    pub fn observed(&self, role: Role, id: u32) -> Result<Identity> {
        Identity::observed(id, self.name(role, id)?)
    }
}

#[cfg(windows)]
impl SystemAccounts {
    /// The name of a Windows account and whether it is a user.
    pub fn sid_name_checked(&self, sid: &str) -> io::Result<Option<(String, bool)>> {
        cached(&self.sid_names, sid.into(), |sid| native::name(sid))
    }
    pub fn sid_checked(&self, name: &str) -> io::Result<Option<String>> {
        cached(&self.sids, name.into(), |name| native::sid(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers_below_zero_are_large_ones() -> io::Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        std::fs::write(&file, "nobody:*:-2:\nnogroup:*:-1:\n")?;
        let known = Database::read(file.path())?;
        assert_eq!(known.ids[&b"nobody"[..]], u32::MAX - 1);
        assert_eq!((known.ids.len(), known.names.len()), (1, 1));
        Ok(())
    }
    #[test]
    fn shared_miss_is_resolved_once_and_failure_is_not_absence() -> io::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cache = Mutex::new(Cache::<u32, Option<u32>>::default());
        let attempts = AtomicUsize::new(0);
        assert!(cached(&cache, 1, |_| Err(io::Error::other("lookup failed"))).is_err());
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let answer = cached(&cache, 1, |_| {
                        attempts.fetch_add(1, Ordering::Relaxed);
                        Ok(None)
                    })
                    .unwrap();
                    assert_eq!(answer, None);
                });
            }
        });
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        Ok(())
    }
}
