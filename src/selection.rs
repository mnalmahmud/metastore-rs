#![forbid(unsafe_code)]
use crate::{Result, bytes::Name};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsStr,
    path::{Path, PathBuf},
};
pub fn patterns(lines: &[Name]) -> Result<Gitignore> {
    let mut b = GitignoreBuilder::new(".");
    for line in lines {
        b.add_line(None, std::str::from_utf8(line.as_bytes())?)?;
    }
    Ok(b.build()?)
}
// A whitelist only reopens its own component. It cannot make an
// excluded ancestor reachable from an explicit root or stored record.
pub fn ignored(rules: &Gitignore, path: &Path, directory: bool) -> bool {
    !rules.is_empty()
        && path
            .ancestors()
            .take_while(|p| !p.is_empty())
            .any(|p| rules.matched(p, directory || p != path).is_ignore())
}
/// Ignore rules compiled during one pass. A new cache reads them again.
#[derive(Default)]
pub struct Rules {
    shared: Option<Vec<Gitignore>>,
    own: HashMap<PathBuf, Option<Gitignore>>,
}
#[derive(PartialEq, Eq, Debug, Default, Clone)]
pub enum Discovery {
    Storage(PathBuf),
    #[default]
    Membership,
}
#[derive(PartialEq, Eq, Debug, Default)]
pub struct Index {
    pub active: bool,
    here: PathBuf,
    discovery: Discovery,
    index_path: PathBuf,
    items: crate::path_index::Paths<Entry>,
    // Whether any item is sparse or excluded. Most indexes have none.
    special: bool,
    // Absolute names include a snapshot located outside the managed prefix.
    conflicts: BTreeMap<PathBuf, Vec<(u32, u32, gix::ObjectId)>>,
    root: PathBuf,
    prefix: PathBuf,
    common: PathBuf,
    admin: PathBuf,
    global: Option<PathBuf>,
    file_mode: bool,
}
#[derive(PartialEq, Eq, Debug)]
struct Entry {
    sparse: bool,
    excluded: bool,
    mode: u32,
    id: gix::ObjectId,
}
/// Choose the writer lock by the snapshot's location alone, so every caller
/// agrees on it. Git's own directory keeps the lock out of the worktree.
pub fn lock_location(dir: &Path, name: &OsStr) -> Result<(PathBuf, PathBuf)> {
    match gix::ThreadSafeRepository::discover(dir) {
        Ok(repo) => {
            let repo = repo.to_thread_local();
            if repo.workdir().is_some() {
                return Ok((repo.git_dir().canonicalize()?, ".metadata.lock".into()));
            }
        }
        Err(e) if e.is_not_found() => (),
        Err(e) => return Err(e.into()),
    }
    let mut sibling = name.to_owned();
    sibling.push(".lock");
    Ok((dir.to_owned(), sibling.into()))
}
impl Index {
    pub fn read(here: &Path, discovery: Discovery) -> Result<Self> {
        let repo = match gix::ThreadSafeRepository::discover_with_environment_overrides(here) {
            Ok(r) => r.to_thread_local(),
            Err(e) if e.is_not_found() && std::env::var_os("GIT_DIR").is_none() => {
                return Ok(Self {
                    here: here.into(),
                    discovery,
                    ..Self::default()
                });
            }
            Err(e) => return Err(e.into()),
        };
        let storage = Self {
            here: here.into(),
            discovery,
            common: repo.common_dir().canonicalize()?,
            admin: repo.git_dir().canonicalize()?,
            index_path: std::path::absolute(repo.index_path())?,
            ..Self::default()
        };
        // Tree selection ignores membership, but the destination still
        // belongs to its worktree. Recheck this on every index validation.
        if let Discovery::Storage(destination) = &storage.discovery {
            if let Some(top) = repo.workdir()
                && let Ok(relative) = destination.strip_prefix(top.canonicalize()?)
                && storage.index_path.try_exists()?
            {
                let idx = repo.open_index()?;
                if idx.entries().iter().any(|item| {
                    item.stage_raw() != 0
                        && crate::bytes::os_str(item.path(&idx))
                            .is_ok_and(|p| relative == Path::new(p))
                }) {
                    return Err("the snapshot has a merge conflict".into());
                }
            }
            return Ok(storage);
        }
        let top = repo.workdir().ok_or("missing worktree")?.canonicalize()?;
        let prefix = here.strip_prefix(&top)?;
        let mut view = Self {
            active: true,
            file_mode: repo
                .config_snapshot()
                .try_boolean("core.fileMode")?
                .unwrap_or(true),
            root: top.clone(),
            prefix: prefix.into(),

            global: repo
                .config_snapshot()
                .trusted_path("core.excludesFile")?
                .or_else(|| {
                    let var = |name| std::env::var_os(name).filter(|s| !s.is_empty());
                    var("XDG_CONFIG_HOME")
                        .map(PathBuf::from)
                        .or_else(|| {
                            let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
                            let home = var("HOME").or_else(|| var(home));
                            home.map(|s| PathBuf::from(s).join(".config"))
                        })
                        .map(|p| p.join("git/ignore"))
                }),
            ..storage
        };
        if !repo.index_path().try_exists()? {
            if !repo.head()?.is_unborn() {
                return Err("missing index".into());
            }
            return Ok(view);
        }
        let idx = repo.open_index()?;
        for item in idx.entries() {
            let raw: &[u8] = item.path(&idx).as_ref();
            // Git could not put this file here either.
            if crate::relpath::misread(raw) {
                continue;
            }
            let path = Path::new(crate::bytes::os_str(raw)?);
            if item.stage_raw() != 0 {
                view.conflicts.entry(top.join(path)).or_default().push((
                    item.stage_raw(),
                    item.mode.bits(),
                    item.id,
                ));
                continue;
            }
            if item.mode.is_sparse() && (path.starts_with(prefix) || prefix.starts_with(path)) {
                view.expand(&repo, path, item.id)?;
                continue;
            }
            let Ok(p) = path.strip_prefix(prefix) else {
                continue;
            };
            view.items.insert(
                p,
                Entry {
                    sparse: item.flags.contains(gix::index::entry::Flags::SKIP_WORKTREE),
                    excluded: item.mode.is_submodule()
                        || item.flags.contains(gix::index::entry::Flags::INTENT_TO_ADD),
                    mode: item.mode.bits(),
                    id: item.id,
                },
            );
        }
        view.special = view.items.iter().any(|(_, x)| x.sparse || x.excluded);
        Ok(view)
    }
    fn expand(&mut self, repo: &gix::Repository, base: &Path, id: gix::ObjectId) -> Result<()> {
        // Git ends these names with a slash.
        let base = base.components().as_path();
        let mut pending = vec![(base.to_owned(), id)];
        while let Some((dir, id)) = pending.pop() {
            crate::signals::Interrupts::check()?;
            let tree = repo.find_tree(id)?;
            for item in tree.iter() {
                let item = item.map_err(|e| format!("invalid sparse tree {id}: {e}"))?;
                let bytes: &[u8] = item.filename().as_ref();
                if matches!(bytes, b"" | b"." | b"..") || bytes.contains(&b'/') {
                    return Err("invalid sparse tree component".into());
                }
                if crate::relpath::misread(bytes) {
                    continue;
                }
                let mut path = dir.clone();
                crate::relpath::push(&mut path, crate::bytes::os_str(bytes)?);
                let mode = item.mode();
                if mode.is_tree()
                    && (path.starts_with(&self.prefix) || self.prefix.starts_with(&path))
                {
                    pending.push((path.clone(), item.object_id()));
                }
                if let Ok(p) = path.strip_prefix(&self.prefix) {
                    self.items.insert(
                        p,
                        Entry {
                            sparse: true,
                            excluded: mode.is_commit(),
                            mode: mode.value().into(),
                            id: item.object_id(),
                        },
                    );
                }
            }
        }
        if let Ok(p) = base.strip_prefix(&self.prefix) {
            self.items.insert(
                p,
                Entry {
                    sparse: true,
                    excluded: false,
                    mode: 0o040000,
                    id,
                },
            );
        }
        Ok(())
    }
    pub fn administrative(&self, p: &Path) -> bool {
        !self.admin.is_empty()
            && (p.starts_with(&self.admin) || p.starts_with(&self.common) || p == self.index_path)
    }
    /// Whether Git never looks inside this untracked directory, because it
    /// is ignored or belongs to another repository.
    pub fn closed_directory(&self, p: &Path, cache: &mut Rules) -> Result<bool> {
        if !self.active || p == Path::new(".") {
            return Ok(false);
        }
        if cache.shared.is_none() {
            let exclude = self.common.join("info/exclude");
            let mut shared = vec![];
            for source in self.global.iter().chain([&exclude]) {
                shared.extend(load_rules(&self.root, source, true)?);
            }
            cache.shared = Some(shared);
        }
        let mut parent = self.root.clone();
        let path = self.prefix.join(p);
        let mut parents = vec![];
        for component in path.components() {
            if !cache.own.contains_key(&parent) {
                let rules = load_rules(&parent, &parent.join(".gitignore"), false)?;
                cache.own.insert(parent.clone(), rules);
            }
            parents.push(parent.clone());
            parent.push(component);
            // Git does not descend into an ignored parent to read negations.
            let own = parents.iter().rev().filter_map(|q| cache.own[q].as_ref());
            for matcher in own.chain(cache.shared.iter().flatten().rev()) {
                let matched = matcher.matched(&parent, true);
                if matched.is_ignore() {
                    return Ok(true);
                }
                if matched.is_whitelist() {
                    break;
                }
            }
            if parent.join(".git").symlink_metadata().is_ok() {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub fn executable_mismatch(&self, p: &Path, mode: u32) -> bool {
        // Windows has no executable bit.
        cfg!(unix)
            && self.file_mode
            && self.items.get(p).is_some_and(|e| {
                matches!(e.mode, 0o100644 | 0o100755) && (e.mode ^ mode) & 0o100 != 0
            })
    }
    /// Whether Git put a small file with the target here instead of a link, as it
    /// does on Windows by default.
    pub fn stands_for_link(&self, p: &Path, live: &crate::binding::Observation) -> bool {
        cfg!(windows) && live.is_file() && self.items.get(p).is_some_and(|e| e.mode == 0o120000)
    }
    pub fn conflicted_snapshot(&self, absolute: &Path) -> bool {
        self.conflicts.contains_key(absolute)
    }
    pub fn conflicts(&self) -> impl Iterator<Item = &Path> {
        let base = self.root.join(&self.prefix);
        self.conflicts
            .keys()
            .filter_map(move |path| path.strip_prefix(&base).ok())
    }
    pub fn protected(&self, p: &Path) -> bool {
        if !self.conflicts.is_empty()
            && self
                .root
                .join(&self.prefix)
                .join(p)
                .ancestors()
                .any(|q| self.conflicts.contains_key(q))
        {
            return true;
        }
        self.special
            && p.ancestors()
                .any(|a| self.items.get(a).is_some_and(|x| x.sparse || x.excluded))
    }
    pub fn sparse(&self, p: &Path) -> bool {
        self.items.get(p).is_some_and(|e| e.sparse && !e.excluded)
    }
    pub fn tracked(&self, p: &Path) -> bool {
        self.items.contains_key(p) && !self.protected(p)
    }
    // Pruning protects every indexed subtree. Restore only needs
    // ancestors of entries still selected after sparse and local filters.
    pub fn selected_parent(&self, p: &Path, included: impl Fn(&Path) -> bool) -> bool {
        self.items
            .descendants(p)
            .any(|(child, _)| self.tracked(child) && included(child))
    }
    pub fn required_parent(&self, p: &Path) -> bool {
        self.items.has_descendant(p)
    }
    pub fn selected(&self, p: &Path, dir: bool) -> bool {
        !self.active || dir || self.items.contains_key(p)
    }
    pub fn check(&self) -> Result<()> {
        if *self != Self::read(&self.here, self.discovery.clone())? {
            return Err("Git index changed".into());
        }
        Ok(())
    }
}

// Git follows links to its own exclude files but not to .gitignore.
fn load_rules(root: &Path, source: &Path, follow: bool) -> Result<Option<Gitignore>> {
    match if follow {
        source.metadata()
    } else {
        source.symlink_metadata()
    } {
        Ok(m) if !m.is_file() => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        _ => (),
    }
    let mut b = GitignoreBuilder::new(root);
    if let Some(err) = b.add(source) {
        return Err(err.into());
    }
    Ok(Some(b.build()?))
}
