#![forbid(unsafe_code)]
use crate::{Result, bytes::Name, entry::Kind, native};
use gix_ignore::glob::{Pattern, pattern::Case, wildmatch::Mode};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsStr,
    fs::File,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};
/// The lines of one ignore file, read and matched as Git does.
pub struct Patterns(Vec<Pattern>);
impl Patterns {
    fn new(text: &[u8]) -> Self {
        let lines = gix_ignore::parse(text, false);
        Self(lines.map(|(pattern, ..)| pattern).collect())
    }
    /// Whether the last pattern for this path ignores it. The path starts at the
    /// folder of the file and has only `/`, also on Windows.
    fn matched(&self, path: &Path, directory: bool, case: Case) -> Option<bool> {
        let path = path.as_os_str().as_encoded_bytes();
        let name = path.iter().rposition(|&b| b == b'/').map(|at| at + 1);
        let mode = Mode::NO_MATCH_SLASH_LITERAL;
        let fits = |p: &&Pattern| {
            p.matches_repo_relative_path(path.into(), name, Some(directory), case, mode)
        };
        let last = self.0.iter().rev().find(fits);
        last.map(|p| !p.is_negative())
    }
}
/// Those of the snapshot, which mean the same on every system.
pub fn patterns(lines: &[Name]) -> Patterns {
    let lines: Vec<_> = lines.iter().map(|line| line.as_bytes()).collect();
    Patterns::new(&lines.join(&b'\n'))
}
// A whitelist only reopens its own component. It cannot make an
// excluded ancestor reachable from an explicit root or stored record.
pub fn ignored(rules: &Patterns, path: &Path, directory: bool) -> bool {
    let mut above = path.ancestors().take_while(|p| !p.is_empty());
    let matched = |p| rules.matched(p, directory || p != path, Case::Sensitive);
    !rules.0.is_empty() && above.any(|p| matched(p) == Some(true))
}
/// Ignore rules compiled during one pass. A new cache reads them again.
#[derive(Default)]
pub struct IgnoreRules {
    shared: Option<Vec<Patterns>>,
    top: Option<File>,
    own: HashMap<PathBuf, Option<Patterns>>,
}
#[derive(PartialEq, Eq, Debug, Default, Clone)]
pub enum Discovery {
    Storage(PathBuf),
    #[default]
    Membership,
}
#[derive(PartialEq, Eq, Debug, Default)]
pub struct GitIndex {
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
    ignore_case: bool,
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
impl GitIndex {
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
            ignore_case: repo
                .config_snapshot()
                .try_boolean("core.ignoreCase")?
                .unwrap_or(false),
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
        view.close_sparse_directories(idx.object_hash());
        view.special = view.items.iter().any(|(_, x)| x.sparse || x.excluded);
        Ok(view)
    }
    /// Without a sparse index, only the files say that Git left them out. Their
    /// folders are away as well, if nothing else in them is tracked.
    fn close_sparse_directories(&mut self, hash: gix::hash::Kind) {
        fn above(p: &Path) -> impl Iterator<Item = &Path> {
            p.ancestors().skip(1).take_while(|q| !q.is_empty())
        }
        let mut away = std::collections::HashSet::new();
        for (p, _) in self.items.iter().filter(|(_, e)| e.sparse && !e.excluded) {
            away.extend(above(p).map(Path::to_owned));
        }
        if away.is_empty() {
            return;
        }
        let present = self.items.iter().filter(|(_, e)| !e.sparse);
        for p in present.map(|(p, _)| p).chain(self.conflicts()) {
            for q in above(p) {
                away.remove(q);
            }
        }
        for p in away {
            let entry = Entry {
                sparse: true,
                excluded: false,
                mode: 0o040000,
                id: gix::ObjectId::null(hash),
            };
            self.items.insert(p, entry);
        }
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
    pub fn git_never_enters(&self, p: &Path, cache: &mut IgnoreRules) -> Result<bool> {
        if !self.active || p == Path::new(".") {
            return Ok(false);
        }
        if cache.shared.is_none() {
            let exclude = self.common.join("info/exclude");
            let mut shared = vec![];
            for source in self.global.iter().chain([&exclude]) {
                shared.extend(shared_rules(source)?);
            }
            cache.shared = Some(shared);
        }
        if cache.top.is_none() {
            cache.top = Some(native::open_directory(&self.root)?);
        }
        let top = cache.top.as_ref().expect("just opened");
        let mut parent = PathBuf::new();
        let path = self.prefix.join(p);
        let mut parents = vec![];
        let case = if self.ignore_case {
            Case::Fold
        } else {
            Case::Sensitive
        };
        for component in path.components() {
            if !cache.own.contains_key(&parent) {
                let rules = own_rules(top, &self.root, &parent)?;
                cache.own.insert(parent.clone(), rules);
            }
            parents.push(parent.clone());
            crate::relpath::push(&mut parent, component.as_os_str());
            // Git does not descend into an ignored parent to read negations.
            let own = parents.iter().rev();
            let own =
                own.filter_map(|q| Some((parent.strip_prefix(q).ok()?, cache.own[q].as_ref()?)));
            let shared = cache.shared.iter().flatten().rev();
            let mut rules = own.chain(shared.map(|rules| (&*parent, rules)));
            if rules.find_map(|(p, rules)| rules.matched(p, true, case)) == Some(true) {
                return Ok(true);
            }
            let git = Path::new(".git");
            if native::parent(top, &parent.join(git))
                .and_then(|dir| native::file_id_at(&dir, git))
                .is_ok()
            {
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
    pub fn stands_for_link(&self, p: &Path, live: &crate::file_id::FileStat) -> bool {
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
    pub fn must_skip(&self, p: &Path) -> bool {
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
        self.items.contains_key(p) && !self.must_skip(p)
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

/// Git follows links to its own exclude files, but not to `.gitignore`.
fn shared_rules(source: &Path) -> Result<Option<Patterns>> {
    match source.metadata() {
        Ok(m) if !m.is_file() => return Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        _ => (),
    }
    Ok(Some(Patterns::new(&std::fs::read(source)?)))
}
/// The rules of one folder, read through handles, as somebody can put a link or a
/// pipe in place of a folder or a file at any time.
fn own_rules(top: &File, root: &Path, folder: &Path) -> Result<Option<Patterns>> {
    let name = Path::new(".gitignore");
    let look = |dir: File| Ok((native::file_id_at(&dir, name)?.kind, dir));
    let dir = match native::parent(top, &folder.join(name)).and_then(look) {
        Ok((kind, dir)) if Kind::from_mode(kind).is_ok_and(|kind| kind == Kind::File) => dir,
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound || native::met_link(&e) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let Some(mut file) = native::open_regular(&dir, name, false)? else {
        return Ok(None);
    };
    let mut text = vec![];
    file.read_to_end(&mut text)
        .map_err(|e| format!("{}: {e}", root.join(folder).join(name).display()))?;
    Ok(Some(Patterns::new(&text)))
}
