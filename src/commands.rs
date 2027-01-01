#![forbid(unsafe_code)]
mod adapt;
mod directories;
mod restore;
mod tree;
use crate::{
    ErrorKind, Metastore, Outcome, RestoreOptions, Result, Snapshot,
    accounts::SystemAccounts,
    difference::Difference,
    fields::Fields,
    file_id::{FileId, Folder, PathIds},
    identity::resolve,
    native::*,
    positions::Comparison,
    report::{fail, warn},
    selection::{self, GitIndex},
    snapshot::*,
    spelling::Spellings,
    storage::Destination,
    traversal::Traversal,
};
use restore::restore;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufReader, Seek},
    path::{Path, PathBuf},
};
use tree::reconcile;

/// Some systems allow names that programs on Windows take for something else.
const MISREAD: &str = "this name does not work on Windows, skipped";
/// What to do with files that have a merge conflict.
enum Conflict {
    Refuse,
    Mention,
    Skip,
}
struct Tree {
    root: File,
    cwd: PathBuf,
    dest: Destination,
    index: GitIndex,
    ignore: selection::Patterns,
    accounts: SystemAccounts,
    existing_only: bool,
    /// The device below each root, if the snapshot stays on one filesystem.
    devices: HashMap<PathBuf, u64>,
    /// Directories where another filesystem starts.
    mounts: std::cell::RefCell<HashSet<PathBuf>>,
    conflicted: bool,
    lend_access: bool,
    /// The modes of folders that are only open for this run.
    opened: std::cell::RefCell<HashMap<PathBuf, u32>>,
    retained: std::cell::RefCell<HashMap<PathBuf, FileId>>,
    ignore_rules: std::cell::RefCell<selection::IgnoreRules>,
    ignore_decisions: std::cell::RefCell<Vec<(PathBuf, bool)>>,
}
/// Fill in what is saved from now on: the usual fields and what was found.
fn settle(h: &mut Header, wanted: Fields, usual: Fields, entries: &Entries) -> Result<()> {
    let mut found = usual;
    for p in entries.keys() {
        found.set(Fields::found(&entries.load(p)?).and(wanted), true);
    }
    for e in entries.misread() {
        found.set(Fields::found(e).and(wanted), true);
    }
    h.fields = found;
    Ok(())
}
/// Read the Git index if the snapshot needs it. A first save takes on the Git
/// defaults inside a worktree.
fn membership(h: &mut Header, dir: &Path, first: bool, save: bool) -> Result<GitIndex> {
    let index = GitIndex::read(dir, selection::Discovery::Membership)?;
    if index.active && first {
        h.git = true;
    } else if !index.active && h.git {
        if save {
            return Err("the snapshot is for a Git repository, but this is none".into());
        }
        let text = "not in a Git repository, so files that are gone are not mentioned";
        warn(None, text);
    }
    Ok(index)
}
/// A worktree has one snapshot, at its top. Do not start another below it.
fn above<'a>(dir: &'a Path, file: &Path) -> Option<&'a Path> {
    // A path that leaves its folder can name anything.
    if file
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return None;
    }
    let top = dir.ancestors().find(|q| q.join(".git").exists())?;
    let mut parents = dir.ancestors().skip(1).take_while(|q| q.starts_with(top));
    parents.find(|q| q.join(file).is_file())
}
/// Open the folder and the place of its snapshot. Only a live look needs neither.
fn open(m: &Metastore, writer: bool, live: bool) -> Result<(PathBuf, Destination)> {
    let dir = m
        .dir
        .canonicalize()
        .map_err(|err| format!("{}: {err}", display(&m.dir)))?;
    let shown = display(&m.file);
    if !live
        && !dir.join(&m.file).try_exists()?
        && let Some(home) = above(&dir, &m.file)
    {
        let home = display(home);
        return Err(
            format!("the {shown} of this worktree is in {home}, run metastore there").into(),
        );
    }
    let dest = Destination::open(&dir.join(&m.file), writer, live)
        .map_err(|err| format!("{shown}: {err}"))?;
    Ok((dir, dest))
}
fn absent(m: &Metastore, kind: &mut Option<ErrorKind>) -> Box<dyn std::error::Error> {
    *kind = Some(ErrorKind::NoSnapshot);
    let shown = display(&m.file);
    format!("no {shown} here, run `metastore save` first").into()
}
/// Only wrong contents make a snapshot invalid.
fn load(data: &File, kind: &mut Option<ErrorKind>) -> Result<(Header, Entries)> {
    let (header, entries) = parse(BufReader::new(data))
        .inspect_err(|err| *kind = err.is::<InvalidRecord>().then_some(ErrorKind::Invalid))?;
    if entries.left_out != 0 {
        let lines = crate::report::entries(entries.left_out);
        let text = format_args!("{lines} of the snapshot left out, see its `paths` and `ignore`");
        warn(None, text);
    }
    Ok((header, entries))
}
/// Read what was just written, which has to be complete.
fn read_back(mut data: &File) -> Result<(Header, Entries)> {
    data.rewind()?;
    let (header, entries) = parse(BufReader::new(data))?;
    if entries.left_out != 0 {
        return Err("the new snapshot leaves out its own lines".into());
    }
    Ok((header, entries))
}
/// Whether nothing has this name any more.
fn gone(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}
fn note_misread(entries: &Entries) {
    for e in entries.misread() {
        let name = String::from_utf8_lossy(e.path.bytes());
        warn(Some(name.as_ref().as_ref()), MISREAD);
    }
}
/// The paths of a command.
fn roots(paths: &[PathBuf], kind: &mut Option<ErrorKind>) -> Result<Vec<PathBuf>> {
    crate::relpath::command_roots(paths).inspect_err(|_| *kind = Some(ErrorKind::Invalid))
}
pub fn read(m: &Metastore, kind: &mut Option<ErrorKind>) -> Result<Snapshot> {
    let (dir, dest) = open(m, false, false)?;
    let data = dest.original.as_ref().ok_or_else(|| absent(m, kind))?;
    let (header, entries) = load(data, kind)?;
    Ok(Snapshot::new(m, dir, header, entries, false))
}
/// Write a snapshot that only says what to save.
pub fn create(
    m: &Metastore,
    settings: &crate::Settings,
    kind: &mut Option<ErrorKind>,
) -> Result<()> {
    let h = settings
        .header()
        .inspect_err(|_| *kind = Some(ErrorKind::Invalid))?;
    let (_, dest) = open(m, true, false)?;
    if dest.original.is_some() {
        *kind = Some(ErrorKind::SnapshotExists);
        return Err(format!("{} already exists", display(&m.file)).into());
    }
    let mut data = tempfile::tempfile()?;
    write(&h, Fields::ALL, &Entries::new(), &mut data)?;
    dest.publish(&data, false)?;
    Ok(())
}
/// Look for what the snapshot is about.
fn survey(
    m: &Metastore,
    (dir, dest): (PathBuf, Destination),
    h: &Header,
    index: GitIndex,
    lend_access: bool,
) -> Result<Tree> {
    let root = open_directory(&dir)?;
    let accounts = m.accounts.as_ref().map(|p| dir.join(p));
    let mut accounts = SystemAccounts::new(accounts.as_deref())?;
    accounts.aliases = std::sync::Arc::new(h.aliases.clone());
    Ok(Tree {
        conflicted: false,
        lend_access,
        devices: tree::devices(&root, h),
        mounts: Default::default(),
        root,
        cwd: dir,
        dest,
        existing_only: h.git && !index.active,
        ignore_rules: Default::default(),
        ignore_decisions: Default::default(),
        retained: Default::default(),
        opened: Default::default(),
        index,
        ignore: selection::patterns(&h.ignore),
        accounts,
    })
}
/// Without a snapshot for Git, the index only says what must stay out.
fn unrelated(dir: &Path, dest: &Destination) -> Result<GitIndex> {
    GitIndex::read(dir, selection::Discovery::Storage(dest.reserved[0].clone()))
}
fn check_snapshot(index: &GitIndex, dest: &Destination) -> Result<()> {
    if index.conflicted_snapshot(&dest.reserved[0]) {
        return Err("the snapshot has a merge conflict".into());
    }
    Ok(())
}
/// `kind` is what an error means, if that is known here.
pub fn save(m: &Metastore, paths: &[PathBuf], kind: &mut Option<ErrorKind>) -> Result<Outcome> {
    // A wrong path must not leave a lock behind.
    let roots = roots(paths, kind)?;
    let (dir, dest) = open(m, true, false)?;
    let first = dest.original.is_none();
    let (mut h, old) = match &dest.original {
        Some(data) => load(data, kind)?,
        None => (Header::new(false), Entries::new()),
    };
    let scope = if roots.is_empty() {
        h.paths.clone()
    } else if first {
        h.paths.clone_from(&roots);
        roots
    } else {
        h.paths.extend_from_slice(&roots);
        h.paths = crate::relpath::command_roots(&h.paths)?;
        roots
    };
    note_misread(&old);
    let index = if h.git || first {
        membership(&mut h, &dir, first, true)?
    } else {
        unrelated(&dir, &dest)?
    };
    check_snapshot(&index, &dest)?;
    let mut tree = survey(m, (dir, dest), &h, index, false)?;
    tree.check_conflicts(&scope, Conflict::Refuse)?;
    let fields = h.fields();
    publish(&tree, h, fields, &scope, old)
}
/// What `save` would record, whether there is a snapshot or not.
pub fn scan(m: &Metastore, paths: &[PathBuf], kind: &mut Option<ErrorKind>) -> Result<Snapshot> {
    let (dir, dest) = open(m, false, true)?;
    let mut h = Header::new(false);
    let roots = roots(paths, kind)?;
    if !roots.is_empty() {
        h.paths = roots;
    }
    let scope = h.paths.clone();
    let index = unrelated(&dir, &dest)?;
    let mut tree = survey(m, (dir, dest), &h, index, false)?;
    tree.check_conflicts(&scope, Conflict::Mention)?;
    let fields = h.fields();
    let captured = tree.capture(fields, &scope, &Entries::new(), false)?;
    for root in scope.iter().filter(|root| !captured.covers(root)) {
        let reason = "left out, it belongs to Git or Metastore, or is no normal file";
        warn(Some(root), reason);
    }
    settle(&mut h, fields, Fields::usual(false), &captured)?;
    // It has to mean the same as if it came from a file.
    let mut data = tempfile::tempfile()?;
    write(&h, h.fields, &captured, &mut data)?;
    drop(captured);
    let (h, entries) = read_back(&data)?;
    Ok(Snapshot::new(m, tree.cwd, h, entries, true))
}
/// Say what differs, or also restore it. Then `found` only hears of changes.
pub fn compare(
    snapshot: &Snapshot,
    paths: &[PathBuf],
    options: &RestoreOptions,
    apply: bool,
    found: Option<&mut dyn FnMut(Difference) -> io::Result<()>>,
    kind: &mut Option<ErrorKind>,
) -> Result<Outcome> {
    let m = &snapshot.tree;
    let mut h = snapshot.header.clone();
    // The snapshot is here already, so its file is only left out.
    let (dir, dest) = open(m, false, true)?;
    let roots = roots(paths, kind)?;
    let some = if roots.is_empty() {
        None
    } else {
        let some = snapshot.entries.within(&roots, &dir);
        Some(some.inspect_err(|_| *kind = Some(ErrorKind::Invalid))?)
    };
    let scope = if some.is_some() {
        roots
    } else {
        h.paths.clone()
    };
    let entries = some.as_ref().unwrap_or(&snapshot.entries);
    note_misread(entries);
    let index = if h.git {
        membership(&mut h, &dir, false, false)?
    } else {
        unrelated(&dir, &dest)?
    };
    if !snapshot.scanned {
        check_snapshot(&index, &dest)?;
    }
    let mut tree = survey(m, (dir, dest), &h, index, apply)?;
    tree.check_conflicts(&scope, Conflict::Skip)?;
    restore(&tree, entries, &scope, m.verbose, options, apply, found)
}
const NOTHING: Outcome = Outcome {
    entries: 0,
    changed: 0,
};
fn publish(
    tree: &Tree,
    mut h: Header,
    fields: Fields,
    scope: &[PathBuf],
    old: Entries,
) -> Result<Outcome> {
    let mut captured = tree.capture(fields, scope, &old, true)?;
    let first = h.fields.is_empty();
    let changed = reconcile(&old, &mut captured, tree, scope, fields, first)?;
    for root in scope.iter().filter(|root| !captured.covers(root)) {
        if old.covers(root)
            && let Err(err) = Object::inspect(&tree.root, root)
            && gone(&err)
        {
            h.paths.retain(|p| p != root);
            // Then a disk may be missing, and the snapshot would be empty.
            if h.paths.is_empty() {
                return Err(format!("{}: {err}", display(root)).into());
            }
            warn(Some(root), "no longer there, removed from the snapshot");
            continue;
        }
        let reason = "not saved, it is ignored, unknown to Git or on another filesystem";
        warn(Some(root), reason);
    }
    for e in old.misread() {
        let mut e = e.clone();
        fields.trim(&mut e);
        if first {
            fields.mark_gaps(&mut e);
        }
        if captured.fits(&e) && below(&h.paths, e.path.bytes()) {
            captured.keep_misread(e);
        }
    }
    let changed = changed + old.left_out;
    drop(old);
    if first {
        let usual = Fields::usual(h.git);
        settle(&mut h, fields, usual, &captured)?;
    }
    let private = captured.has_private();
    let entries = captured.len() + captured.misread().len();
    let mut data = tempfile::tempfile()?;
    write(&h, h.fields, &captured, &mut data)?;
    drop(captured);
    read_back(&data)?;
    tree.check_selection()?;
    tree.dest.publish(&data, private)?;
    Ok(Outcome { entries, changed })
}
