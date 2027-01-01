#![forbid(unsafe_code)]
mod adapt;
mod directories;
mod restore;
mod tree;
use crate::{
    ErrorKind, Metastore, Outcome, Restore, Result,
    accounts::SystemAccounts,
    binding::{Binding, Evidence, Folder},
    difference::Difference,
    fields::Fields,
    identity::resolve,
    native::*,
    report::{Level, notice},
    selection::{self, Index},
    snapshot::*,
    spelling::Spellings,
    storage::Destination,
    traversal::Traversal,
    work::Comparison,
};
use restore::restore;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufReader, Seek, Write},
    path::{Path, PathBuf},
};
use tree::reconcile;

pub enum Task<'a> {
    Save,
    Diff(Restore, &'a mut dyn FnMut(Difference) -> io::Result<()>),
    Restore(Restore),
    Dump(&'a mut dyn Write),
}
/// Some systems allow names that programs on Windows take for something else.
const MISREAD: &str = "this name does not work on Windows, skipped";
struct Tree {
    root: File,
    cwd: PathBuf,
    dest: Destination,
    index: Index,
    exclude: selection::Patterns,
    accounts: SystemAccounts,
    notes: crate::report::Summary,
    existing_only: bool,
    /// The device below each root, if the snapshot stays on one filesystem.
    devices: HashMap<PathBuf, u64>,
    /// Directories where another filesystem starts.
    mounts: std::cell::RefCell<HashSet<PathBuf>>,
    conflicted: bool,
    temporary: bool,
    /// The modes of folders that are only open for this run.
    opened: std::cell::RefCell<HashMap<PathBuf, u32>>,
    retained: std::cell::RefCell<HashMap<PathBuf, Evidence>>,
    ignore_rules: std::cell::RefCell<selection::Rules>,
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
fn membership(h: &mut Header, dir: &Path, first: bool, save: bool) -> Result<Index> {
    let index = Index::read(dir, selection::Discovery::Membership)?;
    if index.active && first {
        h.git = true;
    } else if !index.active && h.git {
        if save {
            return Err("the snapshot is for a Git repository, but this is none".into());
        }
        let text = "not in a Git repository, so files that are gone are not mentioned";
        notice(Level::Warning, None, text);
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
/// `kind` is what an error means, if that is known here.
pub fn run(
    m: &Metastore,
    paths: &[PathBuf],
    task: Task,
    kind: &mut Option<ErrorKind>,
) -> Result<Outcome> {
    let save = matches!(task, Task::Save);
    let dump = matches!(task, Task::Dump(_));
    let live = dump && !paths.is_empty();
    let dir = &m
        .dir
        .canonicalize()
        .map_err(|err| format!("{}: {err}", display(&m.dir)))?;
    let shown = display(&m.file);
    if !live
        && !dir.join(&m.file).try_exists()?
        && let Some(home) = above(dir, &m.file)
    {
        let home = display(home);
        return Err(
            format!("the {shown} of this worktree is in {home}, run metastore there").into(),
        );
    }
    let dest = Destination::open(&dir.join(&m.file), save, live)
        .map_err(|err| format!("{}: {err}", display(&m.file)))?;
    let input = if live { None } else { dest.original.as_ref() };
    if input.is_none() && !live && !save {
        *kind = Some(ErrorKind::NoSnapshot);
        return Err(format!("no {shown} here, run `metastore save` first").into());
    }
    let notes = crate::report::Summary::new(Level::Warning, m.verbose);
    let (mut h, mut entries) = match input {
        // Only wrong contents make it invalid.
        Some(data) => parse(BufReader::new(data))
            .inspect_err(|err| *kind = err.is::<InvalidRecord>().then_some(ErrorKind::Invalid))?,
        None => (Header::new(false), Entries::new()),
    };
    let task = match task {
        Task::Dump(out) if !live => {
            return write(&h, Fields::ALL, &entries, out).map(|()| NOTHING);
        }
        task => task,
    };
    let roots =
        crate::relpath::command_roots(paths).inspect_err(|_| *kind = Some(ErrorKind::Invalid))?;
    let scope = if roots.is_empty() {
        h.paths.clone()
    } else {
        if dump || save && input.is_none() {
            h.paths.clone_from(&roots);
        } else if save {
            h.paths.extend_from_slice(&roots);
            h.paths = crate::relpath::command_roots(&h.paths)?;
        } else {
            entries = entries
                .within(&roots, dir)
                .inspect_err(|_| *kind = Some(ErrorKind::Invalid))?;
        }
        roots
    };
    for e in entries.misread() {
        notes.add(
            String::from_utf8_lossy(e.path.bytes()).as_ref().as_ref(),
            MISREAD,
        );
    }
    let first = save && input.is_none();
    let index = if h.git || first {
        membership(&mut h, dir, first, save)?
    } else {
        Index::read(dir, selection::Discovery::Storage(dest.reserved[0].clone()))?
    };
    // Only `dump` with paths does not read it.
    if !live && index.conflicted_snapshot(&dest.reserved[0]) {
        return Err("the snapshot has a merge conflict".into());
    }
    let root = open_directory(dir)?;
    let accounts = m.accounts.as_ref().map(|p| dir.join(p));
    let mut accounts = SystemAccounts::new(accounts.as_deref())?;
    accounts.aliases = std::sync::Arc::new(h.aliases.clone());
    let mut tree = Tree {
        conflicted: false,
        temporary: matches!(task, Task::Restore(_)),
        devices: tree::devices(&root, &h),
        mounts: Default::default(),
        root,
        cwd: dir.clone(),
        dest,
        existing_only: h.git && !index.active,
        ignore_rules: Default::default(),
        ignore_decisions: Default::default(),
        retained: Default::default(),
        opened: Default::default(),
        index,
        exclude: selection::patterns(&h.ignore),
        accounts,
        notes,
    };
    tree.check_conflicts(&scope, save)?;
    let fields = if h.fields.is_empty() {
        Fields::wanted(h.git)
    } else {
        h.fields
    };
    match task {
        Task::Dump(out) => {
            let captured = tree.capture(fields, &scope, &entries, false)?;
            settle(&mut h, fields, Fields::usual(false), &captured)?;
            write(&h, Fields::ALL, &captured, out).map(|()| NOTHING)
        }
        Task::Save => publish(&tree, h, fields, &scope, entries),
        Task::Diff(options, found) => {
            restore(&tree, &entries, &scope, m.verbose, options, false, found)
        }
        Task::Restore(options) => {
            let found = &mut |_| Ok(());
            restore(&tree, &entries, &scope, m.verbose, options, true, found)
        }
    }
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
        let reason = "not saved, it is ignored, unknown to Git or on another filesystem";
        tree.notes.add(root, reason);
    }
    for e in old.misread() {
        let mut e = e.clone();
        fields.trim(&mut e);
        if first {
            fields.mark_gaps(&mut e);
        }
        if captured.fits(&e) {
            captured.keep_misread(e);
        }
    }
    drop(old);
    if first {
        let usual = Fields::usual(h.git);
        settle(&mut h, fields, usual, &captured)?;
    }
    let protected = captured.protected();
    let entries = captured.len() + captured.misread().len();
    let mut data = tempfile::tempfile()?;
    write(&h, h.fields, &captured, &mut data)?;
    drop(captured);
    data.rewind()?;
    parse(BufReader::new(&data))?;
    tree.check_selection()?;
    tree.dest.publish(&data, protected)?;
    Ok(Outcome { entries, changed })
}
