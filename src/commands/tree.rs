//! Live selection, retained subtrees and historical metadata.
use super::*;
use crate::{
    entry::{Entry, Kind},
    identity::{Identity, Role, Unresolved},
    line::Line,
    policy::Permissions,
};
#[derive(Debug, thiserror::Error)]
#[error("{}: cannot read this folder, permission denied", display(.0))]
struct Closed(PathBuf);
/// Why a walk looks at the tree.
#[derive(Clone, Copy)]
pub(super) enum Walk<'a> {
    /// To record it. What cannot be read keeps its history.
    Save(&'a Entries),
    /// Everything has to be readable.
    Strict,
    /// To mention what is new. Problems are for `save` to report.
    Glance(&'a Entries),
}
/// The device of each root. Only a snapshot of one filesystem needs them.
pub(super) fn devices(root: &File, h: &Header) -> HashMap<PathBuf, u64> {
    let paths = h.paths.iter().filter(|_| h.skip_mounts);
    // The command itself reports a root that cannot be used.
    let device = |p: &PathBuf| Some((p.clone(), Object::inspect(root, p).ok()?.evidence.node.0));
    paths.filter_map(device).collect()
}
impl Tree {
    /// Whether another filesystem starts here. Like `find -xdev`, only look at
    /// directories, because overlays give files a device of their own.
    pub(super) fn mounted(&self, p: &Path, obj: &Object) -> bool {
        let home = p
            .ancestors()
            .chain([Path::new(".")])
            .find_map(|q| self.devices.get(q));
        let foreign = obj.meta.is_dir() && home.is_some_and(|dev| *dev != obj.evidence.node.0);
        if foreign {
            self.mounts.borrow_mut().insert(p.into());
        }
        foreign
    }
    /// Whether a mount found earlier holds this path.
    pub(super) fn beyond(&self, p: &Path) -> bool {
        let mounts = self.mounts.borrow();
        !mounts.is_empty() && p.ancestors().any(|q| mounts.contains(q))
    }
    pub(super) fn excluded(&self, p: &Path, dir: bool) -> bool {
        crate::relpath::misread(p.as_os_str().as_encoded_bytes())
            || p.components().any(|c| c.as_os_str() == ".git")
            || self.dest.reserved.contains(&self.cwd.join(p))
            || self.index.administrative(&self.cwd.join(p))
            || selection::ignored(&self.exclude, p, dir)
    }
    pub(super) fn skip(&self, p: &Path, dir: bool) -> bool {
        self.index.protected(p) || self.excluded(p, dir)
    }
    /// Save refuses unmerged paths. Other commands skip them.
    pub(super) fn check_conflicts(&mut self, scope: &[PathBuf], save: bool) -> Result<()> {
        for name in self.index.conflicts() {
            if !scope
                .iter()
                .any(|root| covers(root, name) || covers(name, root))
                || self.excluded(name, false)
            {
                continue;
            }
            if save {
                return Err(format!("{}: merge conflict", display(name)).into());
            }
            crate::report::notice!("error: {}: merge conflict, left out", display(name));
            self.conflicted = true;
        }
        Ok(())
    }
    /// Inspect every selected live object.
    pub(super) fn capture(
        &self,
        fields: Fields,
        scope: &[PathBuf],
        old: &Entries,
        save: bool,
    ) -> Result<Entries> {
        let mut requests = Vec::new();
        let mut spellings = Spellings::default();
        if save {
            let recorded = old.keys().filter(|p| in_scope(scope, p));
            let paths = scope.iter().map(PathBuf::as_path).chain(recorded);
            // The folder of a named path may be recorded, but nobody looks at it.
            let seen = |q: &Path| in_scope(scope, q) && old.directory(q);
            self.seed_spellings(old, paths, seen, &mut spellings)?;
        }
        let walk = if save { Walk::Save(old) } else { Walk::Strict };
        for p in scope {
            self.visit_selected(p, walk, &mut spellings, |r| {
                requests.push(r);
                Ok(())
            })?;
        }
        drop(spellings);
        let timed = fields.contains(Fields::TIME);
        let touched = requests
            .iter()
            .filter(|r| timed && self.dest.touches(r.expected.node));
        let touched: Vec<_> = touched.map(|r| r.path.clone()).collect();
        let mut entries = crate::inspection::capture(
            &self.root,
            requests,
            crate::budget::workers(&self.root),
            old,
            &self.accounts,
            fields,
            &self.notes,
        )?;
        for p in touched {
            let mut e = entries.load(&p)?;
            e.time = None;
            entries.insert(p, &e)?;
        }
        Ok(entries)
    }
    pub(super) fn seed_spellings<'a>(
        &self,
        entries: &'a Entries,
        paths: impl Iterator<Item = &'a Path>,
        seen: impl Fn(&Path) -> bool,
        spellings: &mut Spellings<'a>,
    ) -> Result<()> {
        for p in paths {
            crate::signals::Interrupts::check()?;
            if !self.skip(p, entries.directory(p)) {
                spellings.prefixes(&self.root, p, &seen)?;
                spellings.lookup(&self.root, p)?;
            }
        }
        Ok(())
    }
    fn selected_parent(&self, p: &Path) -> bool {
        self.index
            .selected_parent(p, |child| !self.excluded(child, false))
    }
    pub(super) fn closed_directory(&self, p: &Path) -> Result<bool> {
        self.index
            .closed_directory(p, &mut self.ignore_rules.borrow_mut())
    }
    fn eligible_directory(&self, p: &Path) -> Result<bool> {
        if !self.index.active || p == Path::new(".") || self.selected_parent(p) {
            return Ok(true);
        }
        let ignored = self.closed_directory(p)?;
        self.ignore_decisions.borrow_mut().push((p.into(), ignored));
        Ok(!ignored)
    }
    pub(super) fn check_selection(&self) -> Result<()> {
        self.index.check()?;
        for (p, id) in self.retained.borrow().iter() {
            if Object::inspect(&self.root, p)?.evidence != *id {
                return Err(format!("{}: inaccessible directory replaced", display(p)).into());
            }
        }
        let mut rules = selection::Rules::default();
        for (p, ignored) in self.ignore_decisions.borrow().iter() {
            if self.index.closed_directory(p, &mut rules)? != *ignored {
                return Err(format!("{}: Git ignore decision changed", display(p)).into());
            }
        }
        Ok(())
    }
    pub(super) fn visit_selected(
        &self,
        p: &Path,
        walk: Walk,
        spellings: &mut Spellings,
        mut emit: impl FnMut(crate::inspection::Request) -> Result<()>,
    ) -> Result<()> {
        struct Selection {
            directory: bool,
            stand_in: bool,
            selected_child: bool,
        }
        let glance = matches!(walk, Walk::Glance(_));
        let closed = std::cell::RefCell::new(HashSet::new());
        let history = match walk {
            Walk::Save(old) => Some(old),
            _ => None,
        };
        Traversal::new(self.temporary).postorder(
            p,
            false,
            |p, id| {
                if let Walk::Glance(entries) = walk {
                    if !entries.directory(p) {
                        self.notes.add(p, "permission denied");
                        closed.borrow_mut().insert(p.to_owned());
                    }
                    return Ok(());
                }
                if !history.is_some_and(|h| h.directory(p)) || !self.eligible_directory(p)? {
                    return Err(Closed(p.into()).into());
                }
                self.retained.borrow_mut().insert(p.to_owned(), id);
                crate::report::notice!(
                    "warning: {}: permission denied, keeping what was saved",
                    display(p)
                );
                Ok(())
            },
            |p| {
                if crate::relpath::misread(p.as_os_str().as_encoded_bytes()) {
                    if !glance {
                        self.notes.add(p, MISREAD);
                    }
                    return Ok(None);
                }
                if self.skip(p, false) {
                    return Ok(None);
                }
                let obj = match Object::inspect(&self.root, p) {
                    Ok(obj) => obj,
                    Err(_) if glance => return Ok(None),
                    // An explicit root has no parent walk to observe deletion.
                    // Let reconciliation retain tracked history just as it
                    // does for a missing child of a selected directory.
                    Err(e)
                        if e.kind() == io::ErrorKind::NotFound
                            && self.index.active
                            && history.is_some_and(|old| old.contains_key(p))
                            && (self.index.tracked(p)
                                || history.is_some_and(|old| old.directory(p))) =>
                    {
                        return Ok(None);
                    }
                    Err(e) => return Err(format!("{}: {e}", display(p)).into()),
                };
                spellings.prefer(&self.root, p, &obj)?;
                let directory = obj.meta.is_dir();
                if pseudo_filesystem(&obj.handle)?
                    || self.dest.excluded(obj.evidence.node)
                    || self.mounted(p, &obj)
                    || self.skip(p, directory)
                    || !self.index.selected(p, directory)
                {
                    return Ok(None);
                }
                // Return before the walk opens an ignored directory.
                if directory && !self.index.required_parent(p) && !self.eligible_directory(p)? {
                    return Ok(None);
                }
                if !glance && obj.meta.is_file() && self.index.executable_mismatch(p, obj.meta.mode)
                {
                    self.notes.add(p, "Git has another executable bit for it")
                }
                let stand_in = self.index.stands_for_link(p, &obj.meta);
                Ok(Some((
                    obj,
                    Selection {
                        directory,
                        stand_in,
                        selected_child: false,
                    },
                )))
            },
            |p, id, state, empty, parent| {
                if closed.borrow().contains(p) {
                    return Ok(());
                }
                if self.retained.borrow().contains_key(p) {
                    if let Some(parent) = parent {
                        parent.selected_child = true;
                    }
                    return Ok(());
                }
                if state.directory
                    && self.index.active
                    && !state.selected_child
                    && p != Path::new(".")
                    && (!empty || !self.eligible_directory(p)?)
                {
                    return Ok(());
                }
                if !state.stand_in {
                    emit(crate::inspection::Request {
                        path: p.into(),
                        expected: id,
                    })?;
                }
                if let Some(parent) = parent {
                    parent.selected_child = true;
                }
                Ok(())
            },
        )
    }

    /// What `save` would add. A new directory stands for everything in it.
    pub(super) fn unrecorded(
        &self,
        entries: &Entries,
        scope: &[PathBuf],
        spellings: &mut Spellings,
    ) -> Result<Vec<(PathBuf, Kind)>> {
        let mut found: Vec<(PathBuf, Kind)> = vec![];
        if self.existing_only {
            return Ok(found);
        }
        for root in scope {
            self.visit_selected(root, Walk::Glance(entries), spellings, |request| {
                let p = request.path;
                if p == Path::new(".") || entries.contains_key(&p) {
                    return Ok(());
                }
                let kind = Kind::from_mode(request.expected.kind)?;
                // A directory comes right after everything in it.
                while found.pop_if(|(q, _)| q.starts_with(&p)).is_some() {}
                found.push((p, kind));
                Ok(())
            })?;
        }
        found.sort_unstable_by(|(p, _), (q, _)| p.cmp(q));
        Ok(found)
    }

    // A stored directory can have become an unselected, nonempty tree.
    // Walk each candidate subtree once, using the same postorder decisions
    // as save. Missing recorded directories also require their ancestors.
    pub(super) fn restore_directories<'a>(
        &self,
        entries: &'a Entries,
        spellings: &mut Spellings<'a>,
        failures: &mut crate::report::Failures,
    ) -> Result<crate::path_index::Paths<()>> {
        let mut selected = crate::path_index::Paths::default();
        if !self.index.active {
            return Ok(selected);
        }
        // A parent walk yields physical names. Seed stored spellings
        // before that walk so filtering cannot discard a variant or hide
        // a collision. Keep the same registry through inspection and prune.
        self.seed_spellings(
            entries,
            entries.keys().filter(|p| entries.directory(p)),
            |q| entries.directory(q),
            spellings,
        )?;
        let mut walked: Option<&Path> = None;
        for p in entries.keys().filter(|p| entries.directory(p)) {
            if self.skip(p, true) || p == Path::new(".") {
                continue;
            }
            if self.selected_parent(p) {
                selected.insert(p, ());
                continue;
            }
            match Object::inspect(&self.root, p) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if self.eligible_directory(p)? {
                        selected.insert(p, ());
                    }
                }
                // Leave lookup errors and type mismatches to binding inspection.
                Err(_) => selected.insert(p, ()),
                Ok(obj) if !obj.meta.is_dir() => selected.insert(p, ()),
                Ok(_) if walked.is_some_and(|root| p.starts_with(root)) => (),
                Ok(_) => {
                    walked = Some(p);
                    if let Err(err) = self.visit_selected(p, Walk::Strict, spellings, |request| {
                        if entries.directory(&request.path) {
                            selected.insert(request.path, ());
                        }
                        Ok(())
                    }) {
                        let inspect = crate::report::Stage::Inspect;
                        match err.downcast_ref() {
                            Some(Closed(q)) => failures.record(q, inspect, "permission denied"),
                            None => failures.record(p, inspect, err),
                        }
                    }
                }
            }
        }
        Ok(selected)
    }
}
/// Keep what the other kind of system recorded. Record the rules of Windows only
/// if they are not what the permissions of Unix become there.
#[cfg(windows)]
fn keep_foreign(old: &Entries, tree: &Tree, p: &Path, v: &Entry, e: &mut Entry) -> Result<()> {
    e.permissions.clone_from(&v.permissions);
    // Another name for the same account is no change.
    if let (Some(recorded), Some(live)) = (&v.windows_owner, &e.windows_owner)
        && crate::rules::resolve(recorded, &tree.accounts)?
            == crate::rules::resolve(live, &tree.accounts)?
    {
        e.windows_owner = Some(recorded.clone());
    }
    let (Some(_), Some(live)) = (&e.permissions, &e.windows) else {
        return Ok(());
    };
    let equal = |wanted: Option<Permissions>| {
        let wanted = wanted.unwrap_or_else(|| Permissions::rules(vec![]));
        crate::rules::equal(
            &wanted,
            live,
            e.kind == crate::entry::Kind::Dir,
            &tree.accounts,
        )
    };
    let same = super::adapt::convert(tree, old, p, v, false).and_then(equal);
    // They can also come from `restore --permissive`.
    let wider = || {
        let wanted = super::adapt::converted(tree, old, p, v, true).ok()?;
        equal(wanted.map(|(policy, _)| policy)).ok()
    };
    match same.map(|same| same || wider() == Some(true)) {
        Ok(true) => e.windows = None,
        Ok(false) => (),
        Err(err) => tree
            .notes
            .add(p, format_args!("cannot compare with its perms, {err}")),
    }
    Ok(())
}
#[cfg(unix)]
fn keep_foreign(old: &Entries, tree: &Tree, p: &Path, v: &Entry, e: &mut Entry) -> Result<()> {
    e.windows_owner.clone_from(&v.windows_owner);
    // Without rules of its own the file can follow the mode from now on.
    if v.permissions.is_none() && v.windows == Some(Permissions::rules(vec![])) {
        return Ok(());
    }
    e.windows.clone_from(&v.windows);
    let Some(live) = e.permissions.as_ref().filter(|_| v.windows.is_some()) else {
        return Ok(());
    };
    if v.permissions.is_none() {
        let same = |wanted: Permissions| {
            live.access.is_none()
                && crate::permissions::equivalent(&wanted, live, &tree.accounts).unwrap_or(false)
        };
        let wanted = super::adapt::convert(tree, old, p, v, false);
        // They can also come from `restore --permissive`.
        let wider = || {
            super::adapt::converted(tree, old, p, v, true)
                .ok()
                .flatten()
        };
        if wanted.ok().flatten().is_some_and(same) || wider().is_some_and(|(v, _)| same(v)) {
            e.permissions = None;
        }
    }
    if e.permissions != v.permissions {
        tree.notes
            .add(p, "perms: saved, but windows_perms stays the same");
    }
    Ok(())
}
pub(super) fn reconcile(
    old: &Entries,
    new: &mut Entries,
    tree: &Tree,
    scope: &[PathBuf],
    fields: Fields,
    first: bool,
) -> Result<usize> {
    let mut changed = 0;
    // Retained history follows the current list like everything else.
    let narrowed = std::cell::Cell::new(0);
    let recorded = |p: &Path, first: bool| -> Result<crate::entry::Entry> {
        let mut entry = old.load(p)?;
        narrowed.update(|n| n + usize::from(fields.trim(&mut entry)));
        if first {
            fields.mark_gaps(&mut entry);
        }
        Ok(entry)
    };
    let retained = tree.retained.borrow();
    for p in old.keys() {
        if !in_scope(scope, p) {
            // A saved path can now be below what used to be a file.
            if old.directory(p) || !scope.iter().any(|root| root.starts_with(p)) {
                new.insert(p.to_owned(), &recorded(p, first)?)?;
            }
            continue;
        }
        if tree.beyond(p) {
            continue;
        }
        if tree.index.sparse(p) && !tree.excluded(p, old.directory(p)) {
            new.insert(p.to_owned(), &recorded(p, first)?)?;
            continue;
        }
        if !retained.is_empty()
            && (retained.contains_key(Path::new("."))
                || p.ancestors().any(|q| retained.contains_key(q)))
        {
            let dir = old.directory(p);
            if !tree.skip(p, dir) && tree.index.selected(p, dir) {
                let eligible = match tree.eligible_directory(p) {
                    // Nobody can see what it holds, so what was saved stays.
                    Err(err) if crate::report::denied(err.as_ref()) => true,
                    result => result?,
                };
                if dir && !eligible {
                    return Err(
                        format!("{}: uncertain selection in retained subtree", display(p)).into(),
                    );
                }
                new.insert(p.to_owned(), &recorded(p, first)?)?;
            }
            continue;
        }
        if tree.index.tracked(p) && !new.contains_key(p) && !tree.skip(p, false) {
            new.insert(p.to_owned(), &recorded(p, first)?)?;
            continue;
        }
        if !new.contains_key(p) {
            continue;
        }
        let before = narrowed.get();
        let v = &recorded(p, false)?;
        let captured = new.load(p)?;
        let e = &mut captured.clone();
        if e.kind != v.kind {
            changed += usize::from(narrowed.get() == before);
            continue;
        }
        for role in Role::ALL {
            let Some(id) = v.identity(role) else {
                continue;
            };
            let Some(live) = e.identity(role) else {
                // Keep what Windows cannot show for the systems that can.
                if cfg!(windows) {
                    *e.identity_mut(role) = Some(id.clone());
                }
                continue;
            };
            let number = live.number();
            match resolve(&tree.accounts, role, id) {
                Ok(id) if Some(id) != number => (),
                Ok(_) => {
                    let mut id = id.clone();
                    // Names without a number gain it here.
                    if let Identity::Named { id: missing, .. } = &mut id {
                        *missing = missing.or(number);
                    }
                    *e.identity_mut(role) = Some(id);
                }
                Err(err) if err.is::<Unresolved>() => tree
                    .notes
                    .add(p, format_args!("saving the live {}, {err}", role.key())),
                Err(err) => return Err(format!("{}: {err}", display(p)).into()),
            }
        }
        // Keep the exact time if this filesystem only rounded it.
        if let (Some(recorded), Some(live)) = (v.time, e.time)
            && recorded.matches(live)
        {
            e.time = v.time;
        }
        e.flags.fill(v.flags);
        if e.project.is_none() {
            e.project.clone_from(&v.project);
        }
        e.security.fill(&v.security);
        e.xattrs.retain(&v.xattrs);
        // Neither this system nor this user may be able to see everything, and
        // the line may not have said so yet.
        let mut unknown = e.unknown.or(v.unknown);
        if first {
            let mut gaps = fields.missing(v).without(Fields::WINDOWS_PERMS);
            if !e.flags.known().is_empty() {
                gaps.set(Fields::FLAGS, false);
            }
            unknown = unknown.or(gaps);
        }
        e.unknown = unknown.and(fields.missing(e));
        if let (Some(original), Some(observed)) = (v.sides().0, e.sides().0) {
            let updated = crate::permissions::reconcile(original, observed, e.kind, &tree.accounts);
            let updated = match updated {
                Ok(policy) => policy,
                // This system could never have installed the recorded policy, or not
                // in a way that can be compared,
                // so the live one says nothing about an intended edit.
                Err(err)
                    if err.is::<Unresolved>() || err.is::<crate::permissions::Incomparable>() =>
                {
                    tree.notes
                        .add(p, format_args!("perms: kept as they were saved, {err}"));
                    for role in [Role::Owner, Role::Group] {
                        let live = e.identity_mut(role);
                        if live.is_none() {
                            live.clone_from(v.identity(role));
                        }
                    }
                    original.clone()
                }
                Err(err) => return Err(format!("{}: {err}", display(p)).into()),
            };
            *e.sides_mut().0 = Some(updated);
        }
        keep_foreign(old, tree, p, v, e)?;
        for message in crate::identity::fallbacks(&tree.accounts, e) {
            tree.notes.add(p, message);
        }
        // What a line leaves out has more than one form here.
        let settled = |e: &Entry| Line::new(e.clone(), fields).entry(fields);
        let same = narrowed.get() != before || e == v || settled(e)? == settled(v)?;
        changed += usize::from(!same);
        // The spool only grows, so do not write the same entry twice.
        if *e != captured {
            new.insert(p.to_owned(), e)?;
        }
    }
    // Those lines change too.
    let narrowed = narrowed.get();
    if narrowed != 0 {
        crate::report::notice!(
            "warning: {narrowed} {} what `fields` no longer lists",
            if narrowed == 1 {
                "file loses"
            } else {
                "files lose"
            }
        );
    }
    let added = new.keys().filter(|p| !old.contains_key(p)).count();
    let gone = old.keys().filter(|p| !new.contains_key(p)).count();
    Ok(added + gone + changed + narrowed)
}
