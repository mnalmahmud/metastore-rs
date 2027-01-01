//! Check every entry, create missing directories, then diff or restore.
//! Nothing permanent happens before all entries have been checked.
use super::{
    adapt::{drop_unsupported, simplify_permissions},
    directories::{create_directory, prune},
    *,
};
use crate::{
    change::Change,
    difference::Property,
    entry::{Entry, Kind},
    execution::Execution,
    identity::{Identity, Role},
    path_index::Paths,
    plan::{Plan, permission_planner, plan},
    positions::Positions,
    relpath::parent_of,
    report::{Component, Failures, Problem, Stage},
};

struct Run<'a> {
    tree: &'a Tree,
    entries: &'a Entries,
    verbose: bool,
    options: &'a crate::RestoreOptions,
    /// Otherwise only say what would change.
    apply: bool,
    /// Receives what differs, or what was changed.
    found: Option<&'a mut dyn FnMut(Difference) -> io::Result<()>>,
    /// Entries that differ from the snapshot for this run only.
    merged: Entries,
    hard_links: HashMap<(u64, u64), crate::links::HardLinks<'a>>,
    /// Accounts as they are when the first change needs them. Asking again for
    /// each file could start `getent` thousands of times.
    accounts: SystemAccounts,
    /// Directories opened for this run, parents first.
    opened: Vec<(&'a Path, crate::lent_access::LentAccess)>,
    failures: Failures,
    /// Directories that did not exist, which count as changed.
    created: HashSet<&'a Path>,
    outcome: Outcome,
}
struct Inspected<'a> {
    positions: Positions,
    comparisons: Vec<(&'a Path, Comparison)>,
    spellings: Spellings<'a>,
}
struct Admitted {
    positions: Positions,
    /// Unrecorded parents of missing directories, as they were checked.
    external: Positions,
}

pub(super) fn restore(
    tree: &Tree,
    entries: &Entries,
    scope: &[PathBuf],
    verbose: bool,
    options: &crate::RestoreOptions,
    apply: bool,
    found: Option<&mut dyn FnMut(Difference) -> io::Result<()>>,
) -> Result<Outcome> {
    let mut run = Run {
        tree,
        entries,
        verbose,
        options,
        apply,
        // The reference has to be as short as the others.
        found: found.map(|found| found as _),
        merged: Entries::new(),
        hard_links: HashMap::new(),
        accounts: tree.accounts.again(),
        opened: vec![],
        failures: Failures::default(),
        created: HashSet::new(),
        outcome: NOTHING,
    };
    run.open_directories()?;
    let Inspected {
        positions,
        mut comparisons,
        mut spellings,
    } = run.inspect()?;
    let admitted = run.admit(positions)?;
    tree.check_selection()?;
    if apply {
        let ready = run.create(admitted)?;
        let blocked = run.failures.count() != 0;
        let mut removed = vec![];
        let pruned = run.prune(&ready, blocked, &mut spellings, &mut removed);
        run.outcome.changed += removed.len();
        for p in &removed {
            run.tell(Difference::kinds(p, Property::Extra, None, Some(Kind::Dir)))?;
        }
        pruned?;
        drop(spellings);
        tree.check_selection()?;
        // The names of one file can be in several folders, so do those files while
        // all folders are still open.
        for linked in [true, false] {
            for row in ready.replay_back(entries) {
                let (p, id) = row?;
                let id = id.ok_or("missing execution identity")?;
                let group = run.hard_links.get(&id.target.node);
                if group.is_some_and(|g| !g.others.is_empty()) != linked {
                    continue;
                }
                if !linked {
                    run.close(p);
                }
                run.execute(p, id)?;
            }
        }
        run.close(Path::new(""));
    } else {
        // What `restore` cannot restore would also stop it from removing anything.
        let stuck = |(p, item): &(&Path, Comparison)| match item {
            Comparison::Missing => !entries.directory(p),
            Comparison::Other(_) => true,
            Comparison::Present(_) => false,
        };
        let blocked = run.failures.count() != 0 || comparisons.iter().any(stuck);
        let mut extra = vec![];
        run.prune(&admitted.positions, blocked, &mut spellings, &mut extra)?;
        let mut unrecorded = tree.unrecorded(entries, scope, &mut spellings)?;
        let gone: HashSet<_> = extra.iter().collect();
        unrecorded.retain(|(p, _)| !gone.contains(p));
        drop(spellings);
        for row in admitted.positions.replay(entries) {
            let (_, p, id) = row?;
            comparisons.push((
                p,
                Comparison::Present(id.ok_or("missing comparison identity")?),
            ));
        }
        // Report in the order of the snapshot.
        comparisons.sort_unstable_by(|(a, _), (b, _)| {
            let [a, b] = [a, b].map(|p| p.as_os_str().as_encoded_bytes());
            crate::snapshot::order(a, b)
        });
        for (p, item) in comparisons {
            match item {
                Comparison::Present(id) => run.execute(p, id)?,
                Comparison::Missing => {
                    run.outcome.changed += 1;
                    run.tell(Difference::kinds(
                        p,
                        Property::Missing,
                        entries.kind(p),
                        None,
                    ))?
                }
                Comparison::Other(live) => {
                    run.outcome.changed += 1;
                    let recorded = entries.kind(p);
                    run.tell(Difference::kinds(p, Property::Type, recorded, Some(live)))?
                }
            }
        }
        for p in extra {
            run.outcome.changed += 1;
            run.tell(Difference::kinds(
                &p,
                Property::Extra,
                None,
                Some(Kind::Dir),
            ))?;
        }
        for (p, kind) in unrecorded {
            run.tell(Difference::kinds(
                &p,
                Property::Unrecorded,
                None,
                Some(kind),
            ))?;
        }
    }
    let message = match (run.failures.count(), run.outcome.entries) {
        (0, _) if tree.conflicted => "files with a merge conflict were left out".into(),
        (0, _) => return Ok(run.outcome),
        (failed, all) => format!(
            "{failed} of {} could not be {}",
            // A folder can fail before anything in it was counted.
            crate::report::entries(all.max(failed)),
            if apply { "fully restored" } else { "compared" }
        ),
    };
    Err(crate::report::Incomplete(message).into())
}

impl Drop for Run<'_> {
    fn drop(&mut self) {
        // Children before parents, as the names inside need the parents.
        while self.opened.pop().is_some() {}
    }
}
impl<'a> Run<'a> {
    /// A directory without search permission hides everything below it. Let
    /// its owner in until its own turn comes, after all its descendants.
    fn open_directories(&mut self) -> Result<()> {
        if !self.apply {
            return Ok(());
        }
        for p in self.entries.keys().filter(|p| self.entries.directory(p)) {
            crate::signals::Interrupts::check()?;
            if self.tree.skip(p, true)
                || self.tree.beyond(p)
                || self.tree.index.active
                    && !self.tree.index.required_parent(p)
                    && self.tree.git_never_enters(p).unwrap_or(true)
            {
                continue;
            }
            // Anything unusual is reported by the inspection that follows.
            let Ok(obj) = Object::inspect(&self.tree.root, p) else {
                continue;
            };
            if obj.meta.is_dir()
                && !self.tree.mounted(p, &obj)
                && obj.meta.mode & ENTER != ENTER
                && owned(&obj.meta)
                && !pseudo_filesystem(&obj.handle)?
                && !obj.searchable()
                && let Ok(opened) = crate::lent_access::grant(&obj, ENTER)
            {
                self.tree
                    .opened
                    .borrow_mut()
                    .insert(p.into(), obj.meta.mode);
                self.opened.push((p, opened));
            }
        }
        Ok(())
    }
    fn tell(&mut self, difference: Difference) -> io::Result<()> {
        self.found
            .as_mut()
            .map_or(Ok(()), |found| found(difference))
    }
    fn load(&self, p: &Path) -> Result<Entry> {
        if self.merged.contains_key(p) {
            self.merged.load(p)
        } else {
            self.entries.load(p)
        }
    }

    fn inspect(&mut self) -> Result<Inspected<'a>> {
        let (tree, entries, apply) = (self.tree, self.entries, self.apply);
        let options = self.options;
        let mut comparisons = Vec::new();
        let mut spellings = Spellings::new(apply);
        let directories =
            tree.directories_to_restore(entries, &mut spellings, &mut self.failures)?;
        let mut positions = Positions::default();
        let mut folder = Folder::default();
        for (ordinal, p) in entries.keys().enumerate() {
            crate::signals::Interrupts::check()?;
            let dir = entries.directory(p);
            if tree.skip(p, dir) || tree.beyond(p) || !tree.index.selected(p, dir) {
                continue;
            }
            if dir && tree.index.active && p != Path::new(".") && !directories.has_descendant(p) {
                continue;
            }
            self.outcome.entries += 1;
            spellings.prefixes(&tree.root, p, |q| entries.directory(q))?;
            let (ids, mut obj) = match folder.inspect(&tree.root, p) {
                Ok(obj) => obj,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if tree.existing_only {
                        self.outcome.entries -= 1;
                        continue;
                    }
                    if apply && dir {
                        positions.push(ordinal, None);
                    } else if apply {
                        self.failures.add(p, "missing")
                    } else {
                        comparisons.push((p, Comparison::Missing));
                    }
                    continue;
                }
                Err(err) if met_link(&err) => {
                    self.failures
                        .record(p, Stage::Inspect, "a parent is a symbolic link");
                    continue;
                }
                // One name that cannot be used here must not stop the others.
                Err(err) => {
                    self.failures.record(p, Stage::Inspect, err);
                    continue;
                }
            };
            let id = obj.file_id.node;
            if tree.dest.is_snapshot_or_lock(id)
                || pseudo_filesystem(&obj.handle)?
                || tree.mounted(p, &obj)
            {
                self.outcome.entries -= 1;
                continue;
            }
            spellings.record(&tree.root, p, obj.file_id)?;
            if entries.kind(p) == Some(Kind::Symlink) && tree.index.stands_for_link(p, &obj.meta) {
                self.outcome.entries -= 1;
                continue;
            }
            let kind = Kind::from_mode(obj.meta.mode)?;
            if let Some(recorded) = entries.kind(p)
                && recorded != kind
            {
                if apply {
                    let reason = crate::difference::misplaced(recorded, Some(kind));
                    self.failures.add(p, reason);
                } else {
                    comparisons.push((p, Comparison::Other(kind)));
                }
                continue;
            }
            if obj.meta.links > 1 && !dir {
                let group = self
                    .hard_links
                    .entry(id)
                    .or_insert(crate::links::HardLinks {
                        first: p,
                        links: obj.meta.links,
                        seen: 0,
                        others: vec![],
                        conflict: None,
                    });
                group.seen += 1;
                if group.seen > 1 {
                    group.others.push((p, ids));
                    if group.conflict.is_none() {
                        let source = if group.seen == 2 {
                            entries
                        } else {
                            &self.merged
                        };
                        let mut state = source.load(group.first)?;
                        match crate::links::merge(
                            &mut state,
                            &entries.load(p)?,
                            &tree.accounts,
                            options.permissive,
                        ) {
                            Ok(()) => self.merged.insert(group.first.into(), &state)?,
                            Err(err) => group.conflict = Some(err.to_string()),
                        }
                    }
                    continue;
                }
            }
            // Fail before any change if this object cannot be opened.
            if apply && let Err(err) = obj.ensure_readable() {
                self.failures.record(p, Stage::Preflight, err);
                continue;
            }
            positions.push(ordinal, Some(ids));
        }
        drop(directories);
        if apply && !options.prune {
            spellings = Spellings::default();
        }
        Ok(Inspected {
            positions,
            comparisons,
            spellings,
        })
    }

    /// Settle hard links, fit entries to this system and check live
    /// prerequisites before any directory is created or property changed.
    fn admit(&mut self, positions: Positions) -> Result<Admitted> {
        let entries = self.entries;
        let mut admitted = Admitted {
            positions: Positions::default(),
            external: Positions::default(),
        };
        // Directories whose recorded permissions cannot be expressed here.
        let mut unprepared = Paths::default();
        for row in positions.replay(entries) {
            let (ordinal, p, obj) = row?;
            crate::signals::Interrupts::check()?;
            if let Some(group) = obj.and_then(|id| self.hard_links.get(&id.target.node)) {
                if let Some(reason) = &group.conflict {
                    self.failures.record(p, Stage::HardLinks, reason);
                    continue;
                }
                if self.verbose && group.links > group.seen {
                    let text = "other names of this file get the same metadata";
                    warn(Some(p), text);
                }
            }
            let recorded = self.load(p)?;
            let mut entry = recorded.clone();
            drop_unsupported(&mut entry, p, self.verbose);
            let simplified = simplify_permissions(
                self.tree,
                entries,
                p,
                &mut entry,
                self.options,
                self.apply,
                self.verbose,
            );
            let check = match simplified {
                Err(err) if obj.is_none() => Err(err),
                simplified => {
                    if let Err(err) = simplified {
                        self.failures
                            .problem(p, &Problem::new(Component::Perms, err));
                        *entry.sides_mut().0 = None;
                        unprepared.insert(p, ());
                    }
                    self.prerequisites(p, obj, &unprepared)
                }
            };
            let parent = match check {
                Ok(parent) => parent,
                Err(err) => {
                    self.failures.record(p, Stage::Preflight, err);
                    continue;
                }
            };
            for message in crate::identity::fallbacks(&self.tree.accounts, &entry) {
                warn(Some(p), message);
            }
            if entry != recorded {
                self.merged.insert(p.to_owned(), &entry)?;
            }
            if parent.is_some() {
                admitted.external.push(ordinal, parent);
            }
            admitted.positions.push(ordinal, obj);
        }
        Ok(admitted)
    }

    /// Return the parent of a missing directory if the snapshot lacks it.
    fn prerequisites(
        &self,
        p: &Path,
        obj: Option<PathIds>,
        unprepared: &Paths<()>,
    ) -> Result<Option<PathIds>> {
        if !self.apply || obj.is_some() {
            return Ok(None);
        }
        let parent = parent_of(p);
        if unprepared.contains_key(parent) {
            return Err("parent permissions cannot be prepared".into());
        }
        if self.entries.contains_key(parent) {
            return Ok(None);
        }
        let (id, live) = PathIds::inspect(&self.tree.root, parent)?;
        if !live.meta.is_dir() || pseudo_filesystem(&live.handle)? {
            return Err("unavailable creation parent".into());
        }
        Ok(Some(id))
    }

    /// Create missing directories and return the positions with every identity.
    fn create(&mut self, admitted: Admitted) -> Result<Positions> {
        let entries = self.entries;
        let mut ready = admitted.positions.finalization(&self.tree.root)?;
        let mut parents: Vec<(&Path, PathIds)> = Vec::new();
        let mut external = admitted.external.replay(entries);
        for row in admitted.positions.replay(entries) {
            let (ordinal, p, obj) = row?;
            crate::signals::Interrupts::check()?;
            // The immutable entry index uses component order, keeping all
            // descendants contiguous independently of snapshot wire order.
            while parents.last().is_some_and(|(q, _)| !covers(q, p)) {
                parents.pop();
            }
            let id = if let Some(id) = obj {
                id
            } else {
                let parent = if entries.contains_key(parent_of(p)) {
                    None
                } else {
                    let (index, _, ids) = external.next().ok_or("missing parent evidence")??;
                    if index != ordinal {
                        return Err("creation parent index changed".into());
                    }
                    ids
                };
                match create_directory(
                    self.tree,
                    &self.accounts,
                    p,
                    entries,
                    &parents,
                    &self.merged,
                    parent,
                ) {
                    Ok(id) => {
                        self.created.insert(p);
                        self.outcome.changed += 1;
                        let missing = Property::Missing;
                        self.tell(Difference::kinds(p, missing, Some(Kind::Dir), None))?;
                        id
                    }
                    Err(err) => {
                        self.failures.record(p, Stage::Create, err);
                        continue;
                    }
                }
            };
            if entries.directory(p) {
                parents.push((p, id));
            }
            ready.push(ordinal, Some(id));
        }
        if external.next().is_some() {
            return Err("unused creation parent".into());
        }
        Ok(ready)
    }

    /// Remove empty unrecorded directories below each topmost recorded one, or
    /// only find them.
    fn prune(
        &mut self,
        ready: &Positions,
        blocked: bool,
        spellings: &mut Spellings,
        found: &mut Vec<PathBuf>,
    ) -> Result<()> {
        let (tree, entries) = (self.tree, self.entries);
        if !self.options.prune {
            return Ok(());
        }
        if tree.existing_only || tree.conflicted || blocked {
            let text = "--prune removed nothing, because not everything can be restored";
            warn(None, text);
            return Ok(());
        }
        tree.check_selection()?;
        let mut stuck = Default::default();
        for row in ready.replay(entries) {
            let (_, p, ids) = row?;
            if entries.directory(p)
                && (p == Path::new(".")
                    || !entries.directory(Path::new("."))
                        && !p.ancestors().skip(1).any(|q| entries.directory(q)))
            {
                ids.ok_or("missing prune anchor identity")?
                    .reopen(&tree.root, p)?;
                prune(tree, entries, p, self.apply, spellings, found, &mut stuck)?;
            }
        }
        for (p, reason) in stuck {
            if self.apply {
                // The message at the end says how many of all entries failed.
                self.outcome.entries += usize::from(!entries.contains_key(&p));
                self.failures.add(&p, reason);
            } else {
                warn(Some(&p), reason);
            }
        }
        Ok(())
    }

    /// Close the folders from this path on. Everything in them is done, even if
    /// they were skipped themselves.
    fn close(&mut self, p: &Path) {
        while let Some((q, mut opened)) = self.opened.pop_if(|(q, _)| *q >= p) {
            if let Err(err) = opened.finish() {
                self.failures.record(q, Stage::Execute, err);
            }
        }
    }
    /// Report or change one object. Only a failure to report stops the run.
    fn execute(&mut self, p: &Path, id: PathIds) -> Result<()> {
        let e = &self.load(p)?;
        crate::signals::Interrupts::check()?;
        let mut stage = Stage::Execute;
        if self.apply {
            let mut done = vec![];
            if let Err(err) = self.update(p, id, e, &mut stage, &mut done) {
                self.failures.record(p, stage, err);
            }
            return done
                .into_iter()
                .try_for_each(|d| self.tell(d))
                .map_err(Into::into);
        }
        match self.compare(p, id, e) {
            Ok(rows) => rows.into_iter().try_for_each(|d| self.tell(d))?,
            Err(err) => self.failures.record(p, Stage::Inspect, err),
        }
        Ok(())
    }

    /// Reopen the object and check every other name recorded for it.
    fn check_links(&self, id: PathIds, obj: &Object) -> Result<()> {
        let group = self.hard_links.get(&id.target.node);
        if !obj.meta.is_dir() && obj.link_count()? != group.map_or(1, |g| g.links) {
            return Err("link count changed".into());
        }
        for (name, ids) in group.iter().flat_map(|g| &g.others) {
            crate::signals::Interrupts::check()?;
            ids.reopen(&self.tree.root, name)
                .map_err(|err| format!("{}: {err}", display(name)))?;
        }
        Ok(())
    }

    fn note_unsupported(&self, p: &Path, reasons: impl IntoIterator<Item = String>) {
        if self.verbose {
            for reason in reasons {
                warn(Some(p), reason);
            }
        }
    }

    fn compare(&mut self, p: &Path, id: PathIds, e: &Entry) -> Result<Vec<Difference>> {
        let obj = id.reopen(&self.tree.root, p)?;
        self.check_links(id, &obj)?;
        let plan = plan(&obj, e, &self.tree.accounts, None);
        self.note_unsupported(p, plan.unsupported);
        for problem in &plan.problems {
            self.failures.problem(p, problem);
        }
        let rows = crate::difference::find(p, &obj, e, &plan.changes, &self.tree.accounts)?;
        self.outcome.changed += usize::from(!rows.is_empty());
        Ok(rows)
    }

    fn update(
        &mut self,
        p: &Path,
        id: PathIds,
        e: &Entry,
        stage: &mut Stage,
        done: &mut Vec<Difference>,
    ) -> Result<()> {
        let mut obj = id.reopen(&self.tree.root, p)?;
        self.check_links(id, &obj)?;
        obj.ensure_readable()?;
        let Plan {
            changes,
            problems,
            unsupported,
            ids,
        } = plan(&obj, e, &self.tree.accounts, None);
        self.note_unsupported(p, unsupported);
        let mut run = Execution {
            ids,
            problems,
            unsupported: vec![],
        };
        let planned = changes.len();
        // A new folder was already passed on as a whole.
        if self.found.is_some() && planned != 0 && !self.created.contains(p) {
            *done = crate::difference::find(p, &obj, e, &changes, &self.tree.accounts)
                .unwrap_or_else(|_| crate::difference::bare(p, &changes));
        }
        let result = if planned == 0 {
            Ok(())
        } else {
            self.change(p, id, e, &mut obj, changes, &mut run)
                .and_then(|()| {
                    *stage = Stage::Verify;
                    self.verify(p, id, e, &mut obj, &mut run)
                })
        };
        if !done.is_empty() {
            self.keep_done(p, id, e, &mut obj, done);
        }
        let changed = run.unsupported.len() < planned;
        self.note_unsupported(p, run.unsupported.into_iter().map(|(_, reason)| reason));
        for problem in &run.problems {
            self.failures.problem(p, problem);
        }
        if changed && result.is_ok() && run.problems.is_empty() && !self.created.contains(p) {
            self.outcome.changed += 1;
        }
        result
    }

    /// Keep only what is now as it was saved. A change can be refused, or a
    /// stricter one made in its place, and a message then says so.
    fn keep_done(
        &self,
        p: &Path,
        id: PathIds,
        e: &Entry,
        obj: &mut Object,
        done: &mut Vec<Difference>,
    ) {
        let left = id.reopen(&self.tree.root, p).and_then(|now| {
            obj.meta = now.meta;
            let plan = plan(obj, e, &self.accounts, None);
            let left = crate::difference::find(p, obj, e, &plan.changes, &self.accounts)?;
            Ok((left, plan.problems))
        });
        let Ok((left, problems)) = left else {
            done.clear();
            return;
        };
        done.retain(|row| {
            let same = |other: &Difference| {
                other.property == row.property && (other.name.is_none() || other.name == row.name)
            };
            let unsure = |problem: &Problem| problem.component.property() == row.property;
            !left.iter().any(same) && !problems.iter().any(unsure)
        });
    }

    fn change(
        &self,
        p: &Path,
        id: PathIds,
        e: &Entry,
        obj: &mut Object,
        changes: Vec<Change>,
        run: &mut Execution,
    ) -> Result<()> {
        let root = &self.tree.root;
        let accounts = &self.accounts;
        if e.names_accounts() && plan(obj, e, accounts, None).changes != changes {
            return Err("the file or its accounts changed meanwhile".into());
        }
        self.note_reused_numbers(p, e, &changes, accounts)?;
        crate::flags::without_protection(obj, changes, false, |changes| {
            run.run(
                changes,
                || {
                    self.check_links(id, obj)?;
                    id.reopen(root, p).map(drop)
                },
                |change| change.apply(obj),
                |ids| {
                    let mut current = id.reopen(root, p)?;
                    current.ensure_readable()?;
                    match permission_planner(e, accounts)? {
                        Some(planner) => planner.plan(&current, accounts, ids, false),
                        None => Ok(Default::default()),
                    }
                },
            )
        })
    }

    fn verify(
        &self,
        p: &Path,
        id: PathIds,
        e: &Entry,
        obj: &mut Object,
        run: &mut Execution,
    ) -> Result<()> {
        self.check_links(id, obj)?;
        obj.meta = id.reopen(&self.tree.root, p)?.meta;
        // Refused identities stay refused, so only real leftovers remain.
        let now = plan(obj, e, &self.accounts, Some(run.ids));
        let skipped = |op: &Change| run.unsupported.iter().any(|(e, _)| e.same(op));
        let left = now.changes.iter().filter(|op| !skipped(op));
        let left = left.map(|op| Problem::new(op.component(), "the change did not persist"));
        let left = Vec::from_iter(left);
        for problem in now.problems.into_iter().chain(left) {
            let component = problem.component;
            if !run.problems.iter().any(|p| p.component == component) {
                run.problems.push(problem);
            }
        }
        Ok(())
    }

    /// A bare number may belong to somebody else on this system.
    fn note_reused_numbers(
        &self,
        p: &Path,
        e: &Entry,
        changes: &[Change],
        accounts: &SystemAccounts,
    ) -> Result<()> {
        for change in changes {
            let (role, number) = match *change {
                Change::Owner(id) => (Role::Owner, id),
                Change::Group(id) => (Role::Group, id),
                _ => continue,
            };
            if let Some(Identity::Id(_)) = e.identity(role)
                && let Some(name) = accounts.name(role, number)?
            {
                let key = role.key();
                warn(
                    Some(p),
                    format_args!("{key}: number {number} is {} on this system", name.encode()),
                );
            }
        }
        Ok(())
    }
}
