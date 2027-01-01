//! Create missing recorded directories and prune empty unrecorded ones.
use super::*;
use crate::{
    change::Change,
    entry::Entry,
    identity::Role,
    plan::{Identities, IdentityState, permission_planner},
};
pub(super) fn prune(
    tree: &Tree,
    entries: &Entries,
    root: &Path,
    remove: bool,
    spellings: &mut Spellings,
    found: &mut Vec<PathBuf>,
    stuck: &mut std::collections::BTreeMap<PathBuf, String>,
) -> Result<()> {
    // Each traversal starts at a recorded directory. Only descendants
    // are eligible for removal, and recorded paths always remain.
    if !entries.directory(root) {
        return Err("missing prune anchor".into());
    }
    let anchor = Object::inspect(&tree.root, root)?;
    let root_id = anchor.file_id;
    if pseudo_filesystem(&anchor.handle)? {
        return Err("cannot prune a pseudo-filesystem".into());
    }
    if root_id.mount == 0 {
        return Err("mount identity unavailable for pruning".into());
    }
    let stuck = std::cell::RefCell::new(stuck);
    Traversal::new(remove).postorder(
        root,
        true,
        |p, _| {
            let reason = "permission denied, folders in it are not checked for --prune";
            stuck.borrow_mut().insert(p.into(), reason.into());
            Ok(())
        },
        |p| {
            if tree.skip(p, true)
                || tree.index.active
                    && !tree.index.required_parent(p)
                    && tree.git_never_enters(p)?
            {
                return Ok(None);
            }
            let obj = Object::inspect(&tree.root, p)?;
            spellings.prefer(&tree.root, p, &obj)?;
            if !obj.meta.is_dir()
                || obj.file_id.node.0 != root_id.node.0
                || obj.file_id.mount != root_id.mount
            {
                return Ok(None);
            }
            // How many folders in it would go, if they are only counted.
            Ok(Some((obj, 0)))
        },
        |p, before, gone, _, ancestor| {
            if let Some(ancestor) = ancestor
                && !entries.contains_key(p)
                && !stuck.borrow().contains_key(p)
                && (!tree.index.active
                    || !tree.index.required_parent(p) && !tree.git_never_enters(p)?)
            {
                let parent = parent(&tree.root, p)?;
                let name = Path::new(p.file_name().ok_or("cannot prune root")?);
                let mut current = Object::inspect(&parent, name)?;
                if !current.meta.is_dir() || current.file_id != before {
                    return Err("directory replaced".into());
                }
                if remove {
                    current.ensure_readable()?;
                }
                let mut left = 0;
                list(current.access()?, |_, _| {
                    left += 1;
                    Ok(left <= gone)
                })?;
                if left != gone {
                    return Ok(());
                }
                if !remove {
                    found.push(p.into());
                    *ancestor += 1;
                    return Ok(());
                }
                // Check both the rooted path and the one used by unlinkat.
                if Object::inspect(&tree.root, p)?.file_id != before
                    || Object::inspect(&parent, name)?.file_id != before
                {
                    return Err("directory replaced".into());
                }
                crate::signals::Interrupts::check()?;
                let folder = Object::inspect(&tree.root, crate::relpath::parent_of(p))?;
                if folder.file_id != FileId::read(&parent)? {
                    return Err("directory replaced".into());
                }
                match crate::lent_access::with_write(&folder, || {
                    Ok(remove_directory(&parent, name)?)
                }) {
                    Ok(()) => found.push(p.into()),
                    // One that has to stay must not stop the others.
                    Err(err) => {
                        let reason = format!("not removed, {err}");
                        stuck.borrow_mut().insert(p.into(), reason);
                    }
                }
            }
            Ok(())
        },
    )
}
// A property this filesystem lacks cannot be inherited either.
fn available(change: Result<Vec<Change>>) -> Result<Vec<Change>> {
    match change {
        Err(err) if err.is::<crate::report::Unsupported>() => Ok(vec![]),
        result => result,
    }
}
// Prepare only properties that affect child inheritance. Keep remaining
// access changes and protecting flags in the bottom-up finalization pass.
fn parent_changes(obj: &Object, e: &Entry, accounts: &SystemAccounts) -> Result<Vec<Change>> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    if !e.security.labels.is_empty() {
        let change = crate::security::prepare_parent(obj.access()?, &e.security.labels);
        out.extend(available(change)?);
    }
    #[cfg(target_os = "linux")]
    if let Some(v) = &e.project {
        let id = resolve(accounts, Role::Project, v)?;
        let change = crate::project::plan(obj.access()?, id);
        out.extend(available(change.map(Vec::from_iter))?);
    }
    if let Some(planner) = permission_planner(e, accounts)? {
        let current = obj.meta.mode;
        let settled = Identities {
            owner: IdentityState::Established,
            group: IdentityState::Established,
        };
        let access = planner.plan(obj, accounts, settled, false)?;
        let mut inherited = vec![];
        for change in access.changes {
            match change {
                Change::Acl(crate::permission_plan::DEFAULT, _) => inherited.push(change),
                Change::Rules(_) => inherited.push(change),
                // The owner still has to get in and make folders.
                Change::Narrow(mode) => inherited.insert(0, Change::Narrow(mode | 0o700)),
                _ => (),
            }
        }

        let wanted = planner.managed_mode(current);
        let setgid = wanted & 0o2000;
        let mut group_changed = false;
        if setgid != 0
            && let Some(group) = &e.group
        {
            let gid = resolve(accounts, Role::Group, group)?;
            if gid != obj.meta.gid {
                out.push(Change::Group(gid));
                group_changed = true;
            }
        }
        if current & 0o2000 != setgid || group_changed {
            let bits = current & 0o1000 | setgid | wanted & current & 0o4000;
            out.push(if planner.keeps_rules() {
                Change::Special(bits)
            } else {
                Change::Mode(current & 0o777 | bits)
            })
        }
        out.extend(inherited);
    }
    if !e.flags.is_empty()
        && let Some(flags) = crate::flags::FlagChanges::read(e.flags, true)?.inheritance()
    {
        for change in crate::flags::plan(obj, flags)? {
            out.extend(available(change)?);
        }
    }
    Ok(out)
}
pub(super) fn create_directory(
    tree: &Tree,
    // Looked up later than those of the tree, to notice what changed.
    fresh: &SystemAccounts,
    p: &Path,
    entries: &Entries,
    parents: &[(&Path, PathIds)],
    prepared: &Entries,
    external: Option<PathIds>,
) -> Result<PathIds> {
    let path = crate::relpath::parent_of(p);
    let (ids, mut dir) = PathIds::inspect(&tree.root, path)?;
    if !entries.contains_key(path) && external != Some(ids) {
        return Err("unrecorded parent replaced".into());
    }
    if !dir.meta.is_dir() || pseudo_filesystem(&dir.handle)? {
        return Err("parent is not a directory".into());
    }
    if entries.contains_key(path) {
        if !parents
            .last()
            .is_some_and(|(p, id)| *p == path && *id == ids)
        {
            return Err("parent unavailable or replaced".into());
        }

        dir.ensure_readable()?;
    }
    let create = || -> Result<()> {
        crate::signals::Interrupts::check()?;
        ids.reopen(&tree.root, path)?;
        let name = p.file_name().ok_or("invalid directory")?;
        Ok(super::create_directory(dir.directory()?, Path::new(name))?)
    };
    if entries.contains_key(path) {
        let source = if prepared.contains_key(path) {
            prepared
        } else {
            entries
        };
        let e = &source.load(path)?;
        let changes = parent_changes(&dir, e, &tree.accounts)?;
        if e.names_accounts() && changes != parent_changes(&dir, e, fresh)? {
            return Err("parent prerequisites changed".into());
        }
        crate::signals::Interrupts::check()?;
        ids.reopen(&tree.root, path)?;
        crate::flags::without_protection(&dir, changes, true, |changes| {
            // Children inherit from the parent, so every step must succeed.
            let mut missing = vec![];
            for change in &changes {
                crate::signals::Interrupts::check()?;
                ids.reopen(&tree.root, path)?;
                match change.apply(&dir) {
                    Err(err) if err.is::<crate::report::Unsupported>() => missing.push(change),
                    result => result?,
                }
            }
            let mut verified = ids.reopen(&tree.root, path)?;
            verified.ensure_readable()?;
            if parent_changes(&verified, e, fresh)?
                .iter()
                .any(|change| !missing.iter().any(|e| e.same(change)))
            {
                return Err("parent inheritance verification failed".into());
            }
            crate::lent_access::with_write(&dir, create)
        })?;
    } else {
        create()?;
    }
    let (created_ids, created) = PathIds::inspect(&tree.root, p)?;
    if created_ids.parent != dir.file_id || !created.meta.is_dir() {
        return Err("created directory was replaced".into());
    }
    Ok(created_ids)
}
