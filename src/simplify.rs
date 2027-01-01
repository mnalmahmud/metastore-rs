//! File and directory mappings over owner status, named users, group
//! memberships, and every combined read/write/append/execute request.
//! Exceeding the work bound or an ambiguous result blocks installation.
#![forbid(unsafe_code)]
use crate::{
    Result,
    entry::Kind,
    identity::{Identity, Uuid},
    permissions::{Action, Classes, Grant, Inherit, Operations, Permissions, Rule, Special},
};

/// Delete what others have in a folder, which `w` allows unless it is sticky.
const DELETE: u8 = 16;
const READ: u8 = 8;
const WRITE: u8 = 4;
const APPEND: u8 = 2;
const EXECUTE: u8 = 1;
const REQUESTS: std::ops::Range<u8> = 0..32;
/// Without rules, everyone who reaches a file may do this, or whoever may read it.
const ANYONE: Operations = Operations::READ_INFO
    .or(Operations::READ_XATTRS)
    .or(Operations::READ_PERMS)
    .or(Operations::SYNC);
struct Step {
    who: Subject,
    deny: bool,
    request_scope: bool,
    operations: u8,
}
enum Subject {
    Owner,
    Group,
    NamedGroup(usize),
    Context(usize),
    User(usize),
    Everyone,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Selector<'a> {
    Owner,
    Group,
    Everyone,
    Named(bool, &'a Identity),
    Context(Special),
    Uuid(Uuid),
}

struct AccessRule<'a> {
    selector: Selector<'a>,
    deny: bool,
    request_scope: bool,
    current: Option<u8>,
    // Low nibble for file operations and high nibble for directories.
    children: Option<u8>,
    propagate: bool,
    /// It allows something that a mode does not know and the owner alone may do.
    partial: bool,
}

impl<'a> AccessRule<'a> {
    fn decode(v: &'a Permissions, target: Target) -> Result<Vec<Self>> {
        let deletes = target == Target::Directory && v.special & 0o1000 == 0;
        // Rules without a mode beside them are those of FreeBSD, where whoever may
        // write to a folder may also delete in it.
        let apart = deletes && v.classes.is_some();
        let rows = v.access.iter().flat_map(|rules| &rules.rows);
        rows.map(|row| Self::read(row, target, deletes, apart))
            .collect()
    }
    fn read(row: &'a Rule, target: Target, deletes: bool, apart: bool) -> Result<Self> {
        use crate::permissions::Subject;
        let selector = match &row.subject {
            Subject::User(id) => Selector::Named(false, id),
            Subject::Group(id) => Selector::Named(true, id),
            Subject::Uuid(uuid) => Selector::Uuid(*uuid),
            Subject::Special(Special::Owner) => Selector::Owner,
            Subject::Special(Special::Group) => Selector::Group,
            Subject::Special(Special::Everyone) => Selector::Everyone,
            Subject::Special(who) => Selector::Context(*who),
        };
        let has = |target| row.inherit.contains(target);
        let only = has(Inherit::ONLY);
        let deny = match row.action {
            Action::Allow => false,
            Action::Deny => true,
            _ => return Err("missing operations".into()),
        };
        let mut bits = 0;
        let mut rest = row.operations;
        for (op, bit) in [
            (Operations::READ, READ),
            (Operations::WRITE, WRITE),
            (Operations::APPEND, APPEND),
            (Operations::EXEC, EXECUTE),
        ] {
            if rest.contains(op) {
                bits |= bit;
                rest.set(op, false);
            }
        }
        // What new folders get has no place for this.
        let known = !deny || apart && row.inherit.is_empty();
        if deletes && known && rest.contains(Operations::DELETE_CHILD) {
            bits |= DELETE;
            rest.set(Operations::DELETE_CHILD, false);
        }
        if !apart && bits & WRITE != 0 {
            bits |= DELETE;
        }
        // Leaving out what is allowed is restrictive, unlike a denial.
        if !rest.is_empty() && deny {
            return Err("operation outside mode translation".into());
        }
        if target == Target::File && !row.inherit.is_empty() {
            return Err("invalid file rule".into());
        }
        let below = |target, shift| if has(target) { (bits & 15) << shift } else { 0 };
        Ok(Self {
            selector,
            deny,
            current: (!only).then_some(bits),
            request_scope: row.denies_all(),
            children: (!row.inherit.is_empty())
                .then_some(below(Inherit::FILE, 0) | below(Inherit::DIR, 4)),
            propagate: !has(Inherit::ONCE),
            partial: !only && !rest.without(ANYONE).is_empty(),
        })
    }
}
struct Principal<'a> {
    id: &'a Identity,
    // A zero grant still matches and prevents fallback to other.
    grant: Option<u8>,
}
fn intern<'a>(list: &mut Vec<Principal<'a>>, id: &'a Identity, limit: usize) -> Result<usize> {
    if let Some(i) = list.iter().position(|p| p.id == id) {
        return Ok(i);
    }
    if list.len() >= limit {
        return Err("principal projection work limit exceeded".into());
    }
    list.push(Principal { id, grant: None });
    Ok(list.len() - 1)
}
struct Policy<'a> {
    rules: Vec<Step>,
    groups: Vec<Principal<'a>>,
    contexts: usize,
    users: Vec<Principal<'a>>,
    base: Option<u32>,
    mask: u32,
}
fn class_bits(rwx: u32) -> u8 {
    (if rwx & 4 != 0 { READ } else { 0 })
        | (if rwx & 2 != 0 {
            WRITE | APPEND | DELETE
        } else {
            0
        })
        | (if rwx & 1 != 0 { EXECUTE } else { 0 })
}
/// The requests that such a class allows, one bit for each.
fn covers(mode: u32) -> u32 {
    REQUESTS
        .filter(|r| *r & !class_bits(mode) == 0)
        .fold(0, |set, r| set | (1 << r))
}
// An upper bound must cover each combined request with one matching
// entry. Start with every relevant right, then remove optional rights in
// a fixed order. Removing rights cannot make an uncovered request pass,
// so each retained right is necessary even after later removals.
fn joint_upper(modes: &mut [u32], cases: &[(u64, u32, u32)]) {
    let mut required = vec![0u32; 1 << modes.len()];
    for &(classes, allowed, _) in cases {
        if classes.count_ones() > 1 {
            required[classes as usize] |= allowed;
        }
    }
    let mut candidates = modes.to_vec();
    for (classes, &requests) in required.iter().enumerate() {
        let mut missing = requests;
        for (i, &mode) in modes.iter().enumerate() {
            if classes & (1 << i) != 0 {
                missing &= !covers(mode);
            }
        }
        if missing == 0 {
            continue;
        }
        for (i, mode) in candidates.iter_mut().enumerate() {
            if classes & (1 << i) == 0 {
                continue;
            }
            for bit in [4, 2, 1] {
                if missing & !covers(7 ^ bit) != 0 {
                    *mode |= bit;
                }
            }
        }
    }
    let mut coverage: Vec<_> = candidates.iter().copied().map(covers).collect();
    for i in 0..modes.len() {
        for bit in [2, 1, 4] {
            if (candidates[i] & !modes[i]) & bit == 0 {
                continue;
            }
            let reduced = covers(candidates[i] ^ bit);
            let valid = required.iter().enumerate().all(|(classes, &requests)| {
                if classes & (1 << i) == 0 {
                    return true;
                }
                let mut missing = requests & !reduced;
                for (j, &covered) in coverage.iter().enumerate() {
                    if i != j && classes & (1 << j) != 0 {
                        missing &= !covered;
                    }
                }
                missing == 0
            });
            if valid {
                candidates[i] ^= bit;
                coverage[i] = reduced;
            }
        }
    }
    modes.copy_from_slice(&candidates);
}
impl<'a> Policy<'a> {
    #[cfg(test)]
    fn read(v: &'a Permissions, target: Target) -> Result<Self> {
        Self::parse(&AccessRule::decode(v, target)?, v.classes.as_ref())
    }
    fn parse(rows: &[AccessRule<'a>], classes: Option<&'a Classes>) -> Result<Self> {
        let mut rules = vec![];
        let mut groups = Vec::new();
        let mut users = Vec::new();
        let mut contexts = Vec::new();
        for rule in rows {
            let Some(operations) = rule.current else {
                continue;
            };
            let who = match rule.selector {
                Selector::Owner => Subject::Owner,
                Selector::Group => Subject::Group,
                Selector::Everyone => Subject::Everyone,
                Selector::Named(true, id) => Subject::NamedGroup(intern(&mut groups, id, 8)?),
                Selector::Named(false, id) => Subject::User(intern(&mut users, id, 32)?),
                key => {
                    let index = contexts
                        .iter()
                        .position(|k| *k == key)
                        .unwrap_or(contexts.len());
                    if index >= 8 {
                        return Err("principal projection work limit exceeded".into());
                    }
                    if index == contexts.len() {
                        contexts.push(key);
                    }
                    Subject::Context(index)
                }
            };
            rules.push(Step {
                who,
                deny: rule.deny,
                request_scope: rule.request_scope,
                operations,
            });
        }
        let base = classes.map(|c| c.base);
        let mask = classes.and_then(|c| c.mask).unwrap_or(7);
        for grant in classes.into_iter().flat_map(|c| &c.grants) {
            let (list, limit) = if grant.group {
                (&mut groups, 8)
            } else {
                (&mut users, 32)
            };
            let i = intern(list, &grant.id, limit)?;
            list[i].grant = Some(class_bits(grant.allow & mask));
        }
        if groups.len() + contexts.len() > 10
            || rules.len().max(1)
                > (32768usize >> (groups.len() + contexts.len())) / (users.len() + 1)
        {
            return Err("ordered rule work limit exceeded".into());
        }
        Ok(Self {
            groups,
            contexts: contexts.len(),
            users,
            rules,
            base,
            mask,
        })
    }
    /// `None` when the answer depends on a context such as network access.
    fn decision(
        &self,
        owner: bool,
        user: Option<usize>,
        memberships: usize,
        request: u8,
    ) -> Option<bool> {
        // Every occurrence of a predicate uses the same assignment.
        let mut cases = (0..1usize << self.contexts).map(|context| {
            let members = (memberships >> 1) | (context << self.groups.len());
            self.evaluate(owner, user, memberships & 1 != 0, members, request)
        });
        let first = cases.next();
        if cases.all(|case| Some(case) == first) {
            first
        } else {
            None
        }
    }
    #[cfg(test)]
    fn allows(&self, owner: bool, group: bool, request: u8) -> bool {
        self.evaluate(owner, None, group, 0, request)
    }
    fn evaluate(
        &self,
        owner: bool,
        user: Option<usize>,
        group: bool,
        members: usize,
        request: u8,
    ) -> bool {
        let mut pending = request;
        for rule in &self.rules {
            if pending == 0 {
                return true;
            }
            if !match rule.who {
                Subject::Owner => owner,
                Subject::Group => group,
                Subject::Everyone => true,
                Subject::User(i) => user == Some(i),
                Subject::NamedGroup(i) => members & (1 << i) != 0,
                Subject::Context(i) => members & (1 << (self.groups.len() + i)) != 0,
            } {
                continue;
            }
            if rule.deny {
                let tested = if rule.request_scope { request } else { pending };
                if tested & rule.operations != 0 {
                    return false;
                }
            } else {
                pending &= !rule.operations;
                // Its owner could change the rights anyway.
                if owner && rule.operations & WRITE != 0 {
                    pending &= !DELETE;
                }
            }
        }
        self.fallback(owner, user, group, members, pending)
    }
    fn fallback(
        &self,
        owner: bool,
        user: Option<usize>,
        group: bool,
        members: usize,
        pending: u8,
    ) -> bool {
        if pending == 0 {
            return true;
        }
        let Some(base) = self.base else { return false };
        let covers = |bits: u8| pending & !bits == 0;
        if owner {
            return covers(class_bits(base >> 6));
        }
        if let Some(bits) = user.and_then(|i| self.users[i].grant) {
            return covers(bits);
        }
        let owning = group.then(|| class_bits((base >> 3) & self.mask));
        let named = self.groups.iter().enumerate().filter_map(|(i, p)| {
            if members & (1 << i) != 0 {
                p.grant
            } else {
                None
            }
        });
        let mut matches = owning.into_iter().chain(named).peekable();
        if matches.peek().is_none() {
            return covers(class_bits(base));
        }
        matches.any(covers)
    }
    #[cfg(test)]
    fn simplified(&self, permissive: bool) -> Result<Simplified> {
        self.simplify_classes(permissive, false)?
            .finish(0, None, false)
    }
    fn simplify_classes(&self, permissive: bool, ordinary: bool) -> Result<SimplifiedClasses> {
        // Each class entry covers a set of complete requests. POSIX grants
        // the union of these sets, never the union of their individual bits.
        let count = self.groups.len() + 1;
        let owner_class = if ordinary {
            1
        } else {
            count + self.users.len()
        };
        let other_class = owner_class + 1;
        let mut cases: Vec<(u64, u32, u32)> = vec![];
        let mut changed = 0u32;
        let mut bounds = vec![if permissive { 0 } else { u32::MAX }; other_class + 1];
        // A named user may also be the owner. Ordered rules see both
        // identities, whereas the POSIX owner class takes precedence.
        for user in std::iter::once(None).chain((0..self.users.len()).map(Some)) {
            for owner in [false, true] {
                // Context predicates have no destination class. Quantify
                // over their matches independently of POSIX memberships.
                for memberships in 0usize..1 << count {
                    let classes = if owner {
                        1 << owner_class
                    } else if ordinary {
                        // The destination cannot distinguish named principals.
                        // Evaluate the source for every membership anyway.
                        if memberships & 1 != 0 {
                            1
                        } else {
                            1 << other_class
                        }
                    } else if let Some(i) = user {
                        1 << (count + i)
                    } else if memberships == 0 {
                        1 << other_class
                    } else {
                        memberships as u64
                    };
                    let mut allowed = 0u32;
                    let mut fallback = 0u32;
                    for req in REQUESTS {
                        if self.fallback(owner, user, memberships & 1 != 0, memberships >> 1, req) {
                            fallback |= 1 << req;
                        }
                        match self.decision(owner, user, memberships, req) {
                            Some(true) => allowed |= 1 << req,
                            Some(false) => {}
                            None => {
                                changed |= 1 << req;
                                if permissive {
                                    allowed |= 1 << req;
                                }
                            }
                        }
                    }
                    cases.push((classes, allowed, fallback));
                    for (i, bound) in bounds.iter_mut().enumerate() {
                        if permissive {
                            // Singleton matches are mandatory for every valid upper bound.
                            if classes == 1 << i {
                                *bound |= allowed
                            }
                        } else if classes & (1 << i) != 0 {
                            *bound &= allowed
                        }
                    }
                }
            }
        }
        let mut modes = vec![];
        for bound in bounds {
            let valid = |m| {
                if permissive {
                    bound & !covers(m) == 0
                } else {
                    covers(m) & !bound == 0
                }
            };
            let best = (0..8)
                .filter(|&m| valid(m))
                .find(|&m| {
                    (0..8)
                        .filter(|&n| valid(n))
                        .all(|n| if permissive { m & n == m } else { m & n == n })
                })
                .ok_or("ambiguous class projection")?;
            modes.push(best)
        }
        if permissive && !ordinary && count > 1 {
            joint_upper(&mut modes[..count], &cases);
        }
        let mut keep_structure = !ordinary
            && self.base.is_some()
            && self
                .users
                .iter()
                .chain(&self.groups)
                .all(|p| p.grant.is_some());
        for (classes, allowed, fallback) in cases {
            let mut simplified = 0u32;
            for (i, &m) in modes.iter().enumerate() {
                if classes & (1 << i) != 0 {
                    simplified |= covers(m)
                }
            }
            changed |= simplified ^ allowed;
            keep_structure &= simplified == fallback;
            if if permissive {
                allowed & !simplified != 0
            } else {
                simplified & !allowed != 0
            } {
                return Err("no qualified joint group projection".into());
            }
        }
        let mut access = Classes {
            base: modes[owner_class] << 6 | modes[0] << 3 | modes[other_class],
            ..Classes::default()
        };
        if !ordinary && (!self.users.is_empty() || !self.groups.is_empty()) {
            access.mask = Some(modes[..owner_class].iter().fold(0, |all, m| all | m));
            for (group, principals, offset) in
                [(false, &self.users, count), (true, &self.groups, 1)]
            {
                for (i, principal) in principals.iter().enumerate() {
                    access.grants.push(Grant {
                        group,
                        id: principal.id.clone(),
                        allow: modes[offset + i],
                    });
                }
            }
        }
        Ok(SimplifiedClasses {
            access,
            changed,
            keep_structure,
        })
    }
}
struct SimplifiedClasses {
    access: Classes,
    changed: u32,
    keep_structure: bool,
}
impl SimplifiedClasses {
    fn finish(
        self,
        special: u32,
        default: Option<Classes>,
        inherited_bound: bool,
    ) -> Result<Simplified> {
        Ok(Simplified {
            policy: Permissions {
                classes: Some(self.access.sorted()?),
                special,
                default: default.map(Box::new),
                ..Permissions::default()
            },
            changed: self.changed,
            inherited_bound,
            partial: false,
        })
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    File,
    Directory,
}

// POSIX uses a single persistent default. For denial-only inheritance,
// class removal commutes with the requested creation mode. The first
// generation includes one-shot rules, all later generations omit them.
fn inherited_default(
    rows: &[AccessRule],
    default: Option<Classes>,
    permissive: bool,
) -> Result<(Option<Classes>, bool)> {
    let mut approximate = false;
    const ALL: usize = 0;
    const OWNER: usize = 1;
    const GROUP_CLASS: usize = 2;
    const OWNING: usize = 3;
    const NAMED: usize = 4;
    let grants = default.as_ref().map_or_default(|c| c.grants.as_slice());
    let mut grant_indexes = std::collections::HashMap::new();
    for (index, grant) in grants.iter().enumerate() {
        grant_indexes.insert((grant.group, &grant.id), NAMED + index);
    }
    let mut first = vec![0u8; NAMED + grants.len()];
    let mut later = first.clone();
    for rule in rows {
        let Some(denied) = rule.children else {
            continue;
        };
        if default.is_none() {
            return Err("ordered propagation requires an explicit default".into());
        }
        // POSIX creation modes can remove every inherited grant. They
        // cannot guarantee an ordered allow for a mode-000 request.
        if !rule.deny {
            if denied == 0 {
                continue;
            }
            if permissive {
                return Err("creation mode cannot guarantee inherited allow".into());
            }
            approximate = true;
            continue;
        }
        // A matching named user cannot fall through to a group or
        // other. A matching group may overlap any masked entry but
        // cannot reach other when the default contains that group.
        let class = match rule.selector {
            Selector::Everyone => ALL,
            Selector::Owner => OWNER,
            Selector::Group => {
                if permissive {
                    OWNING
                } else {
                    GROUP_CLASS
                }
            }
            Selector::Named(group, id) if let Some(&index) = grant_indexes.get(&(group, id)) => {
                if group && !permissive {
                    GROUP_CLASS
                } else {
                    index
                }
            }
            _ => {
                approximate = true;
                if permissive {
                    continue;
                }
                ALL
            }
        };
        if class >= GROUP_CLASS {
            // The child's owner can be any of the named users or a
            // member of any group. Only the lower bound must cover
            // that possibility. An owning-group grant always matches
            // its own group, but other masked entries need not.
            approximate |= denied != 0;
            if !permissive {
                first[OWNER] |= denied;
                if rule.propagate {
                    later[OWNER] |= denied;
                }
            }
        }
        first[class] |= denied;
        if rule.propagate {
            later[class] |= denied;
        }
    }
    let Some(mut default) = default else {
        return Ok((None, false));
    };
    let mut denied_bits = |now: u8, future: u8| {
        let mut bits = 0;
        for (pair, right) in [(READ, 4), (WRITE | APPEND, 2), (EXECUTE, 1)] {
            let pair = pair | (pair << 4);
            let any = now & pair != 0;
            let every = future & pair == pair;
            approximate |= any != every;
            if if permissive { every } else { any } {
                bits |= right;
            }
        }
        bits
    };
    let all = denied_bits(first[ALL], later[ALL]);
    let owner = denied_bits(first[ALL] | first[OWNER], later[ALL] | later[OWNER]);
    let group_now = first[ALL] | first[GROUP_CLASS];
    let group_later = later[ALL] | later[GROUP_CLASS];
    let group_mask = denied_bits(group_now, group_later);
    default.base &= !(owner << 6 | all);
    if let Some(mask) = &mut default.mask {
        *mask &= !group_mask;
        let additional =
            denied_bits(group_now | first[OWNING], group_later | later[OWNING]) & !group_mask;
        default.base &= !(additional << 3);
        for (index, entry) in default.grants.iter_mut().enumerate() {
            let removed = denied_bits(
                group_now | first[NAMED + index],
                group_later | later[NAMED + index],
            ) & !group_mask;
            entry.allow &= !removed;
        }
    } else {
        default.base &= !(denied_bits(group_now | first[OWNING], group_later | later[OWNING]) << 3);
    }
    Ok((Some(default), approximate))
}

pub struct Simplified {
    pub policy: Permissions,
    changed: u32,
    inherited_bound: bool,
    partial: bool,
}
impl Simplified {
    pub fn report(&self, kind: Kind, permissive: bool) -> String {
        let access = self.access_report(kind, permissive);
        if self.inherited_bound {
            return format!(
                "{access}, new files in it may get {}",
                if permissive { "more" } else { "less" }
            );
        }
        access
    }
    fn access_report(&self, kind: Kind, permissive: bool) -> String {
        if self.partial && self.changed == 0 {
            return "rights that a mode does not have left out".into();
        }
        if self.changed == 0 {
            return "access unchanged".into();
        }
        let operations = if kind == Kind::Dir {
            ["delete", "list", "create file", "create folder", "enter"]
        } else {
            ["", "read", "write", "append", "execute"]
        };
        let request = self.changed.trailing_zeros();
        let example = operations
            .into_iter()
            .enumerate()
            .filter_map(|(i, name)| (request & (16 >> i) != 0).then_some(name))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "somebody {} {example}",
            if permissive { "gets" } else { "loses" }
        )
    }
}
pub fn simplified(v: &Permissions, kind: Kind, permissive: bool) -> Result<Permissions> {
    Ok(simplify(v, kind, permissive)?.policy)
}
pub const MODE_ONLY: bool = cfg!(any(
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "macos"
));
pub fn simplify(v: &Permissions, kind: Kind, permissive: bool) -> Result<Simplified> {
    simplify_for(v, kind, permissive, MODE_ONLY)
}
pub fn simplify_for(
    v: &Permissions,
    kind: Kind,
    permissive: bool,
    ordinary: bool,
) -> Result<Simplified> {
    if v.access.is_none() && !ordinary {
        return Err("missing access rules".into());
    }
    if ordinary && v.default.is_some() {
        return Err("mode bits cannot establish child defaults".into());
    }
    let target = match kind {
        Kind::File => Target::File,
        Kind::Dir => Target::Directory,
        _ => return Err("ordered permissions require a file or directory".into()),
    };
    if v.audit.is_some() || v.default.is_some() && target == Target::File {
        return Err("these rules cannot become basic permissions".into());
    }
    let rows = AccessRule::decode(v, target)?;
    let partial = rows.iter().any(|row| row.partial);
    if partial && permissive {
        return Err("operation outside mode translation".into());
    }
    let default = v.default.as_deref().cloned();
    let (default, inherited_bound) = inherited_default(&rows, default, permissive)?;
    let policy = Policy::parse(&rows, v.classes.as_ref())?;
    let mut result = policy.simplify_classes(permissive, ordinary)?;
    if result.keep_structure {
        result.access = v.classes.clone().ok_or("missing class policy")?;
    }
    let mut done = result.finish(v.special, default, inherited_bound)?;
    done.partial = partial;
    Ok(done)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::perms_json::{PermsJson, sample};
    use serde_json::{Value, json};
    /// A list, or that of a folder and what new files in it get.
    fn read(v: &Value) -> Permissions {
        match v.as_object() {
            Some(v) => sample::folder(v["perms"].clone(), v["default"].clone()),
            None => sample::unix(v.clone()),
        }
    }
    // Exercise the POSIX target on every host, including mode-only systems.
    fn simplify(v: &Value, kind: Kind, permissive: bool) -> Result<Simplified> {
        simplify_for(&read(v), kind, permissive, false)
    }
    fn simplified(v: &Value, kind: Kind, permissive: bool) -> Result<Value> {
        Ok(shown(&simplify(v, kind, permissive)?.policy))
    }
    fn shown(v: &Permissions) -> Value {
        match &v.default {
            Some(default) => {
                json!({"perms":PermsJson::unix(v),"default":PermsJson::default(default)})
            }
            None => json!(PermsJson::unix(v)),
        }
    }
    /// The basic permissions at the end of a list.
    fn last(v: &Value) -> &Value {
        v.as_array().map_or(v, |rows| rows.last().unwrap())
    }
    #[test]
    fn typed_classes_preserve_wire_identities_and_special_bits() -> Result<()> {
        let grants = [
            json!({"user":27,"allow":"rwx"}),
            json!({"user":["staff",28],"allow":"--x"}),
            json!({"group":"staff@example.org","allow":"-w-"}),
            json!({"limit":"r--"}),
            json!("rwxr----t"),
        ];
        let input = json!(grants);
        // Beside rules that say nothing.
        let nothing = json!({"who":"everyone","allow":[]});
        let source = json!([&[nothing], &grants[..]].concat());
        assert_eq!(simplified(&source, Kind::Dir, false)?, input);
        assert_eq!(simplified(&source, Kind::Dir, true)?, input);
        Ok(())
    }

    #[test]
    fn ordinary_mode_bounds_all_named_memberships() -> Result<()> {
        for (base, upper) in [("rwxr-----", "rwxr--r--"), ("---------", "---r--r--")] {
            let v = json!([{"user":103,"allow":"r--"}, {"limit":"r--"}, base]);
            let low = simplify_for(&read(&v), Kind::File, false, true)?.policy;
            let high = simplify_for(&read(&v), Kind::File, true, true)?.policy;
            assert_eq!(shown(&low), base);
            // A future owning-group member can match the same named user.
            assert_eq!(shown(&high), upper);
        }
        Ok(())
    }
    #[test]
    fn fixed_request_and_pending_denials() -> Result<()> {
        let source = read(&json!([
            {"who":"everyone","allow":["read"]},
            {"who":"everyone","deny":["read"]},
            {"who":"everyone","allow":["write"]}
        ]));
        let mut policy = Policy::read(&source, Target::File)?;
        assert!(policy.allows(false, false, READ | WRITE));
        policy.rules[1].request_scope = true;
        assert!(policy.allows(false, false, READ));
        assert!(policy.allows(false, false, WRITE));
        assert!(!policy.allows(false, false, READ | WRITE));
        Ok(())
    }
    #[test]
    fn append_bounds_and_owner_overlap() -> Result<()> {
        let v = json!([{"who":"group","allow":["read","append"]}]);
        let source = read(&v);
        let p = Policy::read(&source, Target::File)?;
        let low = p.simplified(false)?.policy.mode().unwrap();
        let high = p.simplified(true)?.policy.mode().unwrap();
        assert_eq!(low, 0o040);
        assert_eq!(high, 0o660);
        for owner in [false, true] {
            for group in [false, true] {
                for req in 0..16 {
                    let shift = if owner {
                        6
                    } else if group {
                        3
                    } else {
                        0
                    };
                    let allowed = p.allows(owner, group, req);
                    assert!(allowed || req & !class_bits(low >> shift) != 0);
                    assert!(!allowed || req & !class_bits(high >> shift) == 0);
                }
            }
        }
        Ok(())
    }
    #[test]
    fn overlapping_groups_preserve_each_bound() -> Result<()> {
        let v = json!([
            {"group":22,"deny":["write","append"]},
            {"group":11,"allow":["read","write","append"]}
        ]);
        let low = simplified(&v, Kind::File, false)?;
        let high = simplified(&v, Kind::File, true)?;
        assert_eq!(
            low,
            json!([{"group":11,"allow":"r--"}, {"group":22,"allow":"---"}, "---------"])
        );
        assert_eq!(
            high,
            json!([{"group":11,"allow":"rw-"}, {"group":22,"allow":"---"}, "rw-------"])
        );
        Ok(())
    }
    #[test]
    fn named_user_precedes_groups_and_may_be_owner() -> Result<()> {
        let source = json!([
            {"group":7,"allow":["exec"]},
            {"user":42,"allow":["read"]},
            {"user":12,"allow":["append"]}
        ]);
        // The most that anyone gets is what the limit would be anyway.
        assert_eq!(
            simplified(&source, Kind::File, false)?,
            json!([
                {"user":12,"allow":"---"}, {"user":42,"allow":"r--"}, {"group":7,"allow":"--x"},
                "---------"
            ])
        );
        assert_eq!(
            simplified(&source, Kind::File, true)?,
            json!([
                {"user":12,"allow":"-wx"}, {"user":42,"allow":"r-x"}, {"group":7,"allow":"--x"},
                "rwx------"
            ])
        );
        Ok(())
    }

    #[test]
    fn deleting_in_a_folder_is_part_of_writing() -> Result<()> {
        let create = json!(["read", "write", "append", "exec"]);
        let all = json!(["read", "write", "append", "exec", "delete_child"]);
        let bob = |ops: &Value, mode: &str| json!([{"user":42,"allow":ops}, mode]);
        let first =
            |v: Value, kind| -> Result<Value> { Ok(simplified(&v, kind, false)?[0].clone()) };
        for (ops, mode, kind, allow) in [
            (&create, "rwx------", Kind::Dir, "r-x"),
            (&all, "rwx------", Kind::Dir, "rwx"),
            // There only the owner deletes for others.
            (&create, "rwx-----T", Kind::Dir, "rwx"),
            (&create, "rwx------", Kind::File, "rwx"),
        ] {
            let row = first(bob(ops, mode), kind)?;
            assert_eq!(row, json!({"user":42,"allow":allow}), "{mode}");
        }
        // Without a mode they are from FreeBSD, where writing is enough.
        let only = json!([{"user":42,"allow":create}]);
        assert_eq!(first(only, Kind::Dir)?["allow"], "rwx");
        let high = simplified(&bob(&all, "rwx------"), Kind::Dir, true)?;
        assert_eq!(high[0]["allow"], "rwx");
        Ok(())
    }
    #[test]
    fn repeated_user_rules_share_one_class() -> Result<()> {
        let source = json!([
            {"user":5,"deny":["exec"]},
            {"user":5,"allow":["read"]},
            {"who":"everyone","allow":["exec"]}
        ]);
        for (permissive, base) in [(false, "-----x--x"), (true, "r-x--x--x")] {
            let output = simplified(&source, Kind::File, permissive)?;
            assert_eq!(output, json!([{"user":5,"allow":"r--"}, base]));
        }
        Ok(())
    }
    #[test]
    fn fallback_checks_one_masked_grant_against_pending_operations() -> Result<()> {
        let v = json!([
            {"who":"everyone","allow":["exec"]},
            {"user":5,"allow":"--x"},
            {"group":6,"allow":"-wx"},
            {"limit":"rw-"},
            "rwxr--rwx"
        ]);
        let source = read(&v);
        let p = Policy::read(&source, Target::File)?;
        // Owning group allows read and group 6 allows write. Neither
        // covers both after the ordered rule discharges execute.
        assert!(p.evaluate(false, None, true, 1, READ | EXECUTE));
        assert!(p.evaluate(false, None, true, 1, WRITE | EXECUTE));
        assert!(!p.evaluate(false, None, true, 1, READ | WRITE | EXECUTE));
        assert!(p.evaluate(false, None, false, 0, READ | WRITE));
        assert!(!p.evaluate(false, Some(0), true, 1, READ));
        assert!(p.evaluate(true, Some(0), true, 1, READ | WRITE));
        for permissive in [false, true] {
            let output = simplified(&v, Kind::File, permissive)?;
            assert_eq!(last(&output), "rwxr-xrwx");
            assert_eq!(output[0], json!({"user":5,"allow":"--x"}));
            assert_eq!(output[1], json!({"group":6,"allow":"-wx"}));
        }
        Ok(())
    }
    #[test]
    fn rule_only_principals_do_not_suppress_other_fallback() -> Result<()> {
        let v = json!([
            {"user":7,"allow":["exec"]},
            {"group":8,"allow":["exec"]},
            "------r--"
        ]);
        let source = read(&v);
        let p = Policy::read(&source, Target::File)?;
        assert!(p.evaluate(false, Some(0), false, 1, READ | EXECUTE));
        assert!(!p.evaluate(false, Some(0), true, 1, READ | EXECUTE));
        Ok(())
    }
    #[test]
    fn context_predicates_do_not_create_posix_groups() -> Result<()> {
        for who in [
            "INTERACTIVE@",
            "NETWORK@",
            "DIALUP@",
            "BATCH@",
            "ANONYMOUS@",
            "AUTHENTICATED@",
            "SERVICE@",
        ] {
            let value = json!([{"who":who,"deny":["read"]}, "r--r--r--"]);
            let source = read(&value);
            let policy = Policy::read(&source, Target::File)?;
            assert_eq!(policy.decision(false, None, 0, READ), None);
            assert_eq!(policy.decision(false, None, 0, WRITE), Some(false));
            assert_eq!(simplified(&value, Kind::File, false)?, "---------");
            assert_eq!(simplified(&value, Kind::File, true)?, "r--r--r--");
        }
        let value = json!([
            {"who":"NETWORK@","deny":["read"]},
            {"who":"NETWORK@","allow":["read"]},
            "---------"
        ]);
        assert_eq!(simplified(&value, Kind::File, true)?, "---------");
        Ok(())
    }
    #[test]
    fn current_and_inherited_denial_are_both_applied() -> Result<()> {
        let value = json!({
            "perms":[{"who":"everyone","deny":["read"],"inherit":["file","dir"]}, "rwxrwxrwx"],
            "default":"rwxrwxrwx"
        });
        for upper in [false, true] {
            let simplified = simplified(&value, Kind::Dir, upper)?;
            assert_eq!(simplified["perms"], "-wx-wx-wx");
            assert_eq!(simplified["default"], "-wx-wx-wx");
        }
        Ok(())
    }
    #[test]
    fn conditional_inheritance_bounds_creation_modes() -> Result<()> {
        let mut v = json!({
            "perms":[{"who":"NETWORK@","deny":["read"],"inherit":["file","dir","only"]}, "rwx------"],
            "default":"rwxrwxrwx"
        });
        for upper in [false, true] {
            let simplified = simplify(&v, Kind::Dir, upper)?;
            assert!(simplified.inherited_bound);
            let default = simplified.policy.default.as_ref().unwrap().base;
            for requested in 0..=0o777 {
                assert_eq!(
                    default & requested,
                    if upper { requested } else { requested & !0o444 }
                );
            }
        }
        v["perms"][0] = json!({"who":"everyone","allow":["read"],"inherit":["file","only"]});
        assert!(simplify(&v, Kind::Dir, false)?.inherited_bound);
        assert!(simplify(&v, Kind::Dir, true).is_err());
        Ok(())
    }
    #[test]
    fn inherited_identity_denials_preserve_unrelated_grants() -> Result<()> {
        let default = json!([
            {"user":7,"allow":"rwx"}, {"user":8,"allow":"rwx"}, {"group":12,"allow":"rwx"},
            "rwxrwxrwx"
        ]);
        let below = json!(["file", "dir", "only"]);
        let deny = json!({"user":7,"deny":["read"],"inherit":below});
        let mut v = json!({"perms":[deny, "rwx------"],"default":default});
        for (upper, base) in [(false, "-wxrwxrwx"), (true, "rwxrwxrwx")] {
            let out = simplified(&v, Kind::Dir, upper)?;
            let d = &out["default"];
            assert_eq!(last(d), base);
            assert_eq!(
                (&d[0]["allow"], &d[1]["allow"]),
                (&json!("-wx"), &json!("rwx"))
            );
            assert!(d[3].is_string(), "no limit is needed");
        }
        v["perms"][0] = json!({"group":12,"deny":["read"],"inherit":below});
        let lower = simplified(&v, Kind::Dir, false)?;
        assert_eq!(lower["default"][3], json!({"limit":"-wx"}));
        assert_eq!(last(&lower["default"]), "-wxrwxrwx");
        let upper = simplified(&v, Kind::Dir, true)?;
        assert_eq!(upper["default"][2]["allow"], "-wx");
        assert!(upper["default"][3].is_string());
        Ok(())
    }
    #[test]
    fn paired_denials_commute_with_every_creation_mode() -> Result<()> {
        let source = json!({
            "perms":[
                {"who":"everyone","deny":["write","append"],"inherit":["file","dir","only"]},
                {"who":"owner","deny":["exec"],"inherit":["file","dir","only"]},
                "rwxr-x---"
            ],
            "default":"rwxrwxrwx"
        });
        for permissive in [false, true] {
            let dest = simplified(&source, Kind::Dir, permissive)?;
            assert_eq!(dest["perms"], "rwxr-x---");
            let inherited = simplify(&source, Kind::Dir, permissive)?
                .policy
                .default
                .unwrap()
                .base;
            for requested in 0..=0o777 {
                assert_eq!(inherited & requested, (requested & !0o222) & !0o100);
            }
        }
        let mut masked = source.clone();
        masked["default"] = json!([{"user":7,"allow":"rwx"}, "rwxrwxrwx"]);
        let dest = simplified(&masked, Kind::Dir, false)?;
        let expected = json!([{"user":7,"allow":"rwx"}, {"limit":"r-x"}, "r--rwxr-x"]);
        assert_eq!(dest["default"], expected);
        Ok(())
    }

    #[test]
    fn split_targets_and_one_generation_obey_both_bounds() -> Result<()> {
        let mut v = json!({
            "perms":[
                {"who":"everyone","deny":["read"],"inherit":["file","only"]},
                {"who":"everyone","deny":["read"],"inherit":["dir","only"]},
                "rwx------"
            ],
            "default":"rwxrwxrwx"
        });
        for permissive in [false, true] {
            let result = simplify(&v, Kind::Dir, permissive)?;
            assert_eq!(result.policy.default.unwrap().base, 0o333);
            assert!(!result.inherited_bound);
        }
        v["perms"][0]["inherit"] = json!(["file", "only", "once"]);
        let lower = simplify(&v, Kind::Dir, false)?;
        let upper = simplify(&v, Kind::Dir, true)?;
        assert!(lower.inherited_bound && upper.inherited_bound);
        for request in 0..=0o777 {
            for source in [0o333, 0o777] {
                let expected = source & request;
                assert_eq!(
                    lower.policy.default.as_ref().unwrap().base & request & !expected,
                    0
                );
                assert_eq!(expected & !upper.policy.default.as_ref().unwrap().base, 0);
            }
        }
        Ok(())
    }
    #[test]
    fn simplifying_retains_masked_rights_and_reports_behavior_changes() -> Result<()> {
        let basic = [
            json!({"user":9,"allow":"rwx"}),
            json!({"limit":"r--"}),
            json!("rw-rwx---"),
        ];
        let rule = json!({"who":"owner","allow":["read"]});
        let v = json!([&[rule], &basic[..]].concat());
        let result = simplify(&v, Kind::File, false)?;
        assert!(result.report(Kind::File, false).contains("unchanged"));
        assert_eq!(shown(&result.policy), json!(basic));
        let append = json!([{"who":"everyone","allow":["append"]}]);
        assert!(
            simplify(&append, Kind::File, false)?
                .report(Kind::File, false)
                .contains("append")
        );
        assert!(
            simplify(&append, Kind::File, true)?
                .report(Kind::File, true)
                .contains("write")
        );
        assert!(
            simplify(&append, Kind::Dir, false)?
                .report(Kind::Dir, false)
                .contains("create folder")
        );
        assert!(
            simplify(&append, Kind::Dir, true)?
                .report(Kind::Dir, true)
                .contains("create file")
        );
        Ok(())
    }
    #[test]
    fn separate_grants_do_not_satisfy_a_combined_request() {
        let v = json!([{"group":11,"allow":["read"]}, {"group":22,"allow":["write","append"]}]);
        assert!(simplified(&v, Kind::File, false).is_ok());
        let upper = simplified(&v, Kind::File, true).unwrap();
        let last = last(&upper).clone();
        assert_eq!(
            upper,
            json!([{"group":11,"allow":"r--"}, {"group":22,"allow":"rw-"}, last])
        );
    }
    #[test]
    fn joint_bound_is_minimal_for_each_two_group_request() {
        for left in 0..8 {
            for right in 0..8 {
                for request in 0..16u8 {
                    let mut modes = [left, right];
                    joint_upper(&mut modes, &[(3, 1 << request, 0)]);
                    let covers =
                        |pair: [u32; 2]| pair.iter().any(|&m| request & !class_bits(m) == 0);
                    assert!(covers(modes));
                    for i in 0..2 {
                        for bit in [1, 2, 4] {
                            if modes[i] & ![left, right][i] & bit != 0 {
                                let mut smaller = modes;
                                smaller[i] ^= bit;
                                assert!(!covers(smaller));
                            }
                        }
                    }
                }
            }
        }
    }
}
