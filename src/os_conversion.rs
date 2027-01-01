//! Permissions recorded on the other kind of system, Unix or Windows, turned
//! into the nearest ones of this kind. Never more access than recorded. See
//! "Between Unix and Windows" in DEVELOPMENT.md.
#![forbid(unsafe_code)]
#[cfg(any(unix, test))]
use crate::bytes::Name;
use crate::{
    Result,
    identity::{Identity, Sid},
    permissions::{Action, Controls, Inherit, Operations, Permissions, Rule, Special, Subject},
};

/// Whether this is an account that someone made. Names of built-in ones, such as
/// `NETWORK`, can mean something else on Unix, so only the list may use those.
pub fn made(sid: &Sid) -> bool {
    ["S-1-5-21-", "S-1-12-1-"]
        .iter()
        .any(|start| sid.as_str().starts_with(start))
}
/// `CORP\alice` without the part in front, if there is more.
#[cfg(any(unix, test))]
pub fn short(name: &Name) -> Option<Name> {
    let last = name.as_bytes().rsplit(|&b| b == b'\\').next()?;
    crate::bytes::RawBytes::from(last).try_into().ok()
}

/// What `rwx` stands for.
const RIGHTS: [(Operations, u32); 4] = [
    (Operations::READ, 4),
    (Operations::WRITE, 2),
    (Operations::APPEND, 2),
    (Operations::EXEC, 1),
];
/// The parts of ordered rules that a mode can hold. `deletes` says that `w` would
/// also allow to delete what others have in this folder.
fn bare(rows: &[Rule], deletes: bool) -> Vec<Rule> {
    let below = [Inherit::FILE, Inherit::DIR];
    let here = rows.iter().filter(|r| !r.inherit.contains(Inherit::ONLY));
    here.map(|row| {
        let mut operations = Operations::default();
        for (op, _) in RIGHTS {
            operations.set(op, row.operations.contains(op));
        }
        // The usual rights to change files on Windows let people delete each file
        // in the folder instead.
        let each = row.operations.contains(Operations::DELETE)
            && below.iter().all(|kind| row.inherit.contains(*kind));
        let delete = each || row.operations.contains(Operations::DELETE_CHILD);
        operations.set(Operations::DELETE_CHILD, deletes && delete);
        Rule {
            operations,
            inherit: Inherit::default(),
            ..row.clone()
        }
    })
    .collect()
}
const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
#[cfg(any(unix, test))]
const USERS: &str = "S-1-5-32-545";

/// Rules of Windows as a mode and grants, and whether some access was left out.
/// None if the file takes rules from its folder, which nobody recorded.
/// `live` is the mode now, and `account` finds an account of Windows here.
#[cfg(any(unix, test))]
pub fn to_unix(
    v: &Permissions,
    dir: bool,
    live: u32,
    permissive: bool,
    account: impl Fn(bool, &Identity) -> Result<Option<Subject>>,
) -> Result<Option<(Permissions, bool)>> {
    let rules = v.access.as_ref().ok_or("missing access rules")?;
    if rules.controls != Controls::CLOSED {
        return Ok(None);
    }
    let mut left_out = false;
    let mut rows = vec![];
    // What rules for accounts unknown here deny to some user, and to a group.
    let mut denied = [Operations::default(); 2];
    let deletes = dir && live & 0o1000 == 0;
    for mut row in bare(&rules.rows, deletes) {
        let known = match &row.subject {
            Subject::Special(Special::Authenticated) => Some(Subject::Special(Special::Everyone)),
            Subject::User(id) | Subject::Group(id) => {
                let Identity::Windows { sid, .. } = id else {
                    return Err("an account of another system".into());
                };
                match sid.as_str() {
                    // They are what root is on Unix, and it needs no rule.
                    SYSTEM | ADMINISTRATORS => continue,
                    USERS => Some(Subject::Special(Special::Everyone)),
                    _ => account(matches!(row.subject, Subject::Group(_)), id)?,
                }
            }
            other => Some(other.clone()),
        };
        // One without a name is recorded as a user, but nobody knows.
        let group = !matches!(
            row.subject,
            Subject::User(Identity::Windows { name: Some(_), .. })
        );
        let Some(subject) = known else {
            left_out = true;
            if row.action == Action::Deny && !permissive {
                denied[usize::from(group)].set(row.operations, true);
            }
            continue;
        };
        // Anyone here could be who was denied, except the owner, who can change
        // the mode anyway. A user is not another user, but may be in a group.
        if row.action == Action::Allow && subject != Subject::Special(Special::Owner) {
            row.operations.set(denied[1], false);
            if !matches!(subject, Subject::User(_)) {
                row.operations.set(denied[0], false);
            }
        }
        row.subject = subject;
        rows.push(row);
    }
    // Windows lets people run nearly every file, so only keep that right.
    if !dir && live & 0o100 == 0 {
        for row in &mut rows {
            row.operations.set(Operations::EXEC, false);
        }
    }
    // Nobody recorded who owns the file. If no rule is about its owner here,
    // leave the owner's own rights alone, or a clone would lock them out.
    let owner = Subject::Special(Special::Owner);
    if !rows.iter().any(|row| row.subject == owner) {
        let mut operations = Operations::default();
        for (op, bit) in RIGHTS {
            operations.set(op, live >> 6 & bit != 0);
        }
        operations.set(Operations::DELETE_CHILD, deletes && live & 0o200 != 0);
        rows.insert(
            0,
            rule(owner, Action::Allow, operations, Inherit::default()),
        );
    }
    let kind = if dir {
        crate::entry::Kind::Dir
    } else {
        crate::entry::Kind::File
    };
    let ordered = Permissions {
        // Whoever has no rule may do nothing.
        classes: Permissions::from_mode(0).classes,
        special: live & 0o7000,
        ..Permissions::rules(rows)
    };
    let policy = crate::simplify::simplified(&ordered, kind, permissive)?;
    Ok(Some((policy, left_out)))
}
/// Permissions of Unix without ordered rules.
#[cfg(any(windows, test))]
pub fn plain(v: &Permissions, dir: bool, permissive: bool) -> Result<Permissions> {
    let mut v = v.clone();
    v.audit = None;
    let Some(rules) = &mut v.access else {
        return Ok(v);
    };
    rules.rows = bare(&rules.rows, dir && v.special & 0o1000 == 0);
    let kind = if dir {
        crate::entry::Kind::Dir
    } else {
        crate::entry::Kind::File
    };
    crate::simplify::simplified(&v, kind, permissive)
}
fn rule(subject: Subject, action: Action, operations: Operations, inherit: Inherit) -> Rule {
    Rule {
        subject,
        action,
        operations,
        on: Default::default(),
        inherit,
        inherited: false,
    }
}

/// What `rwx` means on Windows. A deny only takes these rights away and leaves
/// the small ones that every access needs.
#[cfg(any(windows, test))]
fn rights(bits: u32, dir: bool, sticky: bool, allow: bool) -> Operations {
    let mut out = Operations::default();
    let mut add = |ops: &[Operations]| ops.iter().for_each(|op| out.set(*op, true));
    for (op, bit) in RIGHTS {
        if bits & bit != 0 {
            add(&[op]);
        }
    }
    if bits & 2 != 0 && dir && !sticky {
        add(&[Operations::DELETE_CHILD]);
    }
    if allow && bits != 0 {
        add(&[
            Operations::READ_INFO,
            Operations::READ_XATTRS,
            Operations::READ_PERMS,
            Operations::SYNC,
        ]);
        if bits & 2 != 0 {
            add(&[Operations::WRITE_INFO, Operations::WRITE_XATTRS]);
        }
    }
    out
}
/// One account and what it may do with the object and with new files in it.
#[cfg(any(windows, test))]
struct Class {
    who: Subject,
    now: u32,
    later: u32,
}
#[cfg(any(windows, test))]
impl Class {
    fn rules(&self, action: Action, bits: [u32; 2], dir: bool, sticky: bool) -> Vec<Rule> {
        let mut below = Inherit::FILE;
        below.set(Inherit::DIR, true);
        let mut only = below;
        only.set(Inherit::ONLY, true);
        let rows = match bits {
            [now, _] if !dir => vec![(now, Inherit::default())],
            [now, later] if now == later => vec![(now, below)],
            [now, later] => vec![(now, Inherit::default()), (later, only)],
        };
        let allow = action == Action::Allow;
        // The owner can always change the rights, so a mistake can be repaired.
        let owner = allow && self.who == Subject::Special(Special::Owner);
        let mut out = vec![];
        for (bits, inherit) in rows {
            let mut ops = rights(bits, dir, sticky && !owner, allow);
            if owner {
                for op in [
                    Operations::DELETE,
                    Operations::READ_INFO,
                    Operations::WRITE_INFO,
                    Operations::READ_PERMS,
                    Operations::WRITE_PERMS,
                    Operations::SYNC,
                ] {
                    ops.set(op, true);
                }
            }
            if !ops.is_empty() {
                out.push(rule(self.who.clone(), action, ops, inherit));
            }
        }
        out
    }
}
/// A mode and grants as rules of Windows, and whether some access was left out.
/// If everyone may read the file, it only takes the rules of its folder. Windows
/// ignores closed folders further up, so a rule for everyone would open it.
/// `account` finds an account here and says if it gets through those folders.
#[cfg(any(windows, test))]
pub fn to_windows(
    v: &Permissions,
    dir: bool,
    owning: Option<&Identity>,
    mut account: impl FnMut(bool, &Identity) -> Result<Option<(Subject, bool)>>,
) -> Result<(Permissions, bool)> {
    let access = v.classes.as_ref().ok_or("missing class policy")?;
    let later = v.default.as_deref().unwrap_or(access);
    let sticky = v.special & 0o1000 != 0;
    let both = [access, later];
    let mut group = both.map(|c| c.base >> 3 & c.mask.unwrap_or(7));
    let mut others = both.map(|c| c.base & 7);
    let mut left_out = false;
    let mut named: Vec<(&crate::permissions::Grant, _, _)> = vec![];
    for grant in access.grants.iter().chain(&later.grants) {
        let same =
            |g: &&crate::permissions::Grant| g.group == grant.group && g.id.key() == grant.id.key();
        let root = !grant.group && grant.id.number() == Some(0);
        if root || named.iter().any(|(g, ..)| same(g)) {
            continue;
        }
        let bits = both.map(|c| {
            let found = c.grants.iter().find(same);
            // Nobody in particular there, so like all others.
            found.map_or(c.base & 7, |g| g.allow & c.mask.unwrap_or(7))
        });
        let found = account(grant.group, &grant.id)?;
        named.push((grant, bits, found));
    }
    // Nobody can deny a user who is unknown here, so no group and not all others
    // may do more than that user.
    for n in 0..2 {
        let unknown = named.iter().filter(|(g, _, who)| !g.group && who.is_none());
        let cap = unknown.fold(7, |cap, (_, bits, _)| cap & bits[n]);
        let groups = named.iter_mut().filter(|(g, ..)| g.group);
        let groups = groups.map(|(_, bits, _)| bits);
        for bits in groups.chain([&mut group, &mut others]) {
            left_out |= bits[n] & !cap != 0;
            bits[n] &= cap;
        }
    }
    // Rules add up on Windows. Someone in a group that may do less than all
    // others would get their rights too, so take those from everyone.
    let groups = named.iter().filter(|(g, ..)| g.group);
    let groups = groups.map(|(_, bits, _)| *bits);
    let owner = both.map(|c| c.base >> 6);
    for bits in groups.chain([group, owner]) {
        for n in 0..2 {
            left_out |= others[n] & !bits[n] != 0;
            others[n] &= bits[n];
        }
    }
    // Somebody who is only named in the other half can be in one of these groups.
    for (grant, bits, _) in &mut named {
        let same =
            |g: &crate::permissions::Grant| g.group == grant.group && g.id.key() == grant.id.key();
        for n in 0..2 {
            if !both[n].grants.iter().any(same) {
                left_out |= bits[n] & !others[n] != 0;
                bits[n] &= others[n];
            }
        }
    }
    let need = if dir { 5 } else { 4 };
    let ordinary = others.iter().all(|bits| bits & need == need);
    left_out |= !ordinary && others != [0, 0];

    let mut classes = vec![];
    let mut add = |[now, later]: [u32; 2], found: Option<(Subject, bool)>| {
        match found {
            // A closed folder above keeps this account out by itself. But a group can
            // let a user in, so deny one who may do less than all others.
            Some((who, false))
                if ordinary
                    && (matches!(who, Subject::Group(_))
                        || others[0] & !now | others[1] & !later == 0) => {}
            Some((who, enters)) => {
                left_out |= !enters && now | later != 0;
                let [now, later] = if enters { [now, later] } else { [0, 0] };
                classes.push(Class { who, now, later });
            }
            None => left_out |= now | later != 0,
        }
    };
    for (_, bits, found) in named {
        add(bits, found);
    }
    if !ordinary && group != [0, 0] {
        match owning {
            Some(id) if id.number() == Some(0) => (),
            Some(id) => add(group, account(true, id)?),
            None => left_out = true,
        }
    }
    let mut wider = group;
    for class in &classes {
        wider = [wider[0] | class.now, wider[1] | class.later];
    }
    if !ordinary {
        let who = Subject::Special(Special::Owner);
        let [now, later] = owner;
        classes.insert(0, Class { who, now, later });
    }
    let mut rows = vec![];
    // Explorer also puts these first.
    for class in &classes {
        if !matches!(class.who, Subject::Group(_)) {
            // An ordinary file also takes rules from its folder, so somebody who may
            // do less than all others is denied everything they may not do.
            let less = |n: usize, bits: u32| {
                let below = ordinary && others[n] & !bits != 0;
                (if below { 7 } else { wider[n] }) & !bits
            };
            let less = [less(0, class.now), less(1, class.later)];
            rows.extend(class.rules(Action::Deny, less, dir, false));
        }
    }
    if !ordinary {
        for sid in [SYSTEM, ADMINISTRATORS] {
            let (name, sid) = (None, Sid::new(sid.into())?);
            let who = Subject::Group(Identity::Windows { name, sid });
            let (now, later) = (7, 7);
            let full = Class { who, now, later }.rules(Action::Allow, [7, 7], dir, false);
            rows.extend(full.into_iter().map(|mut row| {
                for op in [
                    Operations::DELETE,
                    Operations::WRITE_PERMS,
                    Operations::SET_OWNER,
                ] {
                    row.operations.set(op, true);
                }
                row
            }));
        }
    }
    for class in &classes {
        rows.extend(class.rules(Action::Allow, [class.now, class.later], dir, sticky));
    }
    let controls = if ordinary {
        Controls::default()
    } else {
        Controls::CLOSED
    };
    let policy = Permissions {
        access: Some(crate::permissions::Rules { rows, controls }),
        ..Permissions::default()
    };
    Ok((policy, left_out))
}
/// Whether an account gets through a folder with these permissions. What nobody
/// recorded does not stop it.
#[cfg(any(windows, test))]
pub fn enters(folder: &crate::entry::Entry, role: crate::identity::Role, id: &Identity) -> bool {
    let group = role == crate::identity::Role::Group;
    let Some(v) = &folder.permissions else {
        return true;
    };
    // Rules that cannot be simplified let nobody in.
    let Some(c) = plain(v, true, false).ok().and_then(|v| v.classes) else {
        return false;
    };
    let is = |other: &Option<Identity>| other.as_ref().is_some_and(|o| o.key() == id.key());
    let mask = c.mask.unwrap_or(7);
    let grant = c
        .grants
        .iter()
        .find(|g| g.group == group && g.id.key() == id.key());
    let bits = if !group && is(&folder.owner) {
        c.base >> 6
    } else if group && is(&folder.group) {
        c.base >> 3 & mask
    } else if let Some(grant) = grant {
        grant.allow & mask
    } else {
        c.base
    };
    bits & 1 != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perms_json::sample::{self, unix as policy};
    use serde_json::{Value, json};
    /// Letters for the main rights of each rule, without administrators.
    fn shown(v: &Permissions) -> Vec<String> {
        let rules = v.access.as_ref().unwrap();
        let mut out: Vec<_> = rules
            .rows
            .iter()
            .map(|row| {
                let who = match &row.subject {
                    Subject::User(Identity::Windows { sid, .. })
                    | Subject::Group(Identity::Windows { sid, .. }) => sid.as_str().into(),
                    who => format!("{who:?}"),
                };
                let mut text = format!("{who} {:?} ", row.action);
                for (letter, right) in [
                    ('r', Operations::READ),
                    ('w', Operations::WRITE),
                    ('x', Operations::EXEC),
                ] {
                    if row.operations.contains(right) {
                        text.push(letter);
                    }
                }
                for (letter, target) in [('+', Inherit::FILE), ('o', Inherit::ONLY)] {
                    if row.inherit.contains(target) {
                        text.push(letter);
                    }
                }
                text
            })
            .collect();
        out.retain(|text| !text.starts_with(SYSTEM) && !text.starts_with(ADMINISTRATORS));
        out
    }
    const DEVS: &str = "S-1-5-21-1-2-3-2000";
    const BOB: &str = "S-1-5-21-1-2-3-1001";
    fn account(group: bool, id: &Identity) -> Option<(Subject, bool)> {
        let sid = match id.number()? {
            2000 => DEVS,
            1001 => BOB,
            _ => return None,
        };
        let sid = Sid::new(sid.into()).unwrap();
        let id = Identity::Windows { name: None, sid };
        let who = if group { Subject::Group } else { Subject::User };
        Some((who(id), true))
    }
    fn windows(v: Value, dir: bool, group: Option<u32>) -> (Vec<String>, bool, bool) {
        become_rules(policy(v), dir, group)
    }
    fn become_rules(v: Permissions, dir: bool, group: Option<u32>) -> (Vec<String>, bool, bool) {
        let group = group.map(Identity::Id);
        let find = |group, id: &Identity| Ok(account(group, id));
        let (out, left) = to_windows(&v, dir, group.as_ref(), find).unwrap();
        assert!(out.by_sid());
        let rules = out.access.as_ref().unwrap();
        // Windows must be able to store each rule as it is.
        let rows = crate::ordered::Dialect::Nfs4
            .compile_rows(dir, &rules.rows, |_| Ok(()))
            .unwrap();
        assert_eq!(rows.len(), rules.rows.len());
        (shown(&out), rules.controls == Controls::CLOSED, left)
    }
    #[test]
    fn modes_become_rules_that_never_allow_more() {
        let owner = "Special(Owner) Allow";
        for mode in ["rw-r--r--", "rw-rw-r--", "rwxr-xr-x", "r--r--r--"] {
            assert_eq!(windows(json!(mode), false, None), (vec![], false, false));
        }
        for mode in ["rwxr-xr-x", "rwxrwxr-x", "r-xr-xr-x"] {
            assert_eq!(windows(json!(mode), true, None).0, [""; 0]);
        }
        let one = |rule: &str| (vec![rule.to_owned()], true, false);
        assert_eq!(
            windows(json!("rw-------"), false, None),
            one(&format!("{owner} rw"))
        );
        assert_eq!(
            windows(json!("rwx------"), true, None),
            one(&format!("{owner} rwx+"))
        );
        // The group is only known if it was recorded and exists here.
        for group in [None, Some(7)] {
            let (rules, protected, left_out) = windows(json!("rw-r-----"), false, group);
            assert_eq!(rules, [format!("{owner} rw")]);
            assert!(protected && left_out);
        }
        assert_eq!(
            windows(json!("rwxr-x---"), true, Some(2000)),
            (
                vec![format!("{owner} rwx+"), format!("{DEVS} Allow rx+")],
                true,
                false
            )
        );
        // Everyone else may do more than the group, or the group more than the
        // owner. Rules that add up cannot say the first.
        let (rules, protected, left_out) = windows(json!("rw----r--"), false, Some(2000));
        assert_eq!((rules, protected), (vec![format!("{owner} rw")], true));
        assert!(left_out);
        assert_eq!(
            windows(json!("r--rw----"), false, Some(2000)).0,
            [
                "Special(Owner) Deny w".into(),
                format!("{owner} r"),
                format!("{DEVS} Allow rw")
            ]
        );
    }
    #[test]
    fn grants_and_defaults_become_rules() {
        let v = json!([{"user":1001,"allow":"r--"}, "rw-rw----"]);
        assert_eq!(
            windows(v, false, Some(2000)).0,
            [
                format!("{BOB} Deny w"),
                "Special(Owner) Allow rw".into(),
                format!("{BOB} Allow r"),
                format!("{DEVS} Allow rw"),
            ]
        );
        // Beside the rules of the folder.
        let v = json!([{"user":1001,"allow":"rw-"}, "rw-r--r--"]);
        let bob = vec![format!("{BOB} Allow rw")];
        assert_eq!(windows(v, false, None), (bob, false, false));
        let v = sample::folder(json!("rwxrwx---"), json!("rwx------"));
        assert_eq!(
            become_rules(v, true, Some(2000)).0,
            [
                "Special(Owner) Allow rwx+".to_owned(),
                format!("{DEVS} Allow rwx")
            ]
        );
    }
    #[test]
    fn who_is_only_named_for_new_files_gets_no_more_than_others() {
        // On Unix all others may list this folder, but not the group.
        let default = json!([{"user":1001,"allow":"rwx"}, "rwxr-x---"]);
        let v = sample::folder(json!("rwx---r-x"), default);
        let (rules, _, left_out) = become_rules(v, true, Some(2000));
        assert!(rules.contains(&format!("{BOB} Allow rwx+o")), "{rules:?}");
        assert!(!rules.contains(&format!("{BOB} Allow rx")), "{rules:?}");
        assert!(left_out);
    }
    #[test]
    fn a_closed_folder_stops_who_may_not_enter() {
        use crate::identity::Role;
        let folder = |perms: Value, owner: Option<u32>, group: Option<u32>| {
            let kind = crate::entry::Kind::Dir;
            let mut e = crate::entry::Entry::new("a".as_ref(), kind).unwrap();
            e.permissions = Some(policy(perms));
            (e.owner, e.group) = (owner.map(Identity::Id), group.map(Identity::Id));
            e
        };
        let devs = Identity::Id(2000);
        assert!(enters(
            &folder(json!("rwx--x--x"), None, None),
            Role::Group,
            &devs
        ));
        let closed = folder(json!("rwxr-x---"), None, Some(2000));
        assert!(enters(&closed, Role::Group, &devs) && !enters(&closed, Role::Owner, &devs));
        let hidden = folder(json!("rwx---r-x"), None, Some(2000));
        assert!(!enters(&hidden, Role::Group, &devs));
        let own = |mode: &str| folder(json!(mode), Some(2000), None);
        let mine = own("rwx------");
        assert!(enters(&mine, Role::Owner, &devs) && !enters(&mine, Role::Group, &devs));
        assert!(!enters(&own("---rwxrwx"), Role::Owner, &devs));
        let masked = folder(json!([{"limit":"r--"}, "rwxrwx---"]), None, Some(2000));
        assert!(!enters(&masked, Role::Group, &devs));
        let grant = |limit: &str| {
            let perms = json!([{"group":2000,"allow":"r-x"}, {"limit":limit}, "rwx------"]);
            folder(perms, None, None)
        };
        let granted = grant("r-x");
        assert!(enters(&granted, Role::Group, &devs) && !enters(&granted, Role::Owner, &devs));
        assert!(!enters(&grant("r--"), Role::Group, &devs));
        // Rules of FreeBSD or macOS count as well.
        let ordered = folder(json!([{"who":"owner","allow":["read","exec"]}]), None, None);
        assert!(!enters(&ordered, Role::Group, &devs) && !enters(&ordered, Role::Owner, &devs));
        let mut nothing = granted;
        nothing.permissions = None;
        assert!(enters(&nothing, Role::Group, &devs));
    }
    fn unix(rows: Value, dir: bool, live: u32) -> Option<(u32, bool)> {
        let v = sample::windows(rows);
        let find = |group: bool, id: &Identity| {
            let Identity::Windows { sid, .. } = id else {
                unreachable!()
            };
            Ok(match (sid.as_str(), group) {
                (BOB, false) => Some(Subject::Special(Special::Owner)),
                (DEVS, true) => Some(Subject::Special(Special::Group)),
                _ => None,
            })
        };
        let (v, left) = to_unix(&v, dir, live, false, find).unwrap()?;
        Some((v.stat_mode().unwrap(), left))
    }
    #[test]
    fn rules_become_a_mode() -> Result<()> {
        let all = ["all"];
        let read = ["read", "exec", "read_info", "read_perms"];
        let admins = json!({"group":ADMINISTRATORS,"allow":all});
        let bob = json!({"user":BOB,"allow":all});
        assert_eq!(
            unix(json!([admins, bob]), false, 0o644),
            Some((0o600, false))
        );
        assert_eq!(
            unix(json!([admins, bob]), false, 0o2755),
            Some((0o2700, false))
        );
        let devs = json!({"group":DEVS,"allow":read});
        let users = json!({"group":USERS,"allow":read});
        assert_eq!(unix(json!([bob, devs]), false, 0o600), Some((0o640, false)));
        assert_eq!(
            unix(json!([bob, users]), false, 0o600),
            Some((0o644, false))
        );
        // The owner here is not one of them and keeps what they have.
        let gone = json!({"user":"S-1-5-21-1-2-3-9","allow":all});
        assert_eq!(
            unix(json!([admins, gone]), false, 0o664),
            Some((0o600, true))
        );
        let folder = json!([
            {"user":BOB,"allow":["read","write","append","exec"],
             "inherit":["file","dir"]},
            {"who":"everyone","allow":["read"],"inherit":["file","only"]}]);
        assert_eq!(unix(folder, true, 0o755), Some((0o700, false)));
        // Rules of the folder may add anything.
        let open = sample::windows(json!([bob, "inherit"]));
        assert!(to_unix(&open, false, 0o644, false, |_, _| Ok(None))?.is_none());
        Ok(())
    }
    #[test]
    fn rights_to_create_files_do_not_become_rights_to_delete_them() {
        let write = ["read", "write", "append", "exec"];
        let full = ["read", "write", "append", "exec", "delete_child"];
        let change = ["read", "write", "append", "exec", "delete"];
        let bob = json!({"user":BOB,"allow":full});
        let mode = |users: Value, live| unix(json!([bob, users]), true, live).unwrap().0;
        let users = |ops: &[&str]| json!({"group":USERS,"allow":ops});
        assert_eq!(mode(users(&write), 0o700), 0o755);
        assert_eq!(mode(users(&full), 0o700), 0o777);
        assert_eq!(mode(users(&write), 0o1700), 0o1777);
        // They may delete each file in it.
        let below = json!({"group":USERS,"allow":change,"inherit":["file","dir"]});
        assert_eq!(mode(below, 0o700), 0o777);
        assert_eq!(mode(users(&change), 0o700), 0o755);
    }
    #[test]
    fn a_deny_for_an_unknown_account_opens_nothing() {
        let who = |kind: &str, sid: &str, action: &str| json!({kind:sid,action:["read"]});
        let gone = "S-1-5-21-1-2-3-9";
        let named = |kind: &str| json!({kind:["CORP\\gone",gone],"deny":["read"]});
        let (devs, users) = (who("group", DEVS, "allow"), who("group", USERS, "allow"));
        for kind in ["user", "group"] {
            let deny = who(kind, gone, "deny");
            let rows = json!([deny, devs, users]);
            assert_eq!(unix(rows, false, 0o600), Some((0o600, true)), "{kind}");
            // The first rule that fits counts.
            let rows = json!([devs, users, deny]);
            assert_eq!(unix(rows, false, 0o600), Some((0o644, true)), "{kind}");
        }
        // The owner could change the mode anyway.
        let rows = json!([who("group", gone, "deny"), who("user", BOB, "allow")]);
        assert_eq!(unix(rows, false, 0o600), Some((0o400, true)));
        // Another user may be in the denied group, but is not the denied user.
        let find = |_: bool, id: &Identity| {
            let Identity::Windows { sid, .. } = id else {
                unreachable!()
            };
            Ok((sid.as_str() == BOB).then_some(Subject::User(Identity::Id(1001))))
        };
        // Without a name nobody knows which of both it is.
        for (kind, deny, allow) in [
            ("user", named("user"), 4),
            ("group", named("group"), 0),
            ("unnamed", who("user", gone, "deny"), 0),
        ] {
            let rows = json!([deny, who("user", BOB, "allow")]);
            let v = sample::windows(rows);
            let (v, _) = to_unix(&v, false, 0o600, false, find).unwrap().unwrap();
            let grants = v.classes.unwrap().grants;
            let given = grants.iter().fold(0, |all, g| all | g.allow);
            // Some systems have no rules for a single user.
            let allow = if crate::simplify::MODE_ONLY { 0 } else { allow };
            assert_eq!(given, allow, "{kind}");
        }

        let owner = "Special(Owner) Allow rw".to_owned();
        let denied =
            |mode: &str, allow: &str| json!([{"user":77,"allow":allow}, {"limit":"rw-"}, mode]);
        assert_eq!(
            windows(denied("rw-r--r--", "---"), false, Some(2000)),
            (vec![owner.clone()], true, true)
        );
        assert_eq!(
            windows(denied("rw-rw----", "r--"), false, Some(2000)),
            (vec![owner, format!("{DEVS} Allow r")], true, true)
        );
        // The folder of an ordinary file may let others write.
        let bob = json!([{"user":1001,"allow":"---"}, {"limit":"rw-"}, "rw-r--r--"]);
        let denied = format!("{BOB} Deny rwx");
        assert_eq!(windows(bob, false, None), (vec![denied], false, false));
        // Root needs no rule and closes nothing.
        let root = json!([{"user":0,"allow":"---"}, {"limit":"rw-"}, "rw-r--r--"]);
        assert_eq!(windows(root, false, None), (vec![], false, false));
    }
    #[test]
    fn only_the_owner_deletes_for_others_in_a_sticky_folder() {
        for (mode, others) in [("rwxrws---", true), ("rwxrwx--T", false)] {
            let v = json!(mode);
            let find = |group, id: &Identity| Ok(account(group, id));
            let (v, _) = to_windows(&policy(v), true, Some(&Identity::Id(2000)), find).unwrap();
            let rows = v.access.unwrap().rows;
            let deletes = |who: &Subject| {
                let row = rows.iter().find(|row| row.subject == *who).unwrap();
                row.operations.contains(Operations::DELETE_CHILD)
            };
            assert!(deletes(&Subject::Special(Special::Owner)));
            let devs = account(true, &Identity::Id(2000)).unwrap().0;
            assert_eq!(deletes(&devs), others);
        }
    }
    #[test]
    fn who_is_stopped_by_a_folder_gets_no_rule() {
        let rules = |base: &str| {
            let v = policy(json!([{"user":1001,"allow":"rw-"}, {"limit":"rw-"}, base]));
            // Only the group gets through.
            let find = |group, id: &Identity| Ok(account(group, id).map(|(who, _)| (who, group)));
            let (v, left_out) = to_windows(&v, false, Some(&Identity::Id(2000)), find).unwrap();
            (shown(&v), left_out)
        };
        // The closed folder above an ordinary file does it alone.
        assert_eq!(rules("rw-r--r--"), (vec![], false));
        // But not for somebody whom that folder lets in as part of a group.
        let v = policy(json!([{"user":1001,"allow":"---"}, {"limit":"r--"}, "rw-r--r--"]));
        let find = |group, id: &Identity| Ok(account(group, id).map(|(who, _)| (who, false)));
        let (v, _) = to_windows(&v, false, None, find).unwrap();
        assert_eq!(shown(&v), [format!("{BOB} Deny rwx")]);
        let closed = [
            format!("{BOB} Deny rw"),
            "Special(Owner) Allow rw".into(),
            format!("{DEVS} Allow rw"),
        ];
        assert_eq!(rules("rw-rw----"), (closed.into(), true));
    }
    #[test]
    fn the_company_is_no_part_of_a_name_on_unix() -> Result<()> {
        let name = |text: &str| Name::try_from(crate::bytes::RawBytes::from(text));
        assert_eq!(short(&name("CORP\\Smith")?), Some(name("Smith")?));
        assert_eq!(short(&name("CORP\\")?), None);
        Ok(())
    }
}
