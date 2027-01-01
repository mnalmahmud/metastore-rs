#![forbid(unsafe_code)]
//! Linux NFSv4 ACL xattrs use network byte order. Separate DACL/SACL
//! views have an additional control word. See RFC 8881 sections 6.2–6.4.
use crate::{
    Result,
    accounts::SystemAccounts,
    change::Change,
    entry::Kind,
    identity::Identity,
    native::{Object, attribute, put_attribute},
    ordered::{Action, Dialect, Entry, ListChange, convert, replace},
    permissions::{Controls, Permissions, Rule, Rules, Special, Subject},
};
use rustix::fs;
use std::fs::File;
const COMBINED: &str = "system.nfs4_acl";
const DACL: &str = "system.nfs4_dacl";
const SACL: &str = "system.nfs4_sacl";
const ACTIONS: [Action; 4] = [Action::Allow, Action::Deny, Action::Audit, Action::Alarm];
const CONTROLS: [Controls; 3] = [Controls::AUTO, Controls::CLOSED, Controls::DEFAULTED];
fn word(data: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_be_bytes(
        data.split_off(..4).ok_or("short NFSv4 word")?.try_into()?,
    ))
}
const SPECIAL: &[(&str, Special)] = &[
    ("OWNER@", Special::Owner),
    ("GROUP@", Special::Group),
    ("EVERYONE@", Special::Everyone),
    ("INTERACTIVE@", Special::Interactive),
    ("NETWORK@", Special::Network),
    ("DIALUP@", Special::Dialup),
    ("BATCH@", Special::Batch),
    ("ANONYMOUS@", Special::Anonymous),
    ("AUTHENTICATED@", Special::Authenticated),
    ("SERVICE@", Special::Service),
];
fn subject(raw: &[u8], group: bool) -> Result<Subject> {
    if let Some((_, special)) = SPECIAL.iter().find(|(s, _)| s.as_bytes() == raw) {
        // Linux nfsd emits GROUP@ with and without IDENTIFIER_GROUP.
        // The reserved spelling already supplies its class.
        if group && *special != Special::Group {
            return Err("inconsistent NFSv4 group flag".into());
        }
        return Ok(Subject::Special(*special));
    }
    let s = std::str::from_utf8(raw)?;
    let id = if let Ok(id) = s.parse::<u32>() {
        if id == u32::MAX || s != id.to_string() {
            return Err("invalid NFSv4 numeric identity".into());
        }
        Identity::Id(id)
    } else {
        Identity::domain(raw.into())?
    };
    Ok(if group {
        Subject::Group(id)
    } else {
        Subject::User(id)
    })
}
fn who(row: &Rule) -> Result<(Vec<u8>, bool)> {
    let (id, group) = match &row.subject {
        Subject::Special(who) => {
            let (wire, _) = SPECIAL
                .iter()
                .find(|(_, s)| s == who)
                .ok_or("unsupported NFSv4 subject")?;
            return Ok((wire.as_bytes().to_vec(), *who == Special::Group));
        }
        Subject::User(id) => (id, false),
        Subject::Group(id) => (id, true),
        Subject::Uuid(_) => return Err("unsupported NFSv4 subject".into()),
    };
    match id {
        Identity::Id(n) => Ok((n.to_string().into_bytes(), group)),
        Identity::Domain(name) => Ok((name.as_bytes().to_vec(), group)),
        _ => Err("NFSv4 needs a number or a domain name".into()),
    }
}
type Row = Entry<(Vec<u8>, bool)>;
fn compile(row: &Rule, dir: bool) -> Result<Row> {
    let principal = who(row)?;
    let entry = Entry::compile(Dialect::Nfs4, dir, row, principal)?;
    if render(&entry)? != *row {
        return Err("NFSv4 principal cannot round-trip".into());
    }
    Ok(entry)
}
fn render(row: &Row) -> Result<Rule> {
    let (id, group) = &row.principal;
    Dialect::Nfs4.decode(subject(id, *group)?, row.action, row.mask, row.flags)
}
#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct View {
    controls: u32,
    rows: Vec<Row>,
}
impl View {
    fn parse(mut bytes: &[u8], key: &str, dir: bool) -> Result<Self> {
        let controls = if key == COMBINED {
            0
        } else {
            word(&mut bytes)?
        };
        if controls & !7 != 0 {
            return Err("unregistered NFSv4 inheritance controls".into());
        }
        let count = word(&mut bytes)? as usize;
        if count > bytes.len() / 16 {
            return Err("invalid NFSv4 entry count".into());
        }
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            let action = *ACTIONS
                .get(word(&mut bytes)? as usize)
                .ok_or("invalid NFSv4 action")?;
            let flags = word(&mut bytes)?;
            let mask = convert(word(&mut bytes)?, false)?;
            let len = word(&mut bytes)? as usize;
            let raw = bytes.split_off(..len).ok_or("short NFSv4 identifier")?;
            let pad = bytes
                .split_off(..(4 - len % 4) % 4)
                .ok_or("short NFSv4 padding")?;
            if pad.iter().any(|&b| b != 0) {
                return Err("nonzero XDR padding".into());
            }
            let id = subject(raw, flags & 64 != 0)?;
            let row = Dialect::Nfs4.decode(id, action, mask, flags & !64)?;
            let row = compile(&row, dir)?;
            if (row.action, row.mask, row.flags) != (action, mask, flags & !64)
                || key != COMBINED && row.action.event() != (key == SACL)
            {
                return Err("inconsistent NFSv4 ACL view".into());
            }
            rows.push(row);
        }
        if !bytes.is_empty() {
            return Err("trailing NFSv4 data".into());
        }
        Ok(Self { controls, rows })
    }
    fn bytes(&self, key: &str, dir: bool) -> Result<Vec<u8>> {
        let mut out = vec![];
        if key != COMBINED {
            out.extend(self.controls.to_be_bytes());
        }
        out.extend(u32::try_from(self.rows.len())?.to_be_bytes());
        for row in &self.rows {
            let (action, mask, flags) = (row.action, row.mask, row.flags);
            let (id, group) = &row.principal;
            let n = ACTIONS
                .iter()
                .position(|&a| a == action)
                .ok_or("unknown action")? as u32;
            for w in [
                n,
                flags | if *group { 64 } else { 0 },
                convert(mask, true)?,
                u32::try_from(id.len())?,
            ] {
                out.extend(w.to_be_bytes());
            }
            out.extend(id);
            out.resize(out.len().next_multiple_of(4), 0);
            if out.len() > 65536 {
                return Err("NFSv4 attribute exceeds native limit".into());
            }
        }
        if &Self::parse(&out, key, dir)? != self {
            return Err("NFSv4 write loses metadata".into());
        }
        Ok(out)
    }
    fn family(&self, audit: bool) -> Result<Vec<Rule>> {
        self.rows
            .iter()
            .filter(|row| row.action.event() == audit)
            .map(render)
            .collect()
    }
}
fn views(f: &File, dir: bool) -> Result<Vec<(&'static str, View)>> {
    let mut views = vec![];
    if fs::fstatfs(f)?.f_type as u32 != linux_raw_sys::general::NFS_SUPER_MAGIC {
        return Ok(views);
    }
    for key in [DACL, SACL, COMBINED] {
        if let Some(bytes) = attribute(f, key)? {
            views.push((key, View::parse(&bytes, key, dir)?));
        }
    }
    if let Some((_, combined)) = views.iter().find(|(k, _)| *k == COMBINED) {
        for (k, v) in &views {
            if *k != COMBINED
                && !combined
                    .rows
                    .iter()
                    .filter(|row| row.action.event() == (*k == SACL))
                    .eq(&v.rows)
            {
                return Err("NFSv4 ACL views disagree".into());
            }
        }
    }
    Ok(views)
}
fn select(views: &[(&str, View)], audit: bool) -> Option<usize> {
    views
        .iter()
        .position(|(k, _)| *k == if audit { SACL } else { DACL })
        .or_else(|| views.iter().position(|(k, _)| *k == COMBINED))
}
fn families(views: &[(&str, View)]) -> (bool, bool) {
    (
        select(views, false).is_some(),
        select(views, true).is_some(),
    )
}
/// The list of a snapshot file, if it names anyone beyond the mode's classes.
pub fn current_acl(f: &File) -> Result<Option<Acl>> {
    if fs::fstatfs(f)?.f_type as u32 != linux_raw_sys::general::NFS_SUPER_MAGIC {
        return Ok(None);
    }
    let Some(raw) = attribute(f, COMBINED)? else {
        return Ok(None);
    };
    let view = View::parse(&raw, COMBINED, false)?;
    let plain = view.rows.iter().all(ordinary);
    Ok((!plain).then_some(Acl(COMBINED, view)))
}
fn ordinary(row: &Row) -> bool {
    matches!(&*row.principal.0, b"OWNER@" | b"GROUP@" | b"EVERYONE@")
}
pub fn clear(f: &File) -> Result<()> {
    if let Some(mut acl) = current_acl(f)? {
        acl.1.rows.retain(ordinary);
        acl.write(f, false)?;
    }
    Ok(())
}
/// Whether this object can hold the recorded access and audit rules as they are.
pub fn direct(v: &Permissions, obj: &Object) -> Result<(bool, bool)> {
    let (access, audit) = families(&views(obj.view()?, obj.meta.is_dir())?);
    let plain = v.classes.is_some();
    Ok((access && !plain, audit && (!plain || !access)))
}
pub fn capture(obj: &Object, _: &SystemAccounts) -> Result<Option<Permissions>> {
    let dir = obj.meta.is_dir();
    let views = views(obj.view()?, dir)?;
    if views.is_empty() {
        return Ok(None);
    }
    let family = |audit| -> Result<Option<Rules>> {
        select(&views, audit)
            .map(|i| {
                let view = &views[i].1;
                let mut controls = Controls::default();
                for (i, control) in CONTROLS.into_iter().enumerate() {
                    controls.set(control, view.controls & (1 << i) != 0);
                }
                Ok(Rules {
                    rows: view.family(audit)?,
                    controls,
                })
            })
            .transpose()
    };
    let mut policy = Permissions::from_mode(obj.meta.mode);
    policy.access = family(false)?;
    if policy.access.is_some() {
        policy.classes = None;
    }
    policy.audit = family(true)?.filter(|r| *r != Rules::default());
    policy.validate(if dir { Kind::Dir } else { Kind::File })?;
    Ok(Some(policy))
}
/// One of the attributes that hold access lists.
#[derive(PartialEq, Eq)]
pub struct Acl(&'static str, View);
impl Acl {
    pub fn again(&self, f: &File, dir: bool) -> Result<Self> {
        let raw = attribute(f, self.0)?.ok_or("NFSv4 ACL disappeared")?;
        Ok(Self(self.0, View::parse(&raw, self.0, dir)?))
    }
    pub fn write(&self, f: &File, dir: bool) -> Result<()> {
        put_attribute(f, self.0, Some(&self.1.bytes(self.0, dir)?))
    }
}
/// Refuse a list that cannot be written before anything is changed.
fn change(key: &'static str, before: &View, after: &View, dir: bool) -> Result<Option<Change>> {
    if before == after {
        return Ok(None);
    }
    after.bytes(key, dir)?;
    let (before, after) = (Acl(key, before.clone()), Acl(key, after.clone()));
    Ok(ListChange::new(before, after, dir).map(Change::Rules))
}
pub fn set_special(f: &File, bits: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mode = || -> Result<u32> { Ok(f.metadata()?.mode() & 0o7777) };
    let current = mode()?;
    if current & 0o7000 == bits {
        return Ok(());
    }
    let dir = f.metadata()?.is_dir();
    let acl = views(f, dir)?;
    let set = |mode| crate::native::change_mode(f, mode);
    if let Some(i) = select(&acl, false) {
        // After a list was written, the client can go on showing the mode from
        // before, however often it is asked. Writing that back would undo the
        // list, so leave no access for a moment and then write the list again.
        set(bits)?;
        if let Err(err) = Acl(acl[i].0, acl[i].1.clone()).write(f, dir) {
            // Its owner has to be able to repair it.
            let owner = set(current & 0o700);
            return crate::execution::combine_errors(Err(err), owner);
        }
    } else {
        set(current & 0o777 | bits)?;
    }
    if mode()? & 0o7000 != bits || views(f, dir)? != acl {
        return Err("NFSv4 special bit or ACL verification failed".into());
    }
    Ok(())
}
pub fn plan(obj: &Object, v: &Permissions, _: &SystemAccounts, live: u32) -> Result<Vec<Change>> {
    let (f, dir) = (obj.view()?, obj.meta.is_dir());
    let original = views(f, dir)?;
    let mut desired = original.clone();
    let mode_only = v.access.is_none()
        && families(&original) == (false, true)
        && v.classes
            .as_ref()
            .is_some_and(|c| c.mask.is_none() && v.default.is_none());
    if v.classes.is_some() && !mode_only {
        return Err("unsupported NFSv4 policy composition".into());
    }
    for (rules, audit) in [(&v.access, false), (&v.audit, true)] {
        let Some(rules) = rules else {
            continue;
        };
        let idx = select(&desired, audit).ok_or("NFSv4 ACL family unavailable")?;
        let (key, view) = &mut desired[idx];
        let mut controls = 0;
        for (i, control) in CONTROLS.into_iter().enumerate() {
            if rules.controls.contains(control) {
                controls |= 1 << i;
            }
        }
        if *key == COMBINED && controls != 0 {
            return Err("combined ACL lacks inheritance controls".into());
        }
        view.controls = controls;
        replace(
            &mut view.rows,
            audit,
            Dialect::Nfs4.compile_rows(dir, &rules.rows, |row| {
                let (id, group) = who(row)?;
                if subject(&id, group)? != row.subject {
                    return Err("NFSv4 principal cannot round-trip".into());
                }
                Ok((id, group))
            })?,
        )?;
    }
    let mut ops = vec![];
    let wanted = v.managed_mode(live);
    if mode_only && wanted != live & 0o7777 {
        ops.push(Change::Mode(wanted));
    } else if wanted != live & 0o7777 {
        ops.push(Change::Special(wanted & 0o7000));
    }
    if let Some(i) = original.iter().position(|(k, _)| *k == COMBINED)
        && original[i] != desired[i]
        && original.len() > 1
    {
        let mut combined = desired[i].1.clone();
        for (key, view) in &desired {
            if *key == COMBINED {
                continue;
            }
            if view.controls != 0
                || original
                    .iter()
                    .any(|(old, v)| old == key && v.controls != 0)
            {
                return Err(
                    "combined NFSv4 write cannot preserve separate inheritance controls".into(),
                );
            }
            replace(&mut combined.rows, *key == SACL, view.rows.clone())?;
        }
        ops.extend(change(COMBINED, &original[i].1, &combined, dir)?);
        return Ok(ops);
    }
    for ((key, before), (_, after)) in original.iter().zip(&desired) {
        ops.extend(change(key, before, after, dir)?);
    }
    Ok(ops)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::perms_json::sample::rule;
    use serde_json::json;
    #[test]
    fn independent_access_and_audit_interfaces() {
        let d = (DACL, View::default());
        let s = (SACL, View::default());
        let both = (COMBINED, View::default());
        assert_eq!(families(&[]), (false, false));
        assert_eq!(families(std::slice::from_ref(&d)), (true, false));
        assert_eq!(families(std::slice::from_ref(&s)), (false, true));
        let views = [both, d, s];
        assert_eq!(families(&views[..1]), (true, true));
        assert_eq!(select(&views, false), Some(1));
        assert_eq!(select(&views, true), Some(2));
    }
    #[test]
    fn group_special_subject_accepts_both_server_encodings() -> Result<()> {
        assert_eq!(subject(b"GROUP@", false)?, subject(b"GROUP@", true)?);
        assert!(subject(b"OWNER@", true).is_err());
        Ok(())
    }
    #[test]
    fn owner_read_wire_fixture() -> Result<()> {
        // One ACCESS_ALLOWED_ACE, no flags, READ_DATA and a padded OWNER@.
        let mut raw = [1u32, 0, 0, 1, 6]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        raw.extend_from_slice(b"OWNER@\0\0");
        let acl = View::parse(&raw, COMBINED, false)?;
        assert_eq!(
            acl.family(false)?,
            [rule(json!({"who":"owner","allow":["read"]}))]
        );
        assert_eq!(acl.bytes(COMBINED, false)?, raw);
        for length in 0..raw.len() {
            assert!(View::parse(&raw[..length], COMBINED, false).is_err());
        }
        let split = [0u32.to_be_bytes().as_slice(), &raw].concat();
        assert!(View::parse(&split, SACL, false).is_err());
        for index in [12, 27] {
            let mut invalid = raw.clone();
            invalid[index] = 128;
            assert!(View::parse(&invalid, COMBINED, false).is_err());
        }
        Ok(())
    }
    #[test]
    fn preserve_audit_interleaving_and_controls() -> Result<()> {
        let audit = rule(json!({"group":"ops@example.org","log":["read"],"on":["failure"]}));
        let allow = rule(json!({"who":"owner","allow":["read","write","append"]}));
        let mut view = View {
            rows: vec![
                compile(&audit, false)?,
                compile(&allow, false)?,
                compile(&audit, false)?,
            ],
            controls: 0,
        };
        let bytes = view.bytes(COMBINED, false)?;
        assert_eq!(View::parse(&bytes, COMBINED, false)?, view);
        replace(
            &mut view.rows,
            false,
            vec![compile(
                &rule(json!({"who":"everyone","deny":["exec"]})),
                false,
            )?],
        )?;
        assert_eq!(view.family(true)?, vec![audit.clone(), audit]);
        assert_eq!(view.rows[1].principal.0, b"EVERYONE@");
        let split = View {
            controls: 7,
            rows: vec![compile(&allow, false)?],
        };
        assert_eq!(View::parse(&split.bytes(DACL, false)?, DACL, false)?, split);
        assert!(View::parse(&bytes[..bytes.len() - 1], COMBINED, false).is_err());
        Ok(())
    }
}
