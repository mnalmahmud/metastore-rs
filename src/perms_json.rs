//! Permissions as a snapshot has them: `"rwxr-x---"`, or a list that ends with
//! that. A list is read from the top, and the first line that covers somebody
//! decides.
#![forbid(unsafe_code)]
use crate::{
    Result,
    identity::{Identity, Uuid},
    permissions::{
        Action, Classes, Controls, Events, Grant, Inherit, Operations, Permissions, Rule, Rules,
        Special, Subject,
    },
    wire::{empty, filled, present},
};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer},
};
use std::fmt;

/// The last line of `windows_perms` if the folder above adds its own rules.
const INHERIT: &str = "inherit";
const BITS: [(&str, u32); 3] = [("setuid", 0o4000), ("setgid", 0o2000), ("sticky", 0o1000)];
const LETTERS: &[u8; 9] = b"rwxrwxrwx";

/// A mode the way `ls` shows it.
pub fn letters(mode: u32) -> String {
    let mut text: Vec<_> = (0..9)
        .map(|n| {
            if mode >> (8 - n) & 1 != 0 {
                LETTERS[n]
            } else {
                b'-'
            }
        })
        .collect();
    for (at, (bit, special)) in [
        (2, (0o4000, b's')),
        (5, (0o2000, b's')),
        (8, (0o1000, b't')),
    ] {
        if mode & bit != 0 {
            let runs = text[at] == b'x';
            text[at] = if runs {
                special
            } else {
                special.to_ascii_uppercase()
            };
        }
    }
    text.into_iter().map(char::from).collect()
}
/// The mode that these letters stand for.
pub fn mode(text: &str) -> Option<u32> {
    let mut mode = 0;
    let bytes: &[u8; 9] = text.as_bytes().try_into().ok()?;
    for (n, &c) in bytes.iter().enumerate() {
        let (special, letter) = match n {
            2 => (0o4000, b's'),
            5 => (0o2000, b's'),
            8 => (0o1000, b't'),
            _ => (0, LETTERS[n]),
        };
        let bit = 1 << (8 - n);
        mode |= match c {
            b'-' => 0,
            _ if c == LETTERS[n] => bit,
            _ if special != 0 && c == letter => bit | special,
            _ if special != 0 && c == letter.to_ascii_uppercase() => special,
            _ => return None,
        };
    }
    Some(mode)
}
/// What one account may do, as three letters.
#[derive(Clone, Copy)]
struct Rights(u32);
impl Serialize for Rights {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&letters(self.0)[6..])
    }
}
impl Rights {
    fn read<E: Error>(text: &str) -> std::result::Result<Self, E> {
        // Nobody but a whole class has the other letters.
        let known = mode(&format!("------{text}")).filter(|bits| *bits < 8);
        known
            .map(Self)
            .ok_or_else(|| E::custom(format_args!("write {text:?} like r-x")))
    }
}
impl<'de> Deserialize<'de> for Rights {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::read(&String::deserialize(d)?)
    }
}
/// What a rule is about. All of it has a word of its own.
#[derive(Clone, Copy)]
struct Doing(Operations);
impl Serialize for Doing {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if self.0 == Operations::ALL {
            return ["all"].serialize(s);
        }
        self.0.serialize(s)
    }
}
impl Doing {
    fn read<E: Error>(words: Vec<String>) -> std::result::Result<Self, E> {
        if words == ["all"] {
            return Ok(Self(Operations::ALL));
        }
        let words = serde::de::value::SeqDeserializer::new(words.into_iter());
        Operations::deserialize(words).map(Self)
    }
}
impl<'de> Deserialize<'de> for Doing {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::read(Vec::deserialize(d)?)
    }
}
#[derive(Clone, Copy, Serialize)]
#[serde(untagged)]
enum Allow {
    Rights(Rights),
    Doing(Doing),
}
impl<'de> Deserialize<'de> for Allow {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Form;
        impl<'de> Visitor<'de> for Form {
            type Value = Allow;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("rights such as \"r-x\" or [\"read\"]")
            }
            fn visit_str<E: Error>(self, text: &str) -> std::result::Result<Allow, E> {
                Rights::read(text).map(Allow::Rights)
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Allow, A::Error> {
                let mut words = vec![];
                while let Some(word) = seq.next_element()? {
                    words.push(word);
                }
                Doing::read(words).map(Allow::Doing)
            }
        }
        d.deserialize_any(Form)
    }
}
/// One line of a list that is about an account.
#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Row {
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    who: Option<String>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    user: Option<Identity>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    group: Option<Identity>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    allow: Option<Allow>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    deny: Option<Doing>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    log: Option<Doing>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    alarm: Option<Doing>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    on: Option<Events>,
    #[serde(deserialize_with = "filled", skip_serializing_if = "empty")]
    inherit: Inherit,
    #[serde(deserialize_with = "filled", skip_serializing_if = "empty")]
    inherited: bool,
    /// The most that any account named here and the group can have.
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    limit: Option<Rights>,
}
impl Row {
    fn subject(&mut self) -> Result<Subject> {
        let subject = match (self.who.take(), self.user.take(), self.group.take()) {
            (Some(who), None, None) => {
                let special = Special::ALL.into_iter().find(|(name, _)| *name == who);
                match special {
                    Some((_, special)) => Subject::Special(special),
                    None => Subject::Uuid(uuid(&who)?),
                }
            }
            (None, Some(id), None) => Subject::User(id),
            (None, None, Some(id)) => Subject::Group(id),
            _ => return Err("each entry needs one of who, user and group".into()),
        };
        if let Subject::User(id) | Subject::Group(id) = &subject {
            id.check_principal()?;
        }
        Ok(subject)
    }
    fn rule(mut self) -> Result<Rule> {
        let subject = self.subject()?;
        let (action, Doing(operations)) = match (self.allow, self.deny, self.log, self.alarm) {
            (Some(Allow::Doing(ops)), None, None, None) => (Action::Allow, ops),
            (None, Some(ops), None, None) => (Action::Deny, ops),
            (None, None, Some(ops), None) => (Action::Audit, ops),
            (None, None, None, Some(ops)) => (Action::Alarm, ops),
            _ => return Err("each entry needs one of allow, deny, log and alarm".into()),
        };
        // A rule for neither does nothing, but Windows has such rules.
        if self.on.is_some() != action.event() {
            return Err("only log and alarm need \"on\", with success or failure".into());
        }
        let mut target = Inherit::FILE;
        target.set(Inherit::DIR, true);
        if !self.inherit.is_empty() && !self.inherit.intersects(target) {
            return Err("inherit needs file or dir".into());
        }
        Ok(Rule {
            subject,
            action,
            operations,
            on: self.on.unwrap_or_default(),
            inherit: self.inherit,
            inherited: self.inherited,
        })
    }
    /// Whether nothing is left of it.
    fn done(&self) -> bool {
        let Self {
            who: None,
            user: None,
            group: None,
            allow: None,
            deny: None,
            log: None,
            alarm: None,
            on: None,
            inherit,
            inherited: false,
            limit: None,
        } = self
        else {
            return false;
        };
        inherit.is_empty()
    }
    fn grant(mut self, Rights(allow): Rights) -> Result<Grant> {
        let (group, id) = match self.subject()? {
            Subject::User(id) => (false, id),
            Subject::Group(id) => (true, id),
            _ => return Err("rights such as r-x are for a user or group".into()),
        };
        self.allow = None;
        if !self.done() {
            return Err("rights such as r-x go with nothing else".into());
        }
        Ok(Grant { group, id, allow })
    }
}
fn uuid(text: &str) -> Result<Uuid> {
    let known = Uuid::deserialize(serde::de::value::StrDeserializer::<serde_json::Error>::new(
        text,
    ));
    known.map_err(|_| {
        let names = Special::ALL.map(|(name, _)| name).join(", ");
        format!("unknown {text:?}, use {names} or a UUID of macOS").into()
    })
}
impl From<&Rule> for Row {
    fn from(rule: &Rule) -> Self {
        let mut row = Self {
            on: rule.action.event().then_some(rule.on),
            inherit: rule.inherit,
            inherited: rule.inherited,
            ..Self::default()
        };
        match &rule.subject {
            Subject::Special(who) => {
                let known = Special::ALL.into_iter().find(|(_, special)| special == who);
                row.who = known.map(|(name, _)| name.into());
            }
            Subject::Uuid(id) => row.who = Some(id.to_string()),
            Subject::User(id) => row.user = Some(id.clone()),
            Subject::Group(id) => row.group = Some(id.clone()),
        }
        let doing = Some(Doing(rule.operations));
        match rule.action {
            Action::Allow => row.allow = doing.map(Allow::Doing),
            Action::Deny => row.deny = doing,
            Action::Audit => row.log = doing,
            Action::Alarm => row.alarm = doing,
        }
        row
    }
}
#[derive(Serialize)]
#[serde(untagged)]
enum Item {
    Word(String),
    Row(Box<Row>),
}
impl<'de> Deserialize<'de> for Item {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Form;
        impl<'de> Visitor<'de> for Form {
            type Value = Item;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a word or an object")
            }
            fn visit_str<E: Error>(self, text: &str) -> std::result::Result<Item, E> {
                Ok(Item::Word(text.into()))
            }
            fn visit_map<M: MapAccess<'de>>(self, map: M) -> std::result::Result<Item, M::Error> {
                Row::deserialize(MapAccessDeserializer::new(map)).map(|row| Item::Row(row.into()))
            }
        }
        d.deserialize_any(Form)
    }
}
/// `perms`, `default` or `windows_perms` of one line.
pub struct PermsJson(Vec<Item>);
impl Serialize for PermsJson {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match &self.0[..] {
            [Item::Word(word)] if last(word) => word.serialize(s),
            items => items.serialize(s),
        }
    }
}
/// Whether this word ends a list, and stands alone without any rules.
fn last(word: &str) -> bool {
    word == INHERIT || mode(word).is_some()
}
impl<'de> Deserialize<'de> for PermsJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Form;
        impl<'de> Visitor<'de> for Form {
            type Value = PermsJson;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("\"rw-r--r--\" or a list that ends with it")
            }
            fn visit_str<E: Error>(self, text: &str) -> std::result::Result<PermsJson, E> {
                if !last(text) {
                    return Err(E::custom(format_args!("write {text:?} like rw-r--r--")));
                }
                Ok(PermsJson(vec![Item::Word(text.into())]))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<PermsJson, A::Error> {
                let mut items = vec![];
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(PermsJson(items))
            }
        }
        d.deserialize_any(Form)
    }
}
/// Rules and the words about all of them, for access and for the log.
#[derive(Default)]
struct Family {
    rules: Rules,
    present: bool,
}
impl PermsJson {
    /// What the system for Unix has, without what new files get.
    pub fn unix(v: &Permissions) -> Self {
        let mut items = vec![];
        v.controls(&mut items);
        if v.classes.is_none() {
            let bits = BITS.into_iter().filter(|(_, bit)| v.special & bit != 0);
            items.extend(bits.map(|(name, _)| Item::Word(name.into())));
        }
        v.rows(&mut items);
        if let Some(classes) = &v.classes {
            add_classes(classes, v.special, &mut items);
        }
        Self(items)
    }
    pub fn default(classes: &Classes) -> Self {
        let mut items = vec![];
        add_classes(classes, 0, &mut items);
        Self(items)
    }
    pub fn windows(v: &Permissions) -> Self {
        let closed = v.access.as_ref().is_some_and(|r| !r.controls.is_empty());
        let mut items = vec![];
        Permissions {
            access: None,
            ..v.clone()
        }
        .controls(&mut items);
        v.rows(&mut items);
        if !closed {
            items.push(Item::Word(INHERIT.into()));
        }
        Self(items)
    }
    fn read(self, windows: bool) -> Result<Permissions> {
        let mut items = self.0;
        let end = items.pop_if(|item| matches!(item, Item::Word(word) if last(word)));
        let mut access = Family::default();
        let mut log = Family::default();
        let (mut special, mut mask, mut grants) = (0, None, vec![]);
        for item in items {
            let mut row = match item {
                Item::Row(row) => row,
                Item::Word(word) if last(&word) => {
                    return Err(format!("{word:?} must come last").into());
                }
                Item::Word(word) => {
                    let (family, name) = match word.strip_prefix("log_") {
                        Some(name) => (&mut log, name),
                        None => (&mut access, &*word),
                    };
                    if let Some((_, bit)) = BITS.into_iter().find(|(known, _)| *known == word) {
                        if special & bit != 0 {
                            return Err(format!("{word:?} is there twice").into());
                        }
                        special |= bit;
                    } else if let Some(control) = Controls::named(name) {
                        if family.rules.controls.contains(control) {
                            return Err(format!("{word:?} is there twice").into());
                        }
                        family.rules.controls.set(control, true);
                        family.present = true;
                    } else {
                        return Err(format!(
                            "unknown word {word:?}, basic permissions look like rw-r--r--"
                        )
                        .into());
                    }
                    continue;
                }
            };
            if let Some(Rights(limit)) = row.limit.take() {
                if mask.replace(limit).is_some() || !row.done() {
                    return Err("there is one limit, in an entry of its own".into());
                }
            } else if let Some(Allow::Rights(rights)) = row.allow {
                grants.push(row.grant(rights)?);
            } else {
                let rule = row.rule()?;
                let family = if rule.action.event() {
                    &mut log
                } else {
                    &mut access
                };
                family.rules.rows.push(rule);
                family.present = true;
            }
        }
        let basic = match &end {
            Some(Item::Word(word)) => mode(word),
            _ => None,
        };
        if windows {
            if basic.is_some()
                || special != 0
                || mask.is_some()
                || !grants.is_empty()
                || !access.rules.controls.is_empty()
            {
                return Err("windows_perms has rules only, and \"inherit\" at the end".into());
            }
            access.present = true;
            access.rules.controls.set(Controls::CLOSED, end.is_none());
        } else if end.is_some() && basic.is_none() {
            return Err("\"inherit\" is only for windows_perms".into());
        }
        let classes = match basic {
            Some(_) if special != 0 => {
                return Err(
                    "write setuid, setgid and sticky in the last part, such as rwsr-xr-x".into(),
                );
            }
            Some(mode) => {
                special = mode & 0o7000;
                let base = mode & 0o777;
                let all = grants
                    .iter()
                    .fold(base >> 3 & 7, |all, g: &Grant| all | g.allow);
                let mask = mask.or((!grants.is_empty()).then_some(all));
                Some(Classes { base, mask, grants }.sorted()?)
            }
            None if mask.is_some() || !grants.is_empty() => {
                return Err("basic permissions such as rw-r--r-- must come last".into());
            }
            None => {
                access.present = true;
                None
            }
        };
        let rules = |family: Family| family.present.then_some(family.rules);
        Ok(Permissions {
            classes,
            special,
            default: None,
            access: rules(access),
            audit: rules(log),
        })
    }
    pub fn read_unix(self, default: Option<Self>) -> Result<Permissions> {
        let mut policy = self.read(false)?;
        if let Some(default) = default {
            let new = default.read(false)?;
            if new.special != 0 || new.ordered() || policy.classes.is_none() {
                return Err(
                    "default is for basic permissions and accounts with rights such as r-x".into(),
                );
            }
            policy.default = new.classes.map(Box::new);
        }
        let rules = policy.access.iter().chain(&policy.audit);
        let rows = rules.flat_map(|rules| &rules.rows);
        let rows = rows.filter_map(|row| match &row.subject {
            Subject::User(id) | Subject::Group(id) => Some(id),
            _ => None,
        });
        let lists = policy.classes.iter().chain(policy.default.as_deref());
        let mut accounts = rows.chain(lists.flat_map(|c| c.grants.iter().map(|g| &g.id)));
        if accounts.any(|id| matches!(id, Identity::Windows { .. })) {
            return Err("accounts of Windows belong in windows_perms".into());
        }
        Ok(policy)
    }
    pub fn read_windows(self) -> Result<Permissions> {
        self.read(true)
    }
}
fn add_classes(v: &Classes, special: u32, items: &mut Vec<Item>) {
    for grant in &v.grants {
        let (user, group) = if grant.group {
            (None, Some(grant.id.clone()))
        } else {
            (Some(grant.id.clone()), None)
        };
        let row = Row {
            user,
            group,
            allow: Some(Allow::Rights(Rights(grant.allow))),
            ..Row::default()
        };
        items.push(Item::Row(row.into()));
    }
    // It normally hides nothing.
    let all = v
        .grants
        .iter()
        .fold(v.base >> 3 & 7, |all, g| all | g.allow);
    if v.mask
        .is_some_and(|mask| v.grants.is_empty() || mask != all)
    {
        let limit = v.mask.map(Rights);
        let row = Row {
            limit,
            ..Row::default()
        };
        items.push(Item::Row(row.into()));
    }
    items.push(Item::Word(letters(v.base | special)));
}
impl Permissions {
    fn controls(&self, items: &mut Vec<Item>) {
        for (rules, prefix) in [(&self.access, ""), (&self.audit, "log_")] {
            let controls = rules.as_ref().map_or_default(|rules| rules.controls);
            let words = controls
                .names()
                .map(|name| Item::Word(format!("{prefix}{name}")));
            items.extend(words);
        }
    }
    fn rows(&self, items: &mut Vec<Item>) {
        let rules = self.access.iter().chain(&self.audit);
        let rows = rules.flat_map(|rules| &rules.rows).map(Row::from);
        items.extend(rows.map(|row| Item::Row(row.into())));
    }
}
/// Permissions as tests write them.
#[cfg(test)]
pub mod sample {
    use super::*;
    use serde_json::{Value, json};
    pub fn unix(perms: Value) -> Permissions {
        let perms: PermsJson = serde_json::from_value(perms).unwrap();
        perms.read_unix(None).unwrap()
    }
    pub fn folder(perms: Value, default: Value) -> Permissions {
        let read = |v| serde_json::from_value::<PermsJson>(v).unwrap();
        read(perms).read_unix(Some(read(default))).unwrap()
    }
    pub fn windows(perms: Value) -> Permissions {
        let perms: PermsJson = serde_json::from_value(perms).unwrap();
        perms.read_windows().unwrap()
    }
    pub fn rule(row: Value) -> Rule {
        let policy = unix(json!([row]));
        let rules = [policy.audit, policy.access].into_iter().flatten();
        rules.flat_map(|rules| rules.rows).next().unwrap()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn modes_look_like_in_ls() {
        for (bits, text) in [
            (0o644, "rw-r--r--"),
            (0o4755, "rwsr-xr-x"),
            (0o7000, "--S--S--T"),
            (0o7777, "rwsrwsrwt"),
            (0, "---------"),
        ] {
            assert_eq!(letters(bits), text);
            assert_eq!(mode(text), Some(bits));
        }
        assert!((0..0o10000).all(|bits| mode(&letters(bits)) == Some(bits)));
        for text in [
            "",
            "0644",
            "rw-r--r-",
            "rwtr--r--",
            "wrxr--r--",
            "rw-r--r--x",
        ] {
            assert_eq!(mode(text), None, "{text}");
        }
    }
    #[test]
    fn a_rule_that_logs_nothing_is_read_again() {
        for (row, valid) in [
            (json!({"who":"everyone","log":["read"],"on":[]}), true),
            (json!({"who":"everyone","log":["read"]}), false),
            (json!({"who":"everyone","allow":["read"],"on":[]}), false),
        ] {
            let list = PermsJson::deserialize(json!([row]))
                .unwrap()
                .read_unix(None);
            assert_eq!(list.is_ok(), valid, "{row}");
            if let Ok(list) = list {
                assert_eq!(json!(PermsJson::unix(&list)), json!([row]));
            }
        }
    }
    #[test]
    fn accounts_of_windows_are_refused_among_those_of_unix() {
        let id = "S-1-5-21-1-2-3-1001";
        for row in [
            json!({"user":id,"allow":"r--"}),
            json!({"group":id,"allow":["read"]}),
            json!({"user":id,"log":["read"],"on":["failure"]}),
        ] {
            let list = json!([row, "rwxr-x---"]);
            let perms = |v: &serde_json::Value| PermsJson::deserialize(v).unwrap();
            assert!(perms(&list).read_unix(None).is_err(), "{row}");
            assert!(
                perms(&json!("rwxr-x---"))
                    .read_unix(Some(perms(&list)))
                    .is_err()
            );
        }
    }
    #[test]
    fn lists_have_one_spelling() -> Result<()> {
        for unix in [
            json!("rw-r--r--"),
            json!([{"user":["bob",1005],"allow":"rwx"},{"group":7,"allow":"r-x"},"rwxr-x---"]),
            json!([{"user":7,"allow":"rwx"},{"limit":"r--"},"rwxr-x---"]),
            // Without this the rights of the group would be its own.
            json!([{"limit":"r-x"},"rwxr-x---"]),
            json!([]),
            json!([{"who":"owner","allow":["all"]}]),
            json!(["closed","auto","log_defaulted","setgid","sticky",
                {"who":"owner","allow":["read","write"],"inherit":["file","only"]},
                {"group":"ops@example.org","deny":["exec"],"inherited":true},
                {"who":"everyone","log":["delete"],"on":["success","failure"]},
                {"who":"INTERACTIVE@","alarm":["read"],"on":["failure"]}]),
            json!(["closed",{"who":"12345678-1234-4123-8123-123456789abc","deny":["delete"]},"rwxr-x---"]),
        ] {
            let perms: PermsJson = serde_json::from_value(unix.clone())?;
            assert_eq!(json!(PermsJson::unix(&perms.read_unix(None)?)), unix);
        }
        for windows in [
            json!("inherit"),
            json!([]),
            json!([{"user":["CORP\\bob","S-1-5-21-1-2-3-1002"],"deny":["write"]},"inherit"]),
            json!(["log_closed",{"who":"everyone","allow":["read"]},{"who":"everyone","log":["read"],"on":["failure"]}]),
        ] {
            let perms: PermsJson = serde_json::from_value(windows.clone())?;
            assert_eq!(json!(PermsJson::windows(&perms.read_windows()?)), windows);
        }
        // People may write more than needed and in another order.
        let long =
            json!([{"group":7,"allow":"r-x"},{"limit":"rwx"},{"user":1,"allow":"rwx"},"rwxr-x---"]);
        let short = json!([{"user":1,"allow":"rwx"},{"group":7,"allow":"r-x"},"rwxr-x---"]);
        assert_eq!(json!(PermsJson::unix(&sample::unix(long))), short);
        Ok(())
    }
    #[test]
    fn mistakes_are_explained() {
        let read = |v: &serde_json::Value| -> Result<Permissions> {
            serde_json::from_value::<PermsJson>(v.clone())?.read_unix(None)
        };
        for (wrong, message) in [
            (json!("0644"), "write \"0644\" like rw-r--r--"),
            (json!(["rw-r--r--", "rw-r--r--"]), "must come last"),
            (json!(["closd", "rw-r--r--"]), "unknown word \"closd\""),
            (json!(["setuid", "rw-r--r--"]), "rwsr-xr-x"),
            (json!("inherit"), "only for windows_perms"),
            (json!([{"user":7,"allow":"r--"}]), "must come last"),
            (
                json!([{"user":7,"allow":"r"},"rw-r--r--"]),
                "write \"r\" like r-x",
            ),
            (json!([{"user":7,"allow":"r-t"},"rw-r--r--"]), "like r-x"),
            (
                json!([{"user":7,"allow":"r--","inherit":["file"]},"rw-r--r--"]),
                "nothing else",
            ),
            (
                json!([{"user":7,"allow":"r--"},{"user":7,"allow":"rw-"},"rw-r--r--"]),
                "two entries",
            ),
            (
                json!([{"user":["a"],"allow":"r--"},"rw-r--r--"]),
                "missing id",
            ),
            (
                json!([{"who":"owner","allow":"r--"},"rw-r--r--"]),
                "user or group",
            ),
            (
                json!([{"who":"nobody","allow":["read"]}]),
                "use owner, group, everyone",
            ),
            (
                json!([{"who":"owner","user":7,"allow":["read"]}]),
                "one of who",
            ),
            (json!([{"who":"owner"}]), "one of allow"),
            (json!([{"who":"owner","allow":["reed"]}]), "use read, write"),
            (json!([{"who":"owner","allow":["all","read"]}]), "\"all\""),
            (
                json!([{"who":"owner","allow":["read"],"deny":["read"]}]),
                "one of allow",
            ),
            (
                json!([{"who":"owner","allow":["read"],"on":["success"]}]),
                "only log",
            ),
            (json!([{"who":"owner","log":["read"]}]), "only log"),
            (
                json!([{"who":"owner","allow":["read"],"inherit":["only"]}]),
                "file or dir",
            ),
            (
                json!([{"who":"owner","allow":["read"],"inherited":false}]),
                "empty value",
            ),
            (json!([{"limit":"r--","user":7},"rw-r--r--"]), "of its own"),
            (
                json!([{"limit":"r--"},{"limit":"r--"},"rw-r--r--"]),
                "one limit",
            ),
            (json!([{"limit":null},"rw-r--r--"]), "null"),
        ] {
            let err = read(&wrong).unwrap_err().to_string();
            assert!(err.contains(message), "{wrong}: {err}");
        }
        for wrong in [
            json!("rw-r--r--"),
            json!(["closed"]),
            json!(["setuid"]),
            json!([{"limit":"r--"}]),
        ] {
            let perms: PermsJson = serde_json::from_value(wrong.clone()).unwrap();
            assert!(perms.read_windows().is_err(), "{wrong}");
        }
    }
}
