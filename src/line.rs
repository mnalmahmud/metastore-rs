//! One line of the snapshot for one path. What the snapshot saves but a line does
//! not have, the file does not have either, unless `unknown` names it.
#![forbid(unsafe_code)]
use crate::{
    Result,
    attributes::{Namespace, Space},
    bytes::RawBytes,
    entry::{Entry, Flags, Kind},
    fields::Fields,
    identity::Identity,
    perms::Perms,
    policy::Permissions,
    relpath::RelPath,
    security::{Capabilities, Label},
    time::Time,
    wire::{empty, filled, present, unique},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Line {
    path: RelPath,
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    perms: Option<Perms>,
    /// What new files in a folder get.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    default: Option<Perms>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    windows_perms: Option<Perms>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    owner: Option<Identity>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    group: Option<Identity>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    windows_owner: Option<Identity>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    project: Option<Identity>,
    #[serde(default, with = "flags", skip_serializing_if = "empty")]
    flags: Fields,
    #[serde(
        default,
        deserialize_with = "unique",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    xattrs: BTreeMap<RawBytes, RawBytes>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    caps: Option<Capabilities>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    time: Option<Time>,
    #[serde(default, deserialize_with = "filled", skip_serializing_if = "empty")]
    unknown: Fields,
}
crate::wire::strict!(Line, write);
/// The flags that are set, without the `flags.` that they have among the fields.
mod flags {
    use super::*;
    pub fn serialize<S: Serializer>(on: &Fields, s: S) -> std::result::Result<S::Ok, S::Error> {
        let set = Fields::flags().filter(|(_, flag)| on.contains(*flag));
        s.collect_seq(set.map(|(name, _)| name))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Fields, D::Error> {
        let mut on = Fields::default();
        crate::wire::words(d, |word| {
            let known = Fields::flags().find(|(name, _)| *name == word);
            let Some((_, flag)) = known else {
                let names: Vec<_> = Fields::flags().map(|(name, _)| name).collect();
                let names = names.join(", ");
                return Err(format!("unknown flag {word:?}, use {names}"));
            };
            if on.contains(flag) {
                return Err(format!("{word:?} is there twice"));
            }
            on.set(flag, true);
            Ok(())
        })?;
        if on.is_empty() {
            return Err(D::Error::custom("empty value"));
        }
        Ok(on)
    }
}
impl Line {
    /// The line for this entry in a snapshot that saves these fields.
    pub fn new(e: Entry, fields: Fields) -> Self {
        // An ordinary file on Windows needs no word about it.
        let bare = fields.contains(Fields::PERMS)
            && e.permissions.is_none()
            && e.windows == Some(Permissions::rules(vec![]));
        let mut xattrs = BTreeMap::new();
        for (space, values) in e.xattrs.iter() {
            // Only `restore` has to know that a value is to be removed.
            let values = values.iter().filter_map(|(name, v)| Some((name, v?)));
            let full = |name: &[u8]| RawBytes::from(space.full(name));
            xattrs.extend(values.map(|(name, v)| (full(name.as_bytes()), v.into())));
        }
        for (label, value) in e.security.labels {
            xattrs.extend(value.map(|value| (label.key().into(), value)));
        }
        let zero = |id: &Identity| fields.contains(Fields::PROJECT) && *id == Identity::Id(0);
        let windows = e.windows.filter(|_| !bare);
        let default = e.permissions.as_ref().and_then(|v| v.default.as_deref());
        Self {
            default: default.map(Perms::default),
            perms: e.permissions.as_ref().map(Perms::unix),
            windows_perms: windows.as_ref().map(Perms::windows),
            path: e.path,
            kind: e.kind,
            owner: e.owner,
            group: e.group,
            windows_owner: e.windows_owner,
            project: e.project.filter(|id| !zero(id)),
            flags: e.flags.on(),
            xattrs,
            caps: e.security.capabilities.flatten(),
            time: e.time,
            unknown: e.unknown,
        }
    }
    /// What the line says, and what it says by leaving things out.
    pub fn entry(self, fields: Fields) -> Result<Entry> {
        let known = |field| fields.contains(field) && !self.unknown.contains(field);
        let permissions = match (self.perms, self.default) {
            (Some(perms), default) => Some(perms.read_unix(default)?),
            (None, Some(_)) => return Err("default needs perms".into()),
            (None, None) => None,
        };
        let mut e = Entry {
            permissions,
            windows: self.windows_perms.map(Perms::read_windows).transpose()?,
            windows_owner: self.windows_owner,
            owner: self.owner,
            group: self.group,
            flags: Flags::new(Fields::default(), self.flags),
            project: self.project,
            time: self.time,
            ..Entry::empty(self.path, self.kind)
        };
        let mut spaces: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
        for (full, value) in self.xattrs {
            let label = |label: &Label| label.key().as_bytes() == full.as_bytes();
            if let Some(label) = Label::ALL.into_iter().find(label) {
                e.security.labels.insert(label, Some(value));
            } else if let Some((space, name)) = Space::split(full.as_bytes()) {
                let values = spaces.entry(space).or_default();
                values.insert(name.to_vec(), value.as_bytes().to_vec());
            } else {
                let names = Space::ALL
                    .map(|space| format!("{}.", space.key()))
                    .join(", ");
                let labels = Label::ALL.map(Label::key).join(", ");
                return Err(format!(
                    "unknown attribute {full}, names start with {names} or are {labels}"
                )
                .into());
            }
        }
        for space in Space::ALL {
            let values = spaces.remove(&space);
            if known(space.field()) && space.fits(e.kind) {
                let values = values.unwrap_or_default();
                e.xattrs.insert(space, Namespace::complete(values)?);
            } else if let Some(values) = values {
                e.xattrs.insert(space, Namespace::partial(values)?);
            }
        }
        for label in Label::ALL {
            if known(label.field()) && label.fits(e.kind) && label.optional() && e.kind.regular() {
                e.security.labels.entry(label).or_insert(None);
            }
        }
        e.security.capabilities = match self.caps {
            None if known(Fields::CAPS) && e.kind == Kind::File => Some(None),
            caps => caps.map(Some),
        };
        if e.kind.regular() {
            let flags = fields.and(Fields::flags_of(e.kind));
            if !self.unknown.contains(Fields::FLAGS) {
                e.flags = Flags::new(flags, e.flags.on());
            }
            if known(Fields::PROJECT) {
                e.project = e.project.or(Some(Identity::Id(0)));
            }
            let rules = fields.contains(Fields::PERMS)
                && !self.unknown.contains(Fields::WINDOWS_PERMS)
                && e.permissions.is_none();
            if rules && e.windows.is_none() {
                // An ordinary file on Windows, which only takes the rules above it.
                e.windows = Some(Permissions::rules(vec![]));
            }
        }
        e.unknown = self.unknown;
        // Without `fields` a line only says what it has.
        let all = if fields.is_empty() {
            Fields::ALL
        } else {
            fields
        };
        let wrong = e
            .unknown
            .without(all.readable().and(Fields::ALL.missing(&e)));
        if let Some(name) = wrong.names().next() {
            return Err(format!("{name} cannot be unknown here").into());
        }
        e.validate()?;
        Ok(e)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn read(fields: Fields, extra: &Value) -> Result<Entry> {
        let mut line = json!({"path":"a","type":"file"});
        line.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        // Through text, as a value would hide a repeated key.
        serde_json::from_str::<Line>(&line.to_string())?.entry(fields)
    }
    /// All but `flags` and `windows_perms`, which no header has.
    fn all() -> Fields {
        Fields::ALL.without(Fields::new(&[Fields::FLAGS, Fields::WINDOWS_PERMS]))
    }
    #[test]
    fn a_name_for_project_0_is_kept() -> Result<()> {
        let fields = Fields::PROJECT;
        for (project, kept) in [(json!(["build", 0]), true), (json!(0), false)] {
            let e = read(fields, &json!({"project":project}))?;
            let line = json!(Line::new(e, fields));
            assert_eq!(line.get("project").is_some(), kept, "{line}");
        }
        Ok(())
    }
    #[test]
    fn lines_come_back_as_they_were() -> Result<()> {
        for extra in [
            json!({}),
            json!({"type":"link"}),
            json!({"perms":"rw-r--r--","owner":0,"group":["a%FF",7],"project":u32::MAX}),
            json!({"perms":[{"user":"a@b","allow":"r--"},"rw-r--r--"]}),
            json!({"type":"dir","perms":"rwxr-xr-x","default":[{"user":7,"allow":"r-x"},"rwx------"]}),
            json!({"type":"pipe","perms":[{"limit":"r--"},"rw-r-----"],"xattrs":{"trusted.a":"b"}}),
            json!({"flags":["nodump","sync"],"xattrs":{"com.apple.FinderInfo":"x","security.selinux":"a:b:c:s0","system.a":"","user.a":"%00"}}),
            json!({"xattrs":{"security.ima":"%03%02x","security.SMACK64EXEC":"x"},"caps":{}}),
            json!({"type":"dir","xattrs":{"security.SMACK64TRANSMUTE":"TRUE","mac.biba":"high"}}),
            json!({"type":"link","xattrs":{"security.selinux":"a:b:c:s0"},"time":"1969-12-31T23:59:59.5Z"}),
            json!({"xattrs":{"user.a":"b"},"unknown":["xattrs.user","xattrs.trusted","xattrs.security.ima","caps","project","flags"]}),
            json!({"perms":"rw-r--r--","windows_perms":"inherit"}),
            json!({"unknown":["windows_perms"]}),
            json!({"owner":7,"windows_owner":["CORP\\alice","S-1-5-21-1-2-3-1001"]}),
        ] {
            for fields in [all(), Fields::default()] {
                let e = read(fields, &extra)?;
                let line = json!(Line::new(e.clone(), fields));
                for (key, value) in extra.as_object().unwrap() {
                    assert_eq!(line[key], *value);
                }
                let added = usize::from(extra.get("type").is_none());
                assert_eq!(
                    line.as_object().unwrap().len(),
                    extra.as_object().unwrap().len() + 1 + added
                );
                // Between commands it is kept in another form.
                assert_eq!(
                    serde_json::from_str::<Entry>(&serde_json::to_string(&e)?)?,
                    e
                );
            }
        }
        Ok(())
    }
    #[test]
    fn what_a_line_leaves_out_is_missing_if_the_snapshot_saves_it() -> Result<()> {
        let e = read(all(), &json!({"flags":["sync"]}))?;
        assert_eq!(e.security.capabilities, Some(None));
        assert_eq!(e.security.labels.len(), 3);
        assert!(e.security.labels.values().all(Option::is_none));
        assert!(
            Space::ALL
                .iter()
                .all(|s| e.xattrs.get(*s).is_some_and(Namespace::is_complete))
        );
        assert_eq!(e.flags.iter().filter(|(_, on)| *on).count(), 1);
        assert_eq!(e.flags.known(), Fields::flags_of(Kind::File));
        assert_eq!(e.project, Some(Identity::Id(0)));
        assert_eq!(e.windows, Some(Permissions::rules(vec![])));
        // Every file has these, so nobody looked at them.
        assert!(e.owner.is_none() && e.time.is_none() && e.permissions.is_none());
        let unknown = json!({"unknown":["xattrs.user","caps","flags","windows_perms"]});
        let e = read(all(), &unknown)?;
        assert!(e.xattrs.get(Space::User).is_none() && e.flags.is_empty());
        assert!(e.security.capabilities.is_none() && e.windows.is_none());
        let e = read(Fields::usual(true), &json!({}))?;
        assert!(e.xattrs.get(Space::Trusted).is_none() && e.project.is_none());
        let link = read(all(), &json!({"type":"link"}))?;
        let empty = Entry::empty(link.path.clone(), Kind::Symlink);
        assert_eq!(link, empty);
        Ok(())
    }
    #[test]
    fn mistakes_are_refused() {
        for (wrong, message) in [
            (json!({"type":"disk"}), "disk"),
            (json!({"type":{"file":null}}), "a name"),
            (json!({"mtime":1}), "unknown field"),
            (json!({"perms":null}), "null"),
            (json!({"perms":"0644"}), "rw-r--r--"),
            (
                json!({"type":"link","perms":[{"limit":"rwx"},"rwxrwxrwx"]}),
                "basic permissions",
            ),
            (json!({"perms":"rw-r--r--","default":"rw-r--r--"}), "folder"),
            (json!({"type":"dir","default":"rw-r--r--"}), "needs perms"),
            (
                json!({"type":"dir","perms":"rwxr-xr-x","default":"rwsr-xr-x"}),
                "default is for",
            ),
            (
                json!({"perms":[{"who":"owner","allow":["read"],"inherit":["file"]}]}),
                "folder",
            ),
            (json!({"windows_perms":"rw-r--r--"}), "rules only"),
            (
                json!({"windows_perms":[{"user":7,"allow":["read"]}]}),
                "Windows cannot hold",
            ),
            (
                json!({"windows_perms":[{"who":"everyone","alarm":["read"],"on":["failure"]}]}),
                "Windows cannot hold",
            ),
            (
                json!({"type":"link","windows_perms":"inherit"}),
                "Windows cannot hold",
            ),
            (json!({"windows_owner":["alice",1000]}), "windows_owner"),
            (
                json!({"type":"link","windows_owner":"S-1-5-18"}),
                "windows_owner",
            ),
            (json!({"owner":"S-1-5-18"}), "windows_owner"),
            (json!({"owner":u32::MAX}), "invalid id"),
            (json!({"owner":-1}), "account"),
            (json!({"owner":{"name":"a"}}), "account"),
            (json!({"owner":[""]}), "empty name"),
            (json!({"owner":["%41"]}), "escape"),
            (json!({"owner":["a",1,2]}), "invalid length"),
            (json!({"owner":"a@"}), "domain"),
            (json!({"owner":"a@b"}), "needs a name"),
            (json!({"project":["a"]}), "invalid project"),
            (json!({"type":"link","project":1}), "project"),
            (json!({"flags":["nodmp"]}), "use append"),
            (json!({"flags":{"nodump":true}}), "list of words"),
            (json!({"type":"link","flags":["nodump"]}), "flags"),
            (json!({"time":1}), "string"),
            (json!({"xattrs":{"user":"a"}}), "names start with"),
            (json!({"xattrs":{"user.":"a"}}), "empty name"),
            (json!({"xattrs":{"security.evm":"a"}}), "security.selinux"),
            (
                json!({"type":"pipe","xattrs":{"user.a":"b"}}),
                "such xattrs",
            ),
            (
                json!({"type":"dir","xattrs":{"security.ima":"%03%02x"}}),
                "invalid security.ima",
            ),
            (
                json!({"xattrs":{"security.ima":"%04%04x"}}),
                "invalid security.ima",
            ),
            (
                json!({"type":"dir","xattrs":{"security.SMACK64TRANSMUTE":"FALSE"}}),
                "invalid",
            ),
            (json!({"type":"dir","caps":{}}), "capabilities"),
            (json!({"caps":{"permitted":["klil"]}}), "use audit_control"),
            (
                json!({"caps":{},"unknown":["caps"]}),
                "caps cannot be unknown",
            ),
            (
                json!({"flags":["sync"],"unknown":["flags.sync"]}),
                "flags.sync cannot",
            ),
            (json!({"unknown":["perms"]}), "perms cannot"),
        ] {
            let err = read(all(), &wrong).err().map(|err| err.to_string());
            assert!(
                err.as_ref().is_some_and(|err| err.contains(message)),
                "{wrong}: {err:?}"
            );
        }
        for wrong in [
            r#"{"path":"a","path":"a","type":"file"}"#,
            r#"{"path":"a","type":"file","xattrs":{"user.a":"1","user.\u0061":"1"}}"#,
            r#"["a","file"]"#,
        ] {
            assert!(serde_json::from_str::<Line>(wrong).is_err(), "{wrong}");
        }
        assert!(read(Fields::usual(true), &json!({"unknown":["project"]})).is_err());
    }
}
