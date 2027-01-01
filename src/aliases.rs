//! Accounts with another name on another system.
#![forbid(unsafe_code)]
use crate::{bytes::Name, identity::Role};
use serde::{Deserialize, Deserializer, Serialize, de::Error};
use std::collections::HashSet;

/// All names of one account. Those of Windows have the form `CORP\alice`.
type Names = Vec<Vec<Name>>;
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", default, deny_unknown_fields)]
pub struct Aliases {
    #[serde(deserialize_with = "names", skip_serializing_if = "Vec::is_empty")]
    users: Names,
    #[serde(deserialize_with = "names", skip_serializing_if = "Vec::is_empty")]
    groups: Names,
}
crate::wire::strict!(Aliases, write);
fn windows(name: &Name) -> bool {
    name.as_bytes().contains(&b'\\')
}
fn same(a: &Name, b: &Name) -> bool {
    a == b || windows(a) && a.as_bytes().eq_ignore_ascii_case(b.as_bytes())
}
fn names<'de, D: Deserializer<'de>>(d: D) -> Result<Names, D::Error> {
    let lists = Names::deserialize(d)?;
    if lists.is_empty() || lists.iter().any(|names| names.len() < 2) {
        return Err(D::Error::custom("aliases need at least two names"));
    }
    let mut seen = HashSet::new();
    for name in lists.iter().flatten() {
        let mut key = name.as_bytes().to_vec();
        if windows(name) {
            key.make_ascii_lowercase();
        }
        if !seen.insert(key) {
            let name = name.encode();
            return Err(D::Error::custom(format_args!(
                "{name} comes twice in aliases"
            )));
        }
    }
    Ok(lists)
}
impl Aliases {
    fn names(&self, role: Role) -> &[Vec<Name>] {
        match role {
            Role::Owner => &self.users,
            Role::Group => &self.groups,
            Role::Project => &[],
        }
    }
    fn others(&self, role: Role, name: &Name) -> impl Iterator<Item = &Name> {
        let names = self
            .names(role)
            .iter()
            .find(|names| names.iter().any(|n| same(n, name)));
        names.into_iter().flatten().filter(move |n| !same(n, name))
    }
    /// All lists, written as in the snapshot.
    pub fn lists(&self, role: Role) -> Vec<Vec<String>> {
        let encode = |names: &Vec<Name>| names.iter().map(|n| n.encode()).collect();
        self.names(role).iter().map(encode).collect()
    }
    /// What else this account is called on Unix.
    pub fn on_unix(&self, role: Role, name: &Name) -> impl Iterator<Item = &Name> {
        self.others(role, name).filter(|name| !windows(name))
    }
    #[cfg(any(windows, test))]
    pub fn on_windows(&self, role: Role, name: &Name) -> impl Iterator<Item = &Name> {
        self.others(role, name).filter(|name| windows(name))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::RawBytes;
    #[test]
    fn names_of_one_account_are_found_from_each_side() -> crate::Result<()> {
        let text =
            r#"{"users":[["www","http","CORP\\Web"]],"groups":[["web","BUILTIN\\IIS_IUSRS"]]}"#;
        let aliases: Aliases = serde_json::from_str(text)?;
        assert_eq!(serde_json::to_string(&aliases)?, text);
        let name = |text: &str| Name::try_from(RawBytes::from(text)).unwrap();
        let unix = |role, text| Vec::from_iter(aliases.on_unix(role, &name(text)).cloned());
        let windows = |role, text| Vec::from_iter(aliases.on_windows(role, &name(text)).cloned());
        assert_eq!(unix(Role::Owner, "corp\\WEB"), [name("www"), name("http")]);
        assert_eq!(unix(Role::Owner, "www"), [name("http")]);
        assert_eq!(windows(Role::Owner, "http"), [name("CORP\\Web")]);
        assert_eq!(windows(Role::Group, "web"), [name("BUILTIN\\IIS_IUSRS")]);
        for (role, text) in [
            (Role::Group, "corp\\web"),
            (Role::Group, "www"),
            (Role::Owner, "WWW"),
        ] {
            assert!(unix(role, text).is_empty(), "{text}");
        }
        for wrong in [
            r#"{"users":[["a"]]}"#,
            r#"{"users":[["a","A\\b","a\\B"]]}"#,
            r#"{"users":[["a","b"],["c","a"]]}"#,
            r#"{"users":[["a",""]]}"#,
            r#"{"people":[["a","b"]]}"#,
        ] {
            assert!(serde_json::from_str::<Aliases>(wrong).is_err(), "{wrong}");
        }
        Ok(())
    }
}
