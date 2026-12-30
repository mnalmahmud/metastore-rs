//! Recorded extended attributes by namespace. A complete namespace names
//! every attribute, so an unlisted one is meant to be absent. A partial one
//! covers only the names it lists.
#![forbid(unsafe_code)]
use crate::{
    Result,
    bytes::{Name, RawBytes},
    entry::Kind,
    fields::Fields,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Space {
    /// The few names that macOS gives a meaning of its own.
    Apple,
    /// Those of FreeBSD that only root can change.
    System,
    Trusted,
    User,
}
impl Space {
    pub const ALL: [Self; 4] = [Self::Apple, Self::System, Self::Trusted, Self::User];
    /// How all names in it start.
    pub fn key(self) -> &'static str {
        match self {
            Self::Apple => "com.apple",
            Self::System => "system",
            Self::Trusted => "trusted",
            Self::User => "user",
        }
    }
    pub fn field(self) -> Fields {
        match self {
            Self::Apple => Fields::APPLE,
            Self::System => Fields::SYSTEM,
            Self::Trusted => Fields::TRUSTED,
            Self::User => Fields::USER,
        }
    }
    /// Whether such an object can have any.
    pub fn fits(self, kind: Kind) -> bool {
        kind.regular() || self == Self::Trusted && kind != Kind::Symlink
    }
    /// The name in the snapshot. That of macOS already is a full one.
    pub fn full(self, name: &[u8]) -> Vec<u8> {
        match self {
            Self::Apple => name.to_vec(),
            _ => [self.key().as_bytes(), b".", name].concat(),
        }
    }
    /// The namespace of a full name and the name in it.
    pub fn split(full: &[u8]) -> Option<(Self, &[u8])> {
        Self::ALL.into_iter().find_map(|space| {
            let name = full.strip_prefix(space.key().as_bytes())?;
            let name = name.strip_prefix(b".")?;
            Some((space, if space == Self::Apple { full } else { name }))
        })
    }
}
type Values = BTreeMap<Name, Option<RawBytes>>;
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Namespace {
    complete: bool,
    /// An absent value removes the attribute, which only a partial
    /// namespace has to spell out.
    values: Values,
}
impl Namespace {
    pub fn complete(values: BTreeMap<Vec<u8>, Vec<u8>>) -> Result<Self> {
        let mut namespace = Self::partial(values)?;
        namespace.complete = true;
        Ok(namespace)
    }
    pub fn partial(values: BTreeMap<Vec<u8>, Vec<u8>>) -> Result<Self> {
        Ok(Self {
            complete: false,
            values: values
                .into_iter()
                .map(|(k, v)| Ok((RawBytes::from(k).try_into()?, Some(v.into()))))
                .collect::<Result<_>>()?,
        })
    }
    #[cfg(target_os = "linux")]
    pub fn known(values: Values) -> Self {
        Self {
            complete: false,
            values,
        }
    }
    pub fn is_complete(&self) -> bool {
        self.complete
    }
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Name, Option<&[u8]>)> {
        self.values
            .iter()
            .map(|(k, v)| (k, v.as_ref().map(RawBytes::as_bytes)))
    }
    fn merge(left: Option<&Self>, right: Option<&Self>) -> Result<Self> {
        let limited = |side: Option<&Self>| side.is_none_or(|n| !n.complete);
        let sides = [left, right];
        let complete = !sides.into_iter().all(limited);
        let mut values = Values::new();
        for (name, value) in sides.into_iter().flatten().flat_map(|n| &n.values) {
            for side in sides {
                match side.and_then(|n| n.values.get(name)) {
                    Some(other) if value != other => {
                        return Err("conflicting attribute values".into());
                    }
                    None if !limited(side) && value.is_some() => {
                        return Err("implicit attribute removal conflicts with assignment".into());
                    }
                    _ => (),
                }
            }
            if value.is_some() || !complete {
                values.insert(name.clone(), value.clone());
            }
        }
        Ok(Self { complete, values })
    }
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Attributes(BTreeMap<Space, Namespace>);
impl Attributes {
    pub fn iter(&self) -> impl Iterator<Item = (Space, &Namespace)> {
        self.0.iter().map(|(space, n)| (*space, n))
    }
    pub fn get(&self, space: Space) -> Option<&Namespace> {
        self.0.get(&space)
    }
    pub fn insert(&mut self, space: Space, namespace: Namespace) {
        self.0.insert(space, namespace);
    }
    pub fn keep(&mut self, mut wanted: impl FnMut(Space, &Namespace) -> bool) {
        self.0.retain(|space, values| wanted(*space, values));
    }
    /// Keep recorded values that this inspection could not see.
    pub fn retain(&mut self, previous: &Self) {
        for (space, old) in previous.iter() {
            let Some(current) = self.0.get_mut(&space) else {
                self.0.insert(space, old.clone());
                continue;
            };
            let limited = !current.complete;
            for (name, value) in &old.values {
                if crate::xattrs::preserve(space, name.as_bytes(), limited)
                    && !current.values.contains_key(name)
                {
                    current.values.insert(name.clone(), value.clone());
                    current.complete &= value.is_some();
                }
            }
        }
    }
    pub fn merge(&self, other: &Self) -> Result<Self> {
        let mut out = Self::default();
        for space in self.0.keys().chain(other.0.keys()) {
            if !out.0.contains_key(space) {
                let merged = Namespace::merge(self.get(*space), other.get(*space))?;
                out.insert(*space, merged);
            }
        }
        Ok(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    type Row<'a> = (Space, bool, &'a [(&'a str, Option<&'a str>)]);
    fn attrs(rows: &[Row]) -> Attributes {
        let mut out = Attributes::default();
        for (space, complete, values) in rows {
            let value = |(name, value): &(&str, Option<&str>)| {
                let name = RawBytes::from(*name).try_into().unwrap();
                (name, value.map(RawBytes::from))
            };
            let values = values.iter().map(value).collect();
            let complete = *complete;
            out.insert(*space, Namespace { complete, values });
        }
        out
    }
    use Space::{Trusted, User};
    #[test]
    fn namespace_coverage_is_independent_and_commutative() -> Result<()> {
        let a = attrs(&[
            (User, true, &[("x", Some("1"))]),
            (Trusted, false, &[("a", Some("2"))]),
        ]);
        let b = attrs(&[
            (User, false, &[("y", None)]),
            (Trusted, false, &[("b", None)]),
        ]);
        let both = [("a", Some("2")), ("b", None)];
        let expected = attrs(&[(User, true, &[("x", Some("1"))]), (Trusted, false, &both)]);
        assert_eq!(a.merge(&b)?, expected);
        assert_eq!(b.merge(&a)?, expected);
        for other in [(User, false, &[("y", Some("2"))][..]), (Trusted, true, &[])] {
            assert!(a.merge(&attrs(&[other])).is_err());
        }
        Ok(())
    }
    #[test]
    fn partial_visibility_preserves_unseen_keys() {
        let old = attrs(&[
            (
                User,
                true,
                &[("seen", Some("old")), ("unseen", Some("retain"))],
            ),
            (Trusted, true, &[("remove", Some("old"))]),
        ]);
        let mut current = attrs(&[
            (User, false, &[("seen", Some("new"))]),
            (Trusted, true, &[]),
        ]);
        current.retain(&old);
        let both = [("seen", Some("new")), ("unseen", Some("retain"))];
        assert_eq!(
            current,
            attrs(&[(User, false, &both), (Trusted, true, &[])])
        );
        let mut unseen = Attributes::default();
        unseen.retain(&old);
        assert_eq!(unseen, old);
    }
    #[test]
    fn full_names_tell_the_namespace() {
        for (full, space, name) in [
            ("user.a.b", Space::User, "a.b"),
            ("system.x", Space::System, "x"),
            ("com.apple.FinderInfo", Space::Apple, "com.apple.FinderInfo"),
        ] {
            assert_eq!(
                Space::split(full.as_bytes()),
                Some((space, name.as_bytes()))
            );
            assert_eq!(space.full(name.as_bytes()), full.as_bytes());
        }
        for full in ["user", "users.a", "security.x", "com.example.x"] {
            assert_eq!(Space::split(full.as_bytes()), None, "{full}");
        }
    }
}
