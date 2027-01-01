//! Linux namespace observation and reconciliation. A successful list alone
//! does not prove the visibility of trusted keys.
pub use crate::batch::Batch;
use crate::{
    Result,
    attributes::{Attributes, Namespace, Space},
    batch::{AttributeChange, Store},
    change::Change,
    entry::Kind,
    fields::Fields,
    inspection::Notice,
    native::{remove_attribute, set_attribute},
    snapshot::Entries,
};
use rustix::{fs, io::Errno};
use std::{collections::BTreeMap, fs::File, io};

const SPACES: [Space; 2] = [Space::Trusted, Space::User];
fn reserved(suffix: &[u8]) -> bool {
    suffix.starts_with(b"overlay.")
}
/// Whether a recorded attribute that this inspection missed stays recorded.
pub fn preserve(_: Space, suffix: &[u8], limited: bool) -> bool {
    limited || reserved(suffix)
}
fn read(f: &File, key: &[u8]) -> rustix::io::Result<Option<Vec<u8>>> {
    match crate::native::get_attribute(f, key) {
        Ok(value) => Ok(Some(value)),
        Err(Errno::NODATA) => Ok(None),
        Err(err) => Err(err),
    }
}
type Values = BTreeMap<Vec<u8>, Vec<u8>>;
#[derive(Default)]
struct NamespaceValues {
    values: Values,
    inaccessible: bool,
    /// The filesystem has no such attributes, although it can list others.
    unsupported: bool,
}
type AttributesBySpace = BTreeMap<Space, NamespaceValues>;
enum Listing {
    Listed(AttributesBySpace),
    Unavailable,
    Denied,
    TooLarge,
}
fn observe(f: &File, spaces: &[Space]) -> Result<Listing> {
    let list = match crate::native::list_attributes(f) {
        Ok(list) => list,
        Err(Errno::NOTSUP) => return Ok(Listing::Unavailable),
        Err(Errno::ACCESS | Errno::PERM) => return Ok(Listing::Denied),
        Err(Errno::TOOBIG | Errno::RANGE) => return Ok(Listing::TooLarge),
        Err(e) => return Err(e.into()),
    };
    let mut obs = AttributesBySpace::default();
    for full in list.split(|&b| b == 0) {
        let Some((space, key)) = Space::split(full) else {
            continue;
        };
        if !spaces.contains(&space) || reserved(key) {
            continue;
        }
        let values = obs.entry(space).or_default();
        crate::signals::Interrupts::check()?;
        match read(f, full) {
            Ok(Some(value)) => {
                values.values.insert(key.to_vec(), value);
            }
            Ok(None) => return Err("attribute disappeared during inspection".into()),
            Err(Errno::ACCESS | Errno::PERM) => values.inaccessible = true,
            Err(err) => return Err(err.into()),
        }
    }
    for &space in spaces {
        if !obs.contains_key(&space) && read(f, &space.full(b"metastore")) == Err(Errno::NOTSUP) {
            obs.entry(space).or_default().unsupported = true;
        }
    }
    Ok(Listing::Listed(obs))
}
// Probe only keys from compatible history. Unconfirmed keys are merged
// back by retain(). No observations means the old coverage stays intact.
fn known_keys(
    old: &Attributes,
    trusted_visible: bool,
    mut probe: impl FnMut(&[u8]) -> rustix::io::Result<Option<Vec<u8>>>,
) -> Result<Attributes> {
    let mut out = Attributes::default();
    for space in SPACES {
        let mut confirmed = BTreeMap::new();
        for (name, _) in old.get(space).into_iter().flat_map(Namespace::iter) {
            crate::signals::Interrupts::check()?;
            let suffix = name.as_bytes();
            if reserved(suffix) {
                continue;
            }
            let value = match probe(&space.full(suffix)) {
                Ok(Some(data)) => Some(data.into()),
                Ok(None) if space == Space::User || trusted_visible => None,
                Ok(None)
                | Err(Errno::ACCESS | Errno::PERM | Errno::NOTSUP | Errno::NAMETOOLONG) => {
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            confirmed.insert(name.clone(), value);
        }
        if !confirmed.is_empty() {
            out.insert(space, Namespace::known(confirmed));
        }
    }
    Ok(out)
}
pub fn capture(
    f: &File,
    path: &std::path::Path,
    history: &Entries,
    kind: Kind,
    spaces: &[Space],
    unknown: &mut Fields,
    notices: &mut Vec<Notice>,
) -> Result<Attributes> {
    let visible = crate::security::trusted_visible();
    let all = Fields::new(&SPACES.map(Space::field));
    match observe(f, spaces)? {
        Listing::Listed(obs) => captured_namespaces(obs, visible, unknown, notices),
        Listing::Unavailable => Ok(Attributes::default()),
        Listing::Denied => {
            notices.push(Notice::ListingDenied);
            unknown.set(all, true);
            Ok(Attributes::default())
        }
        Listing::TooLarge => {
            notices.push(Notice::ListingLimit);
            unknown.set(all, true);
            if history.kind(path) != Some(kind) {
                return Ok(Attributes::default());
            }
            let prior = history.load(path)?.xattrs;
            let known = known_keys(&prior, visible, |key| read(f, key))?;
            for (space, _) in known.iter().filter(|(space, _)| spaces.contains(space)) {
                if prior.get(space).is_some_and(Namespace::is_complete) {
                    notices.push(Notice::Downgrade(space.key()));
                }
            }
            Ok(known)
        }
    }
}
fn captured_namespaces(
    mut obs: AttributesBySpace,
    trusted_visible: bool,
    unknown: &mut Fields,
    notices: &mut Vec<Notice>,
) -> Result<Attributes> {
    let mut out = Attributes::default();
    for space in SPACES {
        let found = obs.remove(&space).unwrap_or_default();
        if found.unsupported {
            continue;
        }
        let visible = space == Space::User || trusted_visible;
        if visible && !found.inaccessible {
            out.insert(space, Namespace::complete(found.values)?);
            continue;
        }
        unknown.set(space.field(), true);
        if found.inaccessible || !found.values.is_empty() {
            notices.push(Notice::Incomplete(space.key()));
        }
        if !found.values.is_empty() {
            out.insert(space, Namespace::partial(found.values)?);
        }
    }
    Ok(out)
}
/// Every change with the full name of its attribute.
pub fn changes(batch: &Batch) -> impl Iterator<Item = (String, &AttributeChange)> {
    batch
        .changes()
        .map(|c| (crate::snapshot::encode(&c.key), c))
}
pub fn supported(space: Space) -> bool {
    SPACES.contains(&space)
}
/// Plan every namespace on its own, so one that is hidden or unsupported
/// leaves the others in place.
pub fn plan(f: &File, x: &Attributes) -> Vec<Result<Vec<Change>>> {
    [Space::User, Space::Trusted]
        .into_iter()
        .filter_map(|space| Some(plan_namespace(f, space, x.get(space)?)))
        .collect()
}
fn plan_namespace(f: &File, ns: Space, values: &Namespace) -> Result<Vec<Change>> {
    let unsupported = || crate::report::Unsupported(format!("{} attributes", ns.key()));
    let visible = ns == Space::User || crate::security::trusted_visible();
    let hidden = || Err("trusted attributes are visible only to root".into());
    let names = || {
        let names = values.iter().map(|(name, after)| (name.as_bytes(), after));
        names.filter(|(name, _)| !reserved(name))
    };
    let mut live = Values::new();
    if values.is_complete() {
        if !visible {
            return hidden();
        }
        let mut obs = match observe(f, &[ns])? {
            Listing::Listed(obs) => obs,
            Listing::Unavailable if values.is_empty() => return Ok(vec![]),
            Listing::Unavailable => return Err(unsupported().into()),
            Listing::Denied => return Err(Errno::ACCESS.into()),
            Listing::TooLarge => return Err("the attribute list is incomplete".into()),
        };
        let namespace = obs.remove(&ns).unwrap_or_default();
        if namespace.unsupported {
            return if values.is_empty() {
                Ok(vec![])
            } else {
                Err(unsupported().into())
            };
        }
        if namespace.inaccessible {
            return Err(Errno::ACCESS.into());
        }
        live = namespace.values;
    } else {
        for (name, after) in names() {
            match read(f, &ns.full(name)) {
                Ok(Some(value)) => drop(live.insert(name.to_vec(), value)),
                Ok(None) if !visible => return hidden(),
                Ok(None) => (),
                Err(Errno::NOTSUP) if after.is_none() && visible => (),
                Err(Errno::NOTSUP) => return Err(unsupported().into()),
                Err(err) => return Err(err.into()),
            }
        }
    }
    let batch = Batch::between(live, values, |name| {
        (!reserved(name)).then(|| ns.full(name))
    });
    Ok(Vec::from_iter(batch.map(Change::Attr)))
}
impl Store for File {
    fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        Ok(read(self, key)?)
    }
    fn put(&self, key: &[u8], value: Option<&[u8]>, exists: bool) -> io::Result<()> {
        Ok(match value {
            Some(v) => set_attribute(
                self,
                key,
                v,
                if exists {
                    fs::XattrFlags::REPLACE
                } else {
                    fs::XattrFlags::CREATE
                },
            ),
            None => remove_attribute(self, key),
        }?)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    type Row<'a> = (Space, bool, &'a [(&'a str, Option<&'a str>)]);
    fn attrs(rows: &[Row]) -> Attributes {
        let mut out = Attributes::default();
        for (space, complete, values) in rows {
            let given = values.iter().map(|(name, value)| {
                let name = crate::bytes::RawBytes::from(*name).try_into().unwrap();
                (name, value.map(Into::into))
            });
            let namespace = if *complete {
                let bytes = |text: &str| text.as_bytes().to_vec();
                let values = values
                    .iter()
                    .map(|(name, v)| (bytes(name), bytes(v.unwrap())));
                Namespace::complete(values.collect()).unwrap()
            } else {
                Namespace::known(given.collect())
            };
            out.insert(*space, namespace);
        }
        out
    }
    use Space::{Trusted, User};
    #[test]
    fn denied_reads_do_not_invalidate_an_independent_namespace() -> Result<()> {
        let old = attrs(&[
            (
                Trusted,
                true,
                &[("hidden", Some("keep")), ("seen", Some("old"))],
            ),
            (User, true, &[("removed", Some("old"))]),
        ]);
        for some_visible in [false, true] {
            let mut obs = AttributesBySpace::default();
            let hidden = obs.entry(Trusted).or_default();
            hidden.inaccessible = true;
            if some_visible {
                hidden.values.insert(b"seen".to_vec(), b"new".to_vec());
            }
            let (mut notices, mut unknown) = (Vec::new(), Fields::default());
            let mut current = captured_namespaces(obs, true, &mut unknown, &mut notices)?;
            assert_eq!(unknown, Fields::TRUSTED);
            current.retain(&old);
            assert_matches!(notices.as_slice(), [Notice::Incomplete("trusted")]);
            let seen = if some_visible { "new" } else { "old" };
            let trusted = [("hidden", Some("keep")), ("seen", Some(seen))];
            let expected = attrs(&[(Trusted, !some_visible, &trusted), (User, true, &[])]);
            assert_eq!(current, expected);
        }
        Ok(())
    }
    #[test]
    fn enumeration_limit_preserves_ambiguous_absence() -> Result<()> {
        let private = (Trusted, true, &[("private", Some("yes"))][..]);
        let old = [
            ("a", Some("unchanged")),
            ("b", Some("gone")),
            ("c", Some("old")),
            ("overlay.skip", Some("old")),
        ];
        let previous = attrs(&[private, (User, true, &old)]);
        let mut known = known_keys(&previous, false, |key| match key {
            b"user.a" => Err(Errno::ACCESS),
            b"user.b" | b"trusted.private" => Ok(None),
            b"user.c" => Ok(Some(vec![])),
            _ => panic!("unexpected key"),
        })?;
        known.retain(&previous);
        let now = [
            ("a", Some("unchanged")),
            ("b", None),
            ("c", Some("")),
            ("overlay.skip", Some("old")),
        ];
        assert_eq!(known, attrs(&[private, (User, false, &now)]));
        Ok(())
    }
    #[test]
    fn enumeration_limit_without_evidence_preserves_coverage() -> Result<()> {
        let old = attrs(&[(Trusted, true, &[("x", Some("keep"))]), (User, true, &[])]);
        let mut known = known_keys(&old, false, |_| Ok(None))?;
        assert!(known.iter().next().is_none());
        known.retain(&old);
        assert_eq!(known, old);
        assert!(known_keys(&old, true, |_| Err(Errno::IO)).is_err());
        Ok(())
    }
    #[test]
    fn reserved_names_stay_recorded_in_a_complete_listing() {
        let hidden = ("overlay.hidden", Some("keep"));
        let old = attrs(&[(User, true, &[("remove", Some("old")), hidden])]);
        let mut current = attrs(&[(User, true, &[])]);
        current.retain(&old);
        assert_eq!(current, attrs(&[(User, true, &[hidden])]));
    }
}
