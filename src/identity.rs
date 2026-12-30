//! Recorded identities and their local meaning. Linux can report a
//! configured overflow ID for an unmapped owner. Do not turn that
//! observation into a portable account assignment.
#![forbid(unsafe_code)]
use crate::{
    Result,
    accounts::SystemAccounts,
    bytes::{Name, RawBytes},
    entry::Entry,
};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, IgnoredAny, SeqAccess, Visitor},
};
use std::{fmt, sync::OnceLock};

/// Text form in lowercase, grouped 8-4-4-4-12.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid(pub u128);
const GROUPS: [usize; 4] = [8, 13, 18, 23];
impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = format!("{:032x}", self.0);
        for at in GROUPS {
            text.insert(at, '-');
        }
        f.write_str(&text)
    }
}
impl Serialize for Uuid {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for Uuid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let valid = text.len() == 36
            && text.bytes().enumerate().all(|(i, b)| {
                if GROUPS.contains(&i) {
                    b == b'-'
                } else {
                    matches!(b, b'0'..=b'9' | b'a'..=b'f')
                }
            });
        if !valid {
            return Err(D::Error::custom("invalid UUID"));
        }
        u128::from_str_radix(&text.replace('-', ""), 16)
            .map(Self)
            .map_err(D::Error::custom)
    }
}
/// A Windows account in its usual form, such as `S-1-5-32-544`. It means
/// nothing on Unix, and its last part must never be taken for a number there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Sid(Box<str>);
impl<'de> Deserialize<'de> for Sid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::new(String::deserialize(d)?).map_err(D::Error::custom)
    }
}
impl Sid {
    pub fn new(text: String) -> Result<Self> {
        // Only one way to write each number, so that equal accounts compare equal.
        let number = |s: &str| s.parse::<u32>().is_ok_and(|n| n.to_string() == s);
        let parts = text.strip_prefix("S-1-").map(|s| s.split('-'));
        // The authority and up to 15 parts below it.
        if !parts.is_some_and(|mut p| (2..=16).contains(&p.clone().count()) && p.all(number)) {
            return Err("invalid SID".into());
        }
        Ok(Self(text.into()))
    }
}
impl Sid {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[cfg(any(windows, test))]
impl Sid {
    /// Read the form that Windows stores: a version, the number of parts, the
    /// authority and the parts. Anything after that is ignored.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let Some((&[1, count, a, b, c, d, e, f], rest)) = bytes.split_first_chunk() else {
            return Err("invalid SID".into());
        };
        let parts = rest.as_chunks().0.get(..count.into()).ok_or("short SID")?;
        let mut text = format!("S-1-{}", u64::from_be_bytes([0, 0, a, b, c, d, e, f]));
        for part in parts {
            text += &format!("-{}", u32::from_le_bytes(*part));
        }
        Self::new(text)
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let numbers = self.0.split('-').skip(2).map(|n| n.parse().unwrap());
        let mut numbers: Vec<u32> = numbers.collect();
        let authority = numbers.remove(0).to_be_bytes();
        let mut out = vec![1, numbers.len() as u8, 0, 0];
        out.extend(authority);
        out.extend(numbers.iter().flat_map(|n| n.to_le_bytes()));
        out
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Identity {
    Id(u32),
    /// A snapshot written by hand may lack the number.
    Named {
        name: Name,
        id: Option<u32>,
    },
    /// A name qualified by its domain.
    Domain(Name),
    /// A Windows account, and its name such as `CORP\alice` if it had one.
    Windows {
        name: Option<Name>,
        sid: Sid,
    },
}
/// Named principals sort by name. The number does not tell them apart.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Key<'a> {
    Id(u32),
    Name(&'a Name),
    Domain(&'a Name),
    Windows(&'a Sid),
}
impl Identity {
    pub fn observed(id: u32, name: Option<RawBytes>) -> Result<Self> {
        Ok(match name {
            Some(name) => Self::Named {
                name: name.try_into()?,
                id: Some(id),
            },
            None => Self::Id(id),
        })
    }
    pub fn domain(name: RawBytes) -> Result<Self> {
        let mut parts = name.as_bytes().split(|&b| b == b'@');
        if parts.next().is_none_or(<[u8]>::is_empty)
            || parts.next().is_none_or(<[u8]>::is_empty)
            || parts.next().is_some()
        {
            return Err("invalid domain principal".into());
        }
        Ok(Self::Domain(name.try_into()?))
    }
    pub fn key(&self) -> Key<'_> {
        match self {
            Self::Id(id) => Key::Id(*id),
            Self::Named { name, .. } => Key::Name(name),
            Self::Domain(name) => Key::Domain(name),
            Self::Windows { sid, .. } => Key::Windows(sid),
        }
    }
    pub fn number(&self) -> Option<u32> {
        match self {
            Self::Id(id) => Some(*id),
            Self::Named { id, .. } => *id,
            _ => None,
        }
    }
    pub fn check(&self, role: Role) -> Result<()> {
        if role == Role::Project {
            return self
                .number()
                .map(drop)
                .ok_or_else(|| "invalid project".into());
        }
        // The all-ones number means "no change" to the kernel.
        if self.number() == Some(u32::MAX) {
            return Err("invalid id".into());
        }
        Ok(())
    }
    /// Access lists never come from a snapshot without numbers.
    pub fn check_principal(&self) -> Result<()> {
        if matches!(self, Self::Named { id: None, .. }) {
            return Err("missing id".into());
        }
        self.check(Role::Owner)
    }
}
/// Written as `["alice",1000]`, `1000`, `["CORP\\alice","S-1-5-..."]`,
/// `"S-1-5-..."` or `"alice@example.org"`.
impl Serialize for Identity {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Id(id) => id.serialize(s),
            Self::Named { name, id: Some(id) } => (name, id).serialize(s),
            Self::Named { name, id: None } => [name].serialize(s),
            Self::Domain(name) => name.serialize(s),
            Self::Windows { name: None, sid } => sid.serialize(s),
            Self::Windows {
                name: Some(name),
                sid,
            } => (name, sid).serialize(s),
        }
    }
}
impl<'de> Deserialize<'de> for Identity {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged, expecting = "the second part must be a number or a SID")]
        enum Number {
            Id(u32),
            Sid(Sid),
        }
        struct Form;
        impl<'de> Visitor<'de> for Form {
            type Value = Identity;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an account such as [\"alice\",1000]")
            }
            fn visit_u64<E: Error>(self, id: u64) -> std::result::Result<Identity, E> {
                id.try_into().map(Identity::Id).map_err(E::custom)
            }
            fn visit_str<E: Error>(self, text: &str) -> std::result::Result<Identity, E> {
                if text.contains('@') {
                    let name = RawBytes::decode(text).map_err(E::custom)?;
                    return Identity::domain(name).map_err(E::custom);
                }
                let sid = Sid::new(text.into()).map_err(E::custom)?;
                Ok(Identity::Windows { name: None, sid })
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut parts: A,
            ) -> std::result::Result<Identity, A::Error> {
                let Some(name) = parts.next_element()? else {
                    return Err(A::Error::invalid_length(0, &self));
                };
                let id = match parts.next_element()? {
                    Some(Number::Sid(sid)) => {
                        let name = Some(name);
                        Identity::Windows { name, sid }
                    }
                    Some(Number::Id(id)) => Identity::Named { name, id: Some(id) },
                    None => Identity::Named { name, id: None },
                };
                match parts.next_element::<IgnoredAny>()? {
                    Some(_) => Err(A::Error::invalid_length(3, &self)),
                    None => Ok(id),
                }
            }
        }
        d.deserialize_any(Form)
    }
}
/// What an identity is recorded for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Owner,
    Group,
    Project,
}
impl Role {
    pub const ALL: [Self; 3] = [Self::Owner, Self::Group, Self::Project];
    pub fn key(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Group => "group",
            Self::Project => "project",
        }
    }
    fn noun(self) -> &'static str {
        match self {
            Self::Owner => "user",
            _ => self.key(),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub enum Class {
    User,
    Group,
}
/// A recorded name that exists nowhere on this system. It matches no live
/// identity. A failed lookup is a different error and never becomes this.
#[derive(Debug, thiserror::Error)]
pub struct Unresolved {
    noun: &'static str,
    name: String,
    id: Option<u32>,
    /// The names listed for the same account, if several of them exist.
    several: Vec<String>,
}
impl fmt::Display for Unresolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no {} {} on this system", self.noun, self.name)?;
        match self.id {
            _ if !self.several.is_empty() => {
                write!(f, ", it could be any of {}", self.several.join(", "))
            }
            Some(id) => write!(f, ", and number {id} belongs to another {}", self.noun),
            None => Ok(()),
        }
    }
}
pub fn resolve(a: &SystemAccounts, role: Role, v: &Identity) -> Result<u32> {
    let (id, _) = lookup(a, role, v)?;
    match role {
        Role::Project => Ok(id),
        Role::Owner => Class::User.check_assignment(id),
        Role::Group => Class::Group.check_assignment(id),
    }
}
/// Describe each identity in the entry that relies on its stored number.
pub fn fallbacks(a: &SystemAccounts, e: &Entry) -> Vec<String> {
    if cfg!(windows) {
        // Numbers from Unix are only kept there, never used.
        return vec![];
    }
    let recorded = Role::ALL
        .into_iter()
        .filter_map(|role| Some((role, e.identity(role).as_ref()?)));
    let grants = e.permissions.iter().flat_map(|policy| {
        let default = policy.default.as_deref();
        let classes = policy.classes.iter().chain(default);
        let grants = classes.flat_map(|c| &c.grants).map(|g| (g.role(), &g.id));
        let rules = policy.access.iter().chain(&policy.audit);
        grants.chain(rules.flat_map(|r| &r.rows).filter_map(|row| {
            use crate::policy::Subject;
            match &row.subject {
                Subject::User(id) => Some((Role::Owner, id)),
                Subject::Group(id) => Some((Role::Group, id)),
                _ => None,
            }
        }))
    });
    let mut found: Vec<_> = recorded
        .chain(grants)
        .filter_map(|(role, v)| match (v, lookup(a, role, v)) {
            (Identity::Named { name, .. }, Ok((id, true))) => Some(format!(
                "{}: no {} on this system, using number {id}",
                role.noun(),
                name.encode()
            )),
            _ => None,
        })
        .collect();
    found.sort();
    found.dedup();
    found
}
// The flag reports a stored number used in place of an absent name.
fn lookup(a: &SystemAccounts, role: Role, v: &Identity) -> Result<(u32, bool)> {
    let (name, id) = match v {
        Identity::Id(id) => return Ok((*id, false)),
        Identity::Named { name, id } => (name, *id),
        _ => return Err(format!("this system has no such {} identity", role.noun()).into()),
    };
    let find = |name: &Name| -> Result<Option<u32>> {
        let name = name.as_bytes();
        Ok(match role {
            Role::Owner => a.user_id_checked(name)?,
            Role::Project => crate::project::Projects::of(a)?.id(name),
            Role::Group => a.group_id_checked(name)?,
        })
    };
    if let Some(id) = find(name)? {
        return Ok((id, false));
    }
    let mut several = vec![];
    if role != Role::Project {
        let mut here = vec![];
        for other in a.aliases.on_unix(role == Role::Group, name) {
            if let Some(id) = find(other)? {
                here.push(id);
                several.push(other.encode());
            }
        }
        here.sort_unstable();
        here.dedup();
        if let [id] = here[..] {
            return Ok((id, false));
        }
    }
    if let Some(id) = id
        && several.is_empty()
    {
        let taken = match role {
            Role::Owner => a.user_name_checked(id)?.is_some(),
            Role::Project => crate::project::Projects::of(a)?.name(id).is_some(),
            Role::Group => a.group_name_checked(id)?.is_some(),
        };
        if !taken {
            return Ok((id, true));
        }
    }
    Err(Unresolved {
        noun: role.noun(),
        name: name.encode(),
        id,
        several,
    }
    .into())
}

/// Every number stands for itself.
const ALL: [(u32, u32); 1] = [(0, u32::MAX)];
struct Mapping {
    ranges: Vec<(u32, u32)>,
    overflow: u32,
}
impl Mapping {
    fn parse(map: &str, overflow: u32) -> Result<Self> {
        let mut ranges = vec![];
        for line in map.lines() {
            let fields = line
                .split_whitespace()
                .map(str::parse::<u32>)
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let &[start, _, len] = fields.as_slice() else {
                return Err("invalid user namespace mapping".into());
            };
            if len == 0 || start.checked_add(len).is_none() {
                return Err("invalid mapped ID range".into());
            }
            ranges.push((start, start + len));
        }
        Ok(Self { ranges, overflow })
    }
    #[cfg(target_os = "linux")]
    fn read(class: Class) -> Result<Self> {
        let kind = match class {
            Class::User => "uid",
            Class::Group => "gid",
        };
        let map = std::fs::read_to_string(format!("/proc/thread-self/{kind}_map"))
            .map_err(|err| format!("/proc/thread-self/{kind}_map: {err}"))?;
        let mut found = Self::parse(&map, u32::MAX)?;
        // Some containers hide it, and it only matters where numbers are mapped.
        if found.ranges != ALL {
            let path = format!("/proc/sys/fs/overflow{kind}");
            let overflow = std::fs::read_to_string(&path);
            let overflow = overflow.map_err(|err| format!("{path}: {err}"))?;
            found.overflow = overflow.trim().parse()?;
        }
        Ok(found)
    }
    #[cfg(not(target_os = "linux"))]
    fn read(_: Class) -> Result<Self> {
        Self::parse("0 0 4294967295", u32::MAX)
    }
    fn mapped(&self, id: u32) -> bool {
        self.ranges
            .iter()
            .any(|&(start, end)| start <= id && id < end)
    }
    fn observable(&self, id: u32) -> bool {
        self.mapped(id) && (id != self.overflow || self.ranges == ALL)
    }
}
impl Class {
    fn mapping(self) -> Result<&'static Mapping> {
        static USERS: OnceLock<Mapping> = OnceLock::new();
        static GROUPS: OnceLock<Mapping> = OnceLock::new();
        let cell = match self {
            Self::User => &USERS,
            Self::Group => &GROUPS,
        };
        if let Some(m) = cell.get() {
            return Ok(m);
        }
        let m = Mapping::read(self)?;
        Ok(cell.get_or_init(|| m))
    }
    pub fn check_observation(self, id: u32) -> Result<()> {
        if !self.mapping()?.observable(id) {
            return Err(format!("ambiguous or unmapped native {} {id}", self.label()).into());
        }
        Ok(())
    }
    pub fn check_assignment(self, id: u32) -> Result<u32> {
        if !self.mapping()?.mapped(id) {
            return Err(format!("unmapped target {} {id}", self.label()).into());
        }
        Ok(id)
    }
    fn label(self) -> &'static str {
        match self {
            Self::User => "UID",
            Self::Group => "GID",
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_accounts_have_one_spelling_and_no_number() {
        let parse = |s: &str| serde_json::from_str::<Identity>(s);
        for text in [r#"["CORP\\alice","S-1-5-21-1-2-3-1001"]"#, r#""S-1-5-18""#] {
            let id = parse(text).unwrap();
            assert_eq!(serde_json::to_string(&id).unwrap(), text);
            assert_eq!(id.number(), None);
        }
        for sid in [
            "S-1-5",
            "S-1-05-18",
            "s-1-5-18",
            "S-1-5-4294967296",
            "S-1-5--1",
        ] {
            assert!(parse(&format!("{sid:?}")).is_err(), "{sid}");
        }
        assert!(parse(r#"["a","S-1-5-18",18]"#).is_err());
        let long = format!("\"S-1-5{}\"", "-1".repeat(16));
        assert!(parse(&long).is_err());
    }
    #[test]
    fn overflow_requires_mapping_evidence() -> Result<()> {
        let full = Mapping::parse("0 0 4294967295", 65534)?;
        assert!(full.observable(65534));
        assert!(!full.mapped(u32::MAX));
        let nested = Mapping::parse("1000 0 1\n50000 10000 20000", 65534)?;
        assert!(nested.observable(1000));
        assert!(!nested.observable(0));
        assert!(!nested.observable(65534));
        assert!(nested.observable(65533));
        assert!(!nested.observable(70000));
        Ok(())
    }
    #[test]
    fn sids_keep_their_parts_in_both_forms() -> Result<()> {
        let users = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];
        let sid = Sid::from_bytes(&users)?;
        assert_eq!(sid.as_str(), "S-1-5-32-545");
        assert_eq!(sid.to_bytes(), users);
        assert!(Sid::from_bytes(&users[..15]).is_err());
        assert!(Sid::from_bytes(&[2, 0, 0, 0, 0, 0, 0, 5]).is_err());
        Ok(())
    }
}
