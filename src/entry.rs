//! One recorded object. A missing value means that nobody observed it or
//! that the snapshot does not save it.
#![forbid(unsafe_code)]
use crate::{
    Result,
    attributes::Attributes,
    fields::Fields,
    identity::{Identity, Role},
    permissions::Permissions,
    relpath::RelPath,
    security::Security,
    time::Time,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// What a path is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "lowercase")]
#[non_exhaustive]
pub enum Kind {
    /// An ordinary file.
    File,
    /// A folder.
    Dir,
    /// A symbolic link.
    #[serde(rename = "link")]
    Symlink,
    /// A named pipe.
    #[serde(rename = "pipe")]
    Fifo,
    /// A socket.
    Socket,
    /// A block device.
    Block,
    /// A character device.
    Char,
}
crate::wire::strict!(Kind, write);
/// The part of a Unix mode that holds the file type.
pub const FORMAT: u32 = 0o170000;
impl Kind {
    pub(crate) fn from_mode(mode: u32) -> Result<Self> {
        Ok(match mode & FORMAT {
            0o100000 => Self::File,
            0o040000 => Self::Dir,
            0o120000 => Self::Symlink,
            0o010000 => Self::Fifo,
            0o140000 => Self::Socket,
            0o060000 => Self::Block,
            0o020000 => Self::Char,
            _ => return Err("unknown file type".into()),
        })
    }
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::File => "a file",
            Self::Dir => "a folder",
            Self::Symlink => "a symbolic link",
            Self::Fifo => "a named pipe",
            Self::Socket => "a socket",
            Self::Block => "a block device",
            Self::Char => "a character device",
        }
    }
    /// Files and directories hold metadata beyond a mode and an owner.
    pub(crate) fn regular(self) -> bool {
        matches!(self, Self::File | Self::Dir)
    }
    /// Whether this system can reach the access list and attributes of such an
    /// object. Only Linux can without opening a pipe or a device.
    pub(crate) fn detailed(self) -> bool {
        self.regular() || cfg!(target_os = "linux") && self != Self::Symlink
    }
    /// Whether it can have a POSIX access list here.
    pub(crate) fn lists(self) -> bool {
        self.detailed() && !crate::simplify::MODE_ONLY
    }
}
/// Every observed flag, including the clear ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Flags {
    known: Fields,
    on: Fields,
}
impl Flags {
    /// These flags, of which only some are set.
    pub fn new(known: Fields, on: Fields) -> Self {
        Self {
            known: known.or(on),
            on,
        }
    }
    pub fn iter(self) -> impl Iterator<Item = (&'static str, bool)> {
        let known = Fields::flags().filter(move |(_, flag)| self.known.contains(*flag));
        known.map(move |(name, flag)| (name, self.on.contains(flag)))
    }
    pub fn insert(&mut self, name: &'static str, on: bool) {
        let flag = Fields::flag(name);
        self.known.set(flag, true);
        self.on.set(flag, on);
    }
    pub fn is_empty(self) -> bool {
        self.known.is_empty()
    }
    pub fn known(self) -> Fields {
        self.known
    }
    pub fn on(self) -> Fields {
        self.on
    }
    pub fn retain(&mut self, mut keep: impl FnMut(&'static str, bool) -> bool) {
        for (name, on) in self.iter() {
            if !keep(name, on) {
                self.known.set(Fields::flag(name), false);
                self.on.set(Fields::flag(name), false);
            }
        }
    }
    /// Keep recorded flags that this system cannot observe.
    pub fn fill(&mut self, previous: Self) {
        self.on = self.on.or(previous.on.without(self.known));
        self.known = self.known.or(previous.known);
    }
    pub fn merge(&mut self, other: Self) -> Result<()> {
        let both = self.known.and(other.known);
        if self.on.and(both) != other.on.and(both) {
            return Err("incompatible flags assignments".into());
        }
        self.fill(other);
        Ok(())
    }
}

/// The fields of a snapshot line spelled out, see `line`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub path: RelPath,
    pub kind: Kind,
    /// Those of Unix.
    pub permissions: Option<Permissions>,
    /// The access rules of Windows, if the ones above do not say the same.
    pub windows: Option<Permissions>,
    pub windows_owner: Option<Identity>,
    pub owner: Option<Identity>,
    pub group: Option<Identity>,
    pub xattrs: Attributes,
    pub flags: Flags,
    pub project: Option<Identity>,
    pub security: Security,
    pub time: Option<Time>,
    /// What this system or an earlier one could not read.
    pub unknown: Fields,
}
impl Entry {
    pub fn new(path: &Path, kind: Kind) -> Result<Self> {
        let path = RelPath::strict(path.as_os_str().as_encoded_bytes().to_vec())?;
        Ok(Self::empty(path, kind))
    }
    pub fn empty(path: RelPath, kind: Kind) -> Self {
        Self {
            path,
            kind,
            permissions: None,
            windows: None,
            windows_owner: None,
            owner: None,
            group: None,
            xattrs: Attributes::default(),
            flags: Flags::default(),
            project: None,
            security: Security::default(),
            time: None,
            unknown: Fields::default(),
        }
    }
    /// The permissions for this kind of system, and those for the other one.
    pub fn sides(&self) -> (&Option<Permissions>, &Option<Permissions>) {
        if cfg!(windows) {
            (&self.windows, &self.permissions)
        } else {
            (&self.permissions, &self.windows)
        }
    }
    pub fn sides_mut(&mut self) -> (&mut Option<Permissions>, &mut Option<Permissions>) {
        if cfg!(windows) {
            (&mut self.windows, &mut self.permissions)
        } else {
            (&mut self.permissions, &mut self.windows)
        }
    }
    /// Whether applying this entry depends on the account database.
    pub fn names_accounts(&self) -> bool {
        let Self {
            owner,
            group,
            project,
            ..
        } = self;
        [owner, group, project].into_iter().any(Option::is_some)
            || cfg!(windows) && self.windows_owner.is_some()
            || self.sides().0.as_ref().is_some_and(|p| {
                p.default.is_some()
                    || p.access.is_some()
                    || p.audit.is_some()
                    || p.classes.as_ref().is_some_and(|c| !c.grants.is_empty())
            })
    }
    pub fn identity(&self, role: Role) -> &Option<Identity> {
        match role {
            Role::Owner => &self.owner,
            Role::Group => &self.group,
            Role::Project => &self.project,
        }
    }
    pub fn identity_mut(&mut self, role: Role) -> &mut Option<Identity> {
        match role {
            Role::Owner => &mut self.owner,
            Role::Group => &mut self.group,
            Role::Project => &mut self.project,
        }
    }
    /// Rules that join a value with the file type.
    pub fn validate(&self) -> Result<()> {
        for role in Role::ALL {
            if let Some(id) = self.identity(role) {
                id.check(role)?;
                if matches!(id, Identity::Windows { .. }) {
                    return Err("an owner on Windows belongs into windows_owner".into());
                }
                if matches!(id, Identity::Domain(_)) {
                    return Err("an owner or a group needs a name such as [\"alice\",1000]".into());
                }
            }
        }
        if self.project.is_some() && !self.kind.regular() {
            return Err("only files and folders have a project".into());
        }
        if let Some(policy) = &self.permissions {
            policy.validate(self.kind)?;
        }
        if let Some(policy) = &self.windows {
            if !self.kind.regular() || !policy.by_sid() {
                return Err("windows_perms has a rule that Windows cannot hold".into());
            }
            policy.validate(self.kind)?;
        }
        if let Some(owner) = &self.windows_owner
            && !(self.kind.regular() && matches!(owner, Identity::Windows { .. }))
        {
            return Err("windows_owner needs an account of Windows, such as \"S-1-5-18\"".into());
        }
        let mut spaces = self.xattrs.iter();
        if spaces.any(|(space, values)| !values.is_empty() && !space.fits(self.kind)) {
            return Err(format!("{} cannot have such xattrs", self.kind.words()).into());
        }
        if !self.flags.is_empty() && !self.kind.regular() {
            return Err("only files and folders have flags".into());
        }
        self.security.validate(self.kind)
    }
}
