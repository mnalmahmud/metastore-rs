//! What a snapshot saves, as listed in its first line.
#![forbid(unsafe_code)]
use crate::{
    attributes::{Namespace, Space},
    entry::{Entry, Flags, Kind},
    identity::Role,
    security::Label,
    wire,
};

wire::names!(
    /// The same words name what could not be read of one file.
    Fields {
        PERMS = "perms",
        // Never usual: only on a line that has some are such rules managed.
        LOG = "log",
        OWNER = "owner",
        GROUP = "group",
        USER = "xattrs.user",
        TRUSTED = "xattrs.trusted",
        SYSTEM = "xattrs.system",
        APPLE = "xattrs.com.apple",
        SELINUX = "xattrs.security.selinux",
        SMACK = "xattrs.security.SMACK64",
        SMACK_EXEC = "xattrs.security.SMACK64EXEC",
        SMACK_MMAP = "xattrs.security.SMACK64MMAP",
        SMACK_TRANSMUTE = "xattrs.security.SMACK64TRANSMUTE",
        IMA = "xattrs.security.ima",
        BIBA = "xattrs.mac.biba",
        LOMAC = "xattrs.mac.lomac",
        MLS = "xattrs.mac.mls",
        CAPS = "caps",
        PROJECT = "project",
        // Not usual, as an old time on a changed file misleads make and rsync.
        TIME = "time",
        // Nor this, as only administrators can give files to somebody else.
        WINDOWS_OWNER = "windows_owner",
        // The next two only say what could not be read.
        WINDOWS_PERMS = "windows_perms",
        FLAGS = "flags",
        APPEND = "flags.append",
        ARCHIVE = "flags.archive",
        ARCHIVED = "flags.archived",
        CASEFOLD = "flags.casefold",
        COMPRESS = "flags.compress",
        DAX = "flags.dax",
        DIRSYNC = "flags.dirsync",
        HIDDEN = "flags.hidden",
        IMMUTABLE = "flags.immutable",
        JOURNAL_DATA = "flags.journal_data",
        NOATIME = "flags.noatime",
        NOCOMPRESS = "flags.nocompress",
        NOCOW = "flags.nocow",
        NODELETE = "flags.nodelete",
        NODUMP = "flags.nodump",
        NOINDEX = "flags.noindex",
        OPAQUE = "flags.opaque",
        PROJECT_INHERIT = "flags.project_inherit",
        READONLY = "flags.readonly",
        SYNC = "flags.sync",
        SYSTEM_FILE = "flags.system",
        TOPDIR = "flags.topdir",
        USER_APPEND = "flags.user_append",
        USER_IMMUTABLE = "flags.user_immutable",
        USER_NODELETE = "flags.user_nodelete",
    }
);
/// The flags of a line, without the `flags.` that they have among the fields.
pub mod flags {
    use super::*;
    use serde::{Deserializer, Serializer, de::Error};
    fn names() -> impl Iterator<Item = wire::Bit> + Clone {
        Fields::flags().map(|(name, flag)| (name, flag.0))
    }
    pub fn serialize<S: Serializer>(on: &Fields, s: S) -> Result<S::Ok, S::Error> {
        wire::write_names(s, on.0, names())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fields, D::Error> {
        match wire::read_names(d, names())? {
            0 => Err(D::Error::custom("empty value")),
            bits => Ok(Fields(bits)),
        }
    }
}
impl Fields {
    pub fn new(fields: &[Self]) -> Self {
        fields.iter().fold(Self::default(), |all, f| all.or(*f))
    }
    /// Every flag by its own name.
    pub fn flags() -> impl Iterator<Item = (&'static str, Self)> + Clone {
        let names = Self::NAMES.iter();
        names.filter_map(|(name, bit)| Some((name.strip_prefix("flags.")?, Self(*bit))))
    }
    pub fn all_flags() -> Self {
        // Asked several times for each file.
        static ALL: std::sync::LazyLock<Fields> = std::sync::LazyLock::new(|| {
            Fields::flags().fold(Fields::default(), |all, (_, flag)| all.or(flag))
        });
        *ALL
    }
    /// The flags that this kind can have. Some are only for folders.
    pub fn flags_of(kind: Kind) -> Self {
        const FOLDERS: [Fields; 5] = [
            Fields::CASEFOLD,
            Fields::DIRSYNC,
            Fields::OPAQUE,
            Fields::PROJECT_INHERIT,
            Fields::TOPDIR,
        ];
        let mut out = Self::all_flags();
        out.set(Self::new(&FOLDERS), kind == Kind::Dir);
        out
    }
    /// What the first save always lists, whatever it finds.
    pub fn usual(git: bool) -> Self {
        let mut out = Self::new(&[Self::PERMS, Self::USER, Self::CAPS]);
        out.set(Self::new(&[Self::OWNER, Self::GROUP]), !git);
        out
    }
    /// What the first save looks for.
    pub fn wanted(git: bool) -> Self {
        if git {
            return Self::usual(true);
        }
        let mut out = Self::ALL.without(Self::new(&[
            Self::TIME,
            Self::WINDOWS_OWNER,
            Self::WINDOWS_PERMS,
            Self::FLAGS,
        ]));
        // Windows sets it at each write.
        out.set(Self::ARCHIVE, !cfg!(windows));
        // Btrfs sets it when a file does not get smaller.
        out.set(Self::NOCOMPRESS, false);
        out
    }
    /// What the first save lists because of this file: flags that it can have,
    /// and other things that it has.
    pub fn found(e: &Entry) -> Self {
        let mut out = Self::default();
        out.set(e.flags.known(), true);
        for (space, values) in e.xattrs.iter() {
            out.set(space.field(), !values.is_empty());
        }
        for (label, value) in &e.security.labels {
            out.set(label.field(), value.is_some());
        }
        let number = e.project.as_ref().and_then(|id| id.number());
        out.set(Self::PROJECT, number.is_some_and(|n| n != 0));
        let mut policies = e.permissions.iter().chain(&e.windows);
        out.set(Self::LOG, policies.any(|v| v.logs()));
        out
    }
    /// Those of which this entry should know something but does not.
    pub fn missing(self, e: &Entry) -> Self {
        let mut out = Self::default();
        for space in Space::ALL {
            let known = e.xattrs.get(space).is_some_and(Namespace::is_complete);
            out.set(space.field(), space.fits(e.kind) && !known);
        }
        for label in Label::ALL {
            let known = e.security.labels.contains_key(&label);
            out.set(label.field(), label.fits(e.kind) && !known);
        }
        let caps = e.kind == Kind::File && e.security.capabilities.is_none();
        out.set(Self::CAPS, caps);
        if e.kind.regular() {
            out.set(Self::PROJECT, e.project.is_none());
            out.set(Self::WINDOWS_PERMS, e.windows.is_none());
            // Another system or filesystem may know some of them.
            let unknown = self.and(Self::flags_of(e.kind)).without(e.flags.known());
            out.set(Self::FLAGS, !unknown.is_empty());
        }
        out.and(self.readable())
    }
    /// Until the first save, a line only says what it has. From then on, leaving
    /// something out means that there is none, so name what nobody looked at.
    pub fn mark_gaps(self, e: &mut Entry) {
        let mut gaps = self.missing(e);
        // Without rules for Windows, those of Unix are converted.
        if e.permissions.is_some() {
            gaps.set(Self::WINDOWS_PERMS, false);
        }
        // The first save looks for the flags of every system.
        if !e.flags.known().is_empty() {
            gaps.set(Self::FLAGS, false);
        }
        e.unknown = e.unknown.or(gaps);
    }
    /// What `unknown` can name if a snapshot saves these.
    pub fn readable(self) -> Self {
        let mut out = self.without(Self::all_flags());
        out.set(
            Self::new(&[
                Self::PERMS,
                Self::LOG,
                Self::OWNER,
                Self::GROUP,
                Self::TIME,
                Self::WINDOWS_OWNER,
            ]),
            false,
        );
        out.set(Self::WINDOWS_PERMS, self.contains(Self::PERMS));
        out.set(Self::FLAGS, self.intersects(Self::all_flags()));
        out
    }
    pub fn flag(name: &str) -> Self {
        Self::named(&format!("flags.{name}")).expect("every flag is a field")
    }
    /// Whether to record this identity of a file with the given mode. A
    /// privileged file is unsafe without the identity it runs as.
    pub fn records(self, role: Role, file: bool, mode: u32) -> bool {
        let (field, bit) = match role {
            Role::Owner => (Self::OWNER, 0o4000),
            Role::Group => (Self::GROUP, 0o2000),
            Role::Project => return self.contains(Self::PROJECT),
        };
        self.contains(field) || file && self.contains(Self::PERMS) && mode & bit != 0
    }
    /// Drop everything else. Return whether the entry lost a value.
    pub fn trim(self, e: &mut Entry) -> bool {
        fn drop<T>(value: &mut Option<T>, keep: bool) -> bool {
            !keep && value.take().is_some()
        }
        let special = e.permissions.as_ref().map_or(0, |policy| policy.special);
        let file = e.kind == Kind::File;
        let mut lost = drop(&mut e.owner, self.records(Role::Owner, file, special));
        lost |= drop(&mut e.group, self.records(Role::Group, file, special));
        for policy in [&mut e.permissions, &mut e.windows] {
            lost |= drop(policy, self.contains(Self::PERMS));
            if let Some(policy) = policy {
                lost |= drop(&mut policy.audit, self.contains(Self::LOG));
            }
        }
        lost |= drop(&mut e.windows_owner, self.contains(Self::WINDOWS_OWNER));
        lost |= drop(&mut e.project, self.contains(Self::PROJECT));
        lost |= drop(&mut e.security.capabilities, self.contains(Self::CAPS));
        lost |= drop(&mut e.time, self.contains(Self::TIME));
        // What is only known to be missing is no loss.
        let on = e.flags.on();
        lost |= !on.without(self).is_empty();
        e.flags = Flags::new(e.flags.known().and(self), on.and(self));
        e.xattrs.keep(|space, values| {
            let keep = self.contains(space.field());
            lost |= !values.is_empty() && !keep;
            keep
        });
        e.security.labels.retain(|label, value| {
            let keep = self.contains(label.field());
            lost |= value.is_some() && !keep;
            keep
        });
        e.unknown = e.unknown.and(self.readable());
        lost
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Result, line::Line};
    use serde_json::{Value, json};
    fn entry(line: Value) -> Result<Entry> {
        serde_json::from_value::<Line>(line)?.entry(Fields::default())
    }
    #[test]
    fn what_is_not_saved_goes_but_a_privileged_file_keeps_its_identity() -> Result<()> {
        let recorded = |perms: &str| {
            entry(
                json!({"path":"a","type":"file","perms":perms,"owner":0,"group":0,
                "project":7,"flags":["nodump"],"xattrs":{"security.selinux":"x","user.a":"1"},
                "caps":{},"time":"2026-12-29T19:39:29Z"}),
            )
        };
        let left = |fields: Fields, mut e: Entry| {
            assert!(fields.trim(&mut e));
            assert!(!fields.trim(&mut e), "nothing is lost twice");
            json!(Line::new(e, Fields::default()))
        };
        let usual = Fields::usual(true);
        for (perms, kept) in [("rwxr-sr-x", "group"), ("rwsr-xr-x", "owner")] {
            assert_eq!(
                left(usual, recorded(perms)?),
                json!({"path":"a","type":"file","perms":perms,kept:0,
                    "xattrs":{"user.a":"1"},"caps":{}})
            );
        }
        assert_eq!(
            left(Fields::flag("nodump"), recorded("rwsr-xr-x")?),
            json!({"path":"a","type":"file","flags":["nodump"]})
        );
        Ok(())
    }
    #[test]
    fn the_first_save_lists_what_it_finds() -> Result<()> {
        let e = entry(
            json!({"path":"a","type":"file","flags":["nodump"],"project":7,
            "perms":[{"who":"owner","log":["read"],"on":["failure"]},"rw-r--r--"],
            "xattrs":{"security.selinux":"x","trusted.a":"1"}}),
        )?;
        let names: Vec<_> = Fields::found(&e).names().collect();
        let expected = [
            "log",
            "xattrs.trusted",
            "xattrs.security.selinux",
            "project",
            "flags.nodump",
        ];
        assert_eq!(names, expected);
        assert_eq!(
            Fields::found(&entry(json!({"path":"a","type":"file"}))?),
            Fields::default()
        );
        Ok(())
    }
    #[test]
    fn one_known_flag_does_not_stand_for_the_others() {
        let fields = Fields::new(&[Fields::NODUMP, Fields::IMMUTABLE, Fields::TOPDIR]);
        let mut e = Entry::new("a".as_ref(), Kind::File).unwrap();
        e.flags = Flags::new(Fields::NODUMP, Fields::NODUMP);
        assert!(fields.missing(&e).contains(Fields::FLAGS));
        // Only folders have the last one.
        e.flags = Flags::new(
            Fields::new(&[Fields::NODUMP, Fields::IMMUTABLE]),
            Fields::NODUMP,
        );
        assert!(!fields.missing(&e).contains(Fields::FLAGS));
    }
}
