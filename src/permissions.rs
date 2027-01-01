//! Recorded permissions. Class policies hold a mode with POSIX grants,
//! ordered policies hold allow and deny rules, audit rules stand apart.
#![forbid(unsafe_code)]
use crate::{
    Result,
    entry::Kind,
    identity::{Identity, Key, Role, Uuid},
    wire,
};
use serde::{Deserialize, Serialize};

wire::names!(
    /// For a folder the first four mean listing it, adding files, adding folders
    /// and entering it.
    Operations {
        READ = "read",
        WRITE = "write",
        APPEND = "append",
        EXEC = "exec",
        DELETE = "delete",
        DELETE_CHILD = "delete_child",
        READ_INFO = "read_info",
        WRITE_INFO = "write_info",
        READ_XATTRS = "read_xattrs",
        WRITE_XATTRS = "write_xattrs",
        READ_PERMS = "read_perms",
        WRITE_PERMS = "write_perms",
        SET_OWNER = "set_owner",
        SYNC = "sync",
    }
);
wire::names!(Inherit {
    FILE = "file",
    DIR = "dir",
    ONLY = "only",
    ONCE = "once",
});
wire::names!(Events { SUCCESS = "success", FAILURE = "failure" });
wire::names!(Controls {
    CLOSED = "closed",
    AUTO = "auto",
    DEFAULTED = "defaulted",
});

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Special {
    Owner,
    Group,
    Everyone,
    Interactive,
    Network,
    Dialup,
    Batch,
    Anonymous,
    Authenticated,
    Service,
}
impl Special {
    /// With the names that they have in a snapshot.
    pub const ALL: [(&str, Self); 10] = [
        ("owner", Self::Owner),
        ("group", Self::Group),
        ("everyone", Self::Everyone),
        ("INTERACTIVE@", Self::Interactive),
        ("NETWORK@", Self::Network),
        ("DIALUP@", Self::Dialup),
        ("BATCH@", Self::Batch),
        ("ANONYMOUS@", Self::Anonymous),
        ("AUTHENTICATED@", Self::Authenticated),
        ("SERVICE@", Self::Service),
    ];
    /// The account with this meaning on Windows. The owner is `OWNER RIGHTS`, not
    /// `CREATOR OWNER`, which only matters for new files.
    pub fn sid(self) -> Option<&'static str> {
        Some(match self {
            Self::Group => return None,
            Self::Owner => "S-1-3-4",
            Self::Everyone => "S-1-1-0",
            Self::Dialup => "S-1-5-1",
            Self::Network => "S-1-5-2",
            Self::Batch => "S-1-5-3",
            Self::Interactive => "S-1-5-4",
            Self::Service => "S-1-5-6",
            Self::Anonymous => "S-1-5-7",
            Self::Authenticated => "S-1-5-11",
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Subject {
    Special(Special),
    /// Darwin does not say whether a UUID is a user or a group.
    Uuid(Uuid),
    User(Identity),
    Group(Identity),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Deny,
    Audit,
    Alarm,
}
impl Action {
    pub fn event(self) -> bool {
        matches!(self, Self::Audit | Self::Alarm)
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub subject: Subject,
    pub action: Action,
    pub operations: Operations,
    pub on: Events,
    pub inherit: Inherit,
    pub inherited: bool,
}
impl Rule {
    /// On macOS a denial fails the whole request, not only what is still pending.
    pub fn denies_all(&self) -> bool {
        self.action == Action::Deny && matches!(self.subject, Subject::Uuid(_))
    }
}
/// Rules in evaluation order and the controls of their collection.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Rules {
    pub rows: Vec<Rule>,
    pub controls: Controls,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub group: bool,
    pub id: Identity,
    pub allow: u32,
}
impl Grant {
    pub fn role(&self) -> Role {
        if self.group { Role::Group } else { Role::Owner }
    }
    fn key(&self) -> (bool, Key<'_>) {
        (self.group, self.id.key())
    }
}
/// `stat` shows the mask in place of the group rights.
pub fn stat_mode(base: u32, mask: Option<u32>) -> u32 {
    mask.map_or(base, |mask| (base & !0o070) | (mask << 3))
}
/// Owner, group and other rights. The mask limits named grants and the
/// owning group, whose own grant is kept apart from it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Classes {
    pub base: u32,
    pub mask: Option<u32>,
    pub grants: Vec<Grant>,
}
impl Classes {
    /// Put the grants in their written order.
    pub fn sorted(mut self) -> Result<Self> {
        self.grants.sort_by(|a, b| a.key().cmp(&b.key()));
        if !self.grants.is_empty() && self.mask.is_none() {
            return Err("grants without a mask".into());
        }
        if !self.grants.is_sorted_by(|a, b| a.key() < b.key()) {
            return Err("two entries for the same account".into());
        }
        Ok(self)
    }
    pub fn stat_mode(&self) -> u32 {
        stat_mode(self.base, self.mask)
    }
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Permissions {
    pub classes: Option<Classes>,
    /// Set-user-ID, set-group-ID and sticky bits.
    pub special: u32,
    pub default: Option<Box<Classes>>,
    pub access: Option<Rules>,
    /// What the system writes to its log.
    pub audit: Option<Rules>,
}
impl Permissions {
    pub fn from_mode(mode: u32) -> Self {
        Self {
            classes: Some(Classes {
                base: mode & 0o777,
                ..Classes::default()
            }),
            special: mode & 0o7000,
            ..Self::default()
        }
    }
    /// Access rules without anything else.
    pub fn rules(rows: Vec<Rule>) -> Self {
        Self {
            access: Some(Rules {
                rows,
                ..Rules::default()
            }),
            ..Self::default()
        }
    }
    /// The recorded mode, before the mask hides group rights.
    pub fn mode(&self) -> Option<u32> {
        Some(self.classes.as_ref()?.base | self.special)
    }
    /// The mode as `stat` shows it.
    pub fn stat_mode(&self) -> Option<u32> {
        Some(self.classes.as_ref()?.stat_mode() | self.special)
    }
    pub fn managed_mode(&self, live: u32) -> u32 {
        self.mode().unwrap_or(match self.access {
            Some(_) => live & 0o777 | self.special,
            None => live & 0o7777,
        })
    }
    pub fn mask(&self) -> Option<u32> {
        self.classes.as_ref()?.mask
    }
    /// Whether macOS can hold these rules, which stand beside a mode there.
    pub fn by_uuid(&self) -> bool {
        let uuid = |row: &Rule| matches!(row.subject, Subject::Uuid(_));
        let plain = [Controls::default(), Controls::CLOSED];
        self.classes.is_some()
            && self.mask().is_none()
            && self.default.is_none()
            && self
                .access
                .as_ref()
                .is_some_and(|r| plain.contains(&r.controls) && r.rows.iter().all(uuid))
    }
    /// Whether Windows can hold these rules. An empty list there means that a file
    /// only takes the rules of its folder, unless it is protected.
    pub fn by_sid(&self) -> bool {
        let fits = |row: &Rule| {
            let known = match &row.subject {
                Subject::Special(who) => who.sid().is_some(),
                Subject::User(id) | Subject::Group(id) => matches!(id, Identity::Windows { .. }),
                Subject::Uuid(_) => false,
            };
            known && !row.inherited && row.action != Action::Alarm
        };
        self.classes.is_none()
            && self.special == 0
            && self.access.is_some()
            && self.access.iter().chain(&self.audit).all(|r| {
                [Controls::default(), Controls::CLOSED].contains(&r.controls)
                    && r.rows.iter().all(fits)
            })
    }
    /// Whether both say the same, whatever the accounts of Windows are called.
    pub fn same_accounts(&self, other: &Self) -> bool {
        let unnamed = |v: &Self| {
            let mut v = v.clone();
            let rules = v.access.iter_mut().chain(&mut v.audit);
            for row in rules.flat_map(|rules| &mut rules.rows) {
                if let Subject::User(id) | Subject::Group(id) = &mut row.subject
                    && let Identity::Windows { name, .. } = id
                {
                    *name = None;
                }
            }
            v
        };
        unnamed(self) == unnamed(other)
    }
    /// Whether there are rules for the log, and not only an empty list.
    pub fn logs(&self) -> bool {
        self.audit.as_ref().is_some_and(|v| *v != Rules::default())
    }
    /// Whether any collection holds ordered rules.
    pub fn ordered(&self) -> bool {
        self.access.is_some() || self.audit.is_some()
    }
    pub fn validate(&self, kind: Kind) -> Result<()> {
        if kind == Kind::Symlink
            && (self.ordered() || self.mask().is_some() || self.default.is_some())
        {
            return Err("a link has basic permissions only".into());
        }
        if kind != Kind::Dir {
            if self.default.is_some() {
                return Err("only a folder has a default".into());
            }
            let mut rows = self.access.iter().chain(&self.audit).flat_map(|r| &r.rows);
            if rows.any(|row| !row.inherit.is_empty()) {
                return Err("only a folder passes rules on".into());
            }
        }
        Ok(())
    }
}

#[test]
#[cfg(unix)]
fn only_a_plain_mode_stands_beside_rules_on_macos() {
    let by_uuid = |v| crate::perms_json::sample::unix(v).by_uuid();
    use serde_json::json;
    assert!(by_uuid(json!(["closed", "rwxr-x---"])));
    assert!(!by_uuid(json!(["auto", "rwxr-x---"])));
    assert!(!by_uuid(json!(["closed", {"limit":"r--"}, "rwxr-x---"])));
}
