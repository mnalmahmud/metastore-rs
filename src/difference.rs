//! The saved and the present value of everything that restore would change.
#![forbid(unsafe_code)]
use crate::{
    Result,
    accounts::SystemAccounts,
    bytes::RawBytes,
    change::Change,
    entry::{Entry, Kind},
    fields::Fields,
    identity::Role,
    native::Object,
    perms_json::PermsJson,
    report::{Component, Message},
    snapshot::{Entries, display},
};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use std::{
    fmt,
    path::{Path, PathBuf},
};

/// What about a path differs. It is shown and serialized under its name in the
/// snapshot, such as `windows_perms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Property {
    /// Who may do what.
    Perms,
    /// What new files in a folder get.
    Default,
    /// The rules of Windows.
    WindowsPerms,
    /// The owner on Unix.
    Owner,
    /// The group on Unix.
    Group,
    /// The owner on Windows.
    WindowsOwner,
    /// The project for quotas.
    Project,
    /// One flag, see [`Difference::name`].
    Flags,
    /// One attribute or security label, see [`Difference::name`].
    Xattrs,
    /// The capabilities of a program.
    Caps,
    /// When the contents last changed.
    Time,
    /// The path does not exist. This and the following have types as values.
    Missing,
    /// It is something else than was saved.
    Type,
    /// Only the snapshot lacks it, so `restore` leaves it alone.
    Unrecorded,
    /// An empty folder that [`crate::RestoreOptions::prune`] would remove.
    Extra,
}
impl Property {
    /// Its name in the snapshot and in `metastore diff --json`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Perms => "perms",
            Self::Default => "default",
            Self::WindowsPerms => "windows_perms",
            Self::Owner => "owner",
            Self::Group => "group",
            Self::WindowsOwner => "windows_owner",
            Self::Project => "project",
            Self::Flags => "flags",
            Self::Xattrs => "xattrs",
            Self::Caps => "caps",
            Self::Time => "time",
            Self::Missing => "missing",
            Self::Type => "type",
            Self::Unrecorded => "unrecorded",
            Self::Extra => "extra",
        }
    }
}
impl fmt::Display for Property {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}
impl Serialize for Property {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// One thing that differs from the snapshot, or that was restored. `Serialize` gives
/// the form of `metastore diff --json`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Difference {
    /// Where, relative to the top of the tree.
    #[serde(serialize_with = "path")]
    pub path: PathBuf,
    /// What restore would change, or why it cannot.
    pub property: Property,
    /// Which attribute or flag. Security labels are attributes too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What the snapshot says, and what restore would make it. Null if there is
    /// none, and `None` if the value cannot be shown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved: Option<Value>,
    /// What it is now, or was before it was restored, written in the same way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<Value>,
}
fn path<S: Serializer>(path: &Path, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&display(path))
}
impl Difference {
    fn new(path: &Path, property: Property) -> Self {
        Self {
            path: path.into(),
            property,
            name: None,
            saved: None,
            now: None,
        }
    }
    pub(crate) fn kinds(
        path: &Path,
        property: Property,
        saved: Option<Kind>,
        now: Option<Kind>,
    ) -> Self {
        Self {
            saved: Some(json!(saved)),
            now: Some(json!(now)),
            ..Self::new(path, property)
        }
    }
    /// What restore would say about a path that it cannot bring back: it only
    /// creates folders, and never replaces anything.
    pub fn problem(&self) -> Option<Message> {
        let kind = |v: &Option<Value>| Kind::deserialize(v.as_ref()?).ok();
        let saved = kind(&self.saved)?;
        let reason = match self.property {
            Property::Missing if saved != Kind::Dir => misplaced(saved, None),
            Property::Type => misplaced(saved, kind(&self.now)),
            _ => return None,
        };
        Some(Message::new(Some(&self.path), reason))
    }
}

/// Why a path with something else in its place, or nothing, stays as it is.
pub(crate) fn misplaced(saved: Kind, now: Option<Kind>) -> String {
    match now {
        None => "missing".into(),
        Some(now) => format!("{} now, but {} was saved", now.words(), saved.words()),
    }
}

struct Found<'a> {
    path: &'a Path,
    rows: Vec<Difference>,
}
impl Found<'_> {
    fn add(&mut self, of: Component, name: Option<String>, saved: Value, now: Value) {
        if now != saved {
            self.rows.push(Difference {
                name,
                saved: Some(saved),
                now: Some(now),
                ..Difference::new(self.path, of.property())
            });
        }
    }
    fn has(&self, of: Component) -> bool {
        self.rows.iter().any(|row| row.property == of.property())
    }
}

/// Put values to planned changes. The changes alone decide what differs, so a
/// value that cannot be read back only leaves the values out.
pub(crate) fn find(
    p: &Path,
    obj: &Object,
    e: &Entry,
    changes: &[Change],
    accounts: &SystemAccounts,
) -> Result<Vec<Difference>> {
    let mut found = Found {
        path: p,
        rows: vec![],
    };
    let mut live = None;
    // An access list that goes away also shows in the mode, so show both at once.
    let perms = changes.iter().filter(|e| e.component() == Component::Perms);
    let mode_only = simple(e) && perms.count() == 1;
    for change in changes {
        let of = change.component();
        match change {
            Change::Owner(_) => {
                let id = accounts.observed(Role::Owner, obj.meta.uid)?;
                found.add(of, None, json!(e.owner), json!(id));
            }
            Change::Group(_) => {
                let id = accounts.observed(Role::Group, obj.meta.gid)?;
                found.add(of, None, json!(e.group), json!(id));
            }
            #[cfg(windows)]
            Change::WindowsOwner(before, _) => {
                let (id, _) = crate::rules::identity(before.clone(), accounts)?;
                found.add(of, None, json!(e.windows_owner), json!(id));
            }
            Change::Mode(mode) if mode_only => {
                let mode = crate::perms_json::letters(*mode);
                found.add(of, None, mode.into(), letters(obj.meta.mode));
            }
            Change::Project(before, _) => {
                let id = accounts.observed(Role::Project, *before)?;
                found.add(of, None, json!(e.project), json!(id));
            }
            Change::Flags(before, after) => {
                for (name, on) in crate::flags::changed(*before, *after) {
                    found.add(of, Some(name.into()), json!(on), json!(!on));
                }
            }
            Change::Attr(batch) => {
                for (name, change) in crate::xattrs::changes(batch) {
                    let value = |v: &Option<Vec<u8>>| json!(v.as_deref().map(RawBytes::from));
                    found.add(of, Some(name), value(&change.after), value(&change.before));
                }
            }
            Change::Time(before, after) => found.add(of, None, json!(after), json!(before)),
            Change::Label(label, before, after) => {
                let value = |v: &Option<Vec<u8>>| json!(v.as_deref().map(RawBytes::from));
                found.add(of, Some(label.key().into()), value(after), value(before));
            }
            // One access list can need several changes.
            _ if found.has(of) => (),
            _ => {
                let live = live.get_or_insert_with(|| {
                    let families = [Fields::PERMS, Fields::LOG, Fields::CAPS];
                    let families = Fields::new(&families);
                    crate::capture::capture(
                        p,
                        obj,
                        accounts,
                        &Entries::new(),
                        families,
                        &mut vec![],
                    )
                });
                if let Ok(live) = live {
                    captured(&mut found, of, e, live);
                }
            }
        }
    }
    // A change of owner also renews a mode or capabilities that are right.
    let renewed = |of| {
        let owner = found.has(Component::Owner) || found.has(Component::Group);
        if of == Component::Caps {
            return owner;
        }
        of == Component::Perms && owner
    };
    let mut bare: Vec<_> = changes.iter().map(Change::component).collect();
    // Without the live values, nobody knows that they are right.
    let unread = |of| match &live {
        Some(Ok(live)) => of == Component::Caps && live.unknown.contains(Fields::CAPS),
        live => live.is_some(),
    };
    bare.retain(|of| !found.has(*of) && (unread(*of) || !renewed(*of)));
    for of in bare {
        if !found.has(of) {
            found.rows.push(Difference::new(p, of.property()));
        }
    }
    Ok(found.rows)
}
/// What the planned changes are about, without values.
pub(crate) fn bare(p: &Path, changes: &[Change]) -> Vec<Difference> {
    let mut rows: Vec<Difference> = vec![];
    for of in changes.iter().map(|e| e.component().property()) {
        if !rows.iter().any(|row| row.property == of) {
            rows.push(Difference::new(p, of));
        }
    }
    rows
}
fn letters(mode: u32) -> Value {
    crate::perms_json::letters(mode).into()
}
/// Whether the permissions are basic ones and nothing else.
fn simple(e: &Entry) -> bool {
    let policy = e.sides().0.as_ref();
    policy.is_none_or(|v| !v.ordered() && v.mask().is_none())
}
fn captured(found: &mut Found, of: Component, e: &Entry, live: &Entry) {
    match of {
        Component::Perms => {
            let (Some(live), Some(wanted)) = (live.sides().0, e.sides().0) else {
                return;
            };
            let mut live = live.clone();
            // Rules for the log are only managed if there are some.
            if wanted.audit.is_none() {
                live.audit = None;
            }
            let shown = |v| {
                json!(if cfg!(windows) {
                    PermsJson::windows(v)
                } else {
                    PermsJson::unix(v)
                })
            };
            found.add(of, None, shown(wanted), shown(&live));
        }
        Component::Default => {
            let shown = |e: &Entry| {
                let default = e.permissions.as_ref().and_then(|v| v.default.as_deref());
                json!(default.map(PermsJson::default))
            };
            found.add(of, None, shown(e), shown(live));
        }
        Component::Caps => {
            if let (Some(live), Some(wanted)) =
                (live.security.capabilities, e.security.capabilities)
            {
                found.add(of, None, json!(wanted), json!(live));
            }
        }
        _ => (),
    }
}
