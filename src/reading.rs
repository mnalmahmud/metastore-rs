//! What a snapshot says, and what can be done with it.
#![forbid(unsafe_code)]
use crate::{
    Difference, Error, Metastore, Outcome, Property, RestoreOptions, Result, commands,
    entries::Entries,
    entry::Kind,
    fields::Fields,
    identity::Identity,
    line::Line,
    relpath::command_roots,
    snapshot::{Header, display, write},
};
use serde_json::{Map, Value, json};
use std::{
    fmt,
    io::{self, Write},
    path::PathBuf,
};

/// What a snapshot records, the first line of its file. The names and patterns are
/// written as in the [snapshot format].
///
/// [snapshot format]: https://github.com/mnalmahmud/metastore-rs/blob/main/docs/snapshot-format.md
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Settings {
    /// Only record what Git tracks, its folders and empty folders.
    pub git: bool,
    /// What to record, such as `perms`, `owner` or `xattrs.user`. If it is empty,
    /// the first save fills in what is usual and what it finds.
    pub fields: Vec<String>,
    /// Where to look, relative to the top of the tree. If it is empty, everywhere.
    pub paths: Vec<PathBuf>,
    /// What to leave out, written as in `.gitignore`, with `%25` for `%`.
    pub ignore: Vec<String>,
    /// Leave out every folder where another filesystem starts.
    pub skip_mounts: bool,
    /// Users with another name on other systems. Each list has all names of one user,
    /// such as `www-data` and `http`.
    pub user_aliases: Vec<Vec<String>>,
    /// The same for groups.
    pub group_aliases: Vec<Vec<String>>,
}
impl Settings {
    fn new(h: &Header) -> Self {
        Self {
            git: h.git,
            fields: h.fields.names().map(Into::into).collect(),
            paths: h.paths.clone(),
            ignore: h.ignore.iter().map(|name| name.encode()).collect(),
            skip_mounts: h.skip_mounts,
            user_aliases: h.aliases.lists(crate::identity::Role::Owner),
            group_aliases: h.aliases.lists(crate::identity::Role::Group),
        }
    }
    /// The same checks as for a file decide what is valid.
    pub(crate) fn header(&self) -> Result<Header> {
        let mut h = json!({
            "metastore": 1,
            "git": self.git,
            "ignore": self.ignore,
            "skip_mounts": self.skip_mounts,
        });
        if !self.fields.is_empty() {
            h["fields"] = json!(self.fields);
        }
        if !self.paths.is_empty() {
            let paths = command_roots(&self.paths)?;
            h["paths"] = paths.iter().map(|p| display(p)).collect();
        }
        for (name, lists) in [
            ("users", &self.user_aliases),
            ("groups", &self.group_aliases),
        ] {
            if !lists.is_empty() {
                h["aliases"][name] = json!(lists);
            }
        }
        Header::read(h.to_string().as_bytes())
    }
}

/// The metadata of a tree at some moment, from [`Metastore::read`] or
/// [`Metastore::scan`].
///
/// It is a copy: whatever happens to the file or the tree, this stays the same. So
/// [`Self::restore`] brings back exactly what you can look at here. It also stays with
/// its folder if the program changes the current one.
///
/// A name that does not work on this system is left out of [`Self::entries`], and
/// [`Self::diff`] and [`Self::restore`] warn about it.
pub struct Snapshot {
    pub(crate) tree: Metastore,
    pub(crate) header: Header,
    pub(crate) entries: Entries,
    /// It never was in a file.
    pub(crate) scanned: bool,
}
impl Snapshot {
    /// `dir` is the full path, so the snapshot stays with the folder that it came from.
    pub(crate) fn new(
        m: &Metastore,
        dir: PathBuf,
        header: Header,
        entries: Entries,
        scanned: bool,
    ) -> Self {
        Self {
            tree: Metastore { dir, ..m.clone() },
            header,
            entries,
            scanned,
        }
    }
    /// What it records.
    pub fn settings(&self) -> Settings {
        Settings::new(&self.header)
    }
    /// Every path in it. Each folder comes before what is in it.
    ///
    /// Only one entry is in memory at a time. An error means that it could not be
    /// loaded from the temporary file, or that a signal arrived.
    ///
    /// # Examples
    ///
    /// List the programs that run as their owner:
    ///
    /// ```no_run
    /// use metastore::{Metastore, Property, escape};
    ///
    /// let usr = Metastore::new("/usr", |warning| eprintln!("{warning}"));
    /// for entry in usr.read()?.entries() {
    ///     let entry = entry?;
    ///     // Such as `rwsr-xr-x`. With an access list, it would be an array.
    ///     let perms = entry.get(Property::Perms).and_then(|perms| perms.as_str());
    ///     if perms.is_some_and(|perms| perms.chars().nth(2) == Some('s')) {
    ///         println!("{}", escape(&entry.path));
    ///     }
    /// }
    /// # Ok::<(), metastore::Error>(())
    /// ```
    pub fn entries(&self) -> impl Iterator<Item = std::result::Result<Entry, Error>> {
        self.entries.keys().map(|p| {
            self.tree
                .call(|_| Entry::new(self.entries.load(p)?, self.header.fields))
        })
    }
    /// Compare the tree with it, and pass on each thing that [`Self::restore`] would
    /// change with these options. Nothing is changed.
    ///
    /// Without paths, compare everything and look for files that are not in it.
    ///
    /// # Errors
    ///
    /// The kind is [`ErrorKind::Incomplete`] if something could not be compared, and
    /// [`ErrorKind::Invalid`] if a path is not valid. An error of `found` ends the
    /// command and becomes [`ErrorKind::Failed`] with the same text, or
    /// [`ErrorKind::Interrupted`] if it is [`io::ErrorKind::Interrupted`].
    ///
    /// # Examples
    ///
    /// Warn about files that everybody can write now:
    ///
    /// ```no_run
    /// use metastore::{Metastore, Property, RestoreOptions, escape};
    ///
    /// let etc = Metastore::new("/etc", |warning| eprintln!("{warning}"));
    /// etc.read()?.diff(&[], &RestoreOptions::default(), |difference| {
    ///     // Such as `rw-rw-rw-`. With an access list, it would be an array.
    ///     let now = difference.now.as_ref().and_then(|mode| mode.as_str());
    ///     if difference.property == Property::Perms
    ///         && now.is_some_and(|mode| mode.chars().nth(7) == Some('w'))
    ///     {
    ///         println!("everybody can write {}", escape(&difference.path));
    ///     }
    ///     Ok(())
    /// })?;
    /// # Ok::<(), metastore::Error>(())
    /// ```
    ///
    /// [`ErrorKind::Incomplete`]: crate::ErrorKind::Incomplete
    /// [`ErrorKind::Invalid`]: crate::ErrorKind::Invalid
    /// [`ErrorKind::Failed`]: crate::ErrorKind::Failed
    /// [`ErrorKind::Interrupted`]: crate::ErrorKind::Interrupted
    pub fn diff(
        &self,
        paths: &[PathBuf],
        options: &RestoreOptions,
        mut found: impl FnMut(Difference) -> io::Result<()>,
    ) -> std::result::Result<Outcome, Error> {
        self.tree
            .call(|kind| commands::compare(self, paths, options, false, Some(&mut found), kind))
    }
    /// Restore the tree. Without paths, restore everything in the snapshot.
    ///
    /// What this system does not support is skipped, and is no error.
    ///
    /// # Errors
    ///
    /// Nothing was changed if the kind is [`ErrorKind::Invalid`]. With
    /// [`ErrorKind::Incomplete`], everything is done except what [`Error::failures`]
    /// names. After [`ErrorKind::Interrupted`] or [`ErrorKind::Failed`], part of the
    /// work can be done.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use metastore::{Metastore, RestoreOptions};
    ///
    /// let site = Metastore::new("/srv/www", |warning| eprintln!("{warning}"));
    /// if let Err(err) = site.read()?.restore(&[], &RestoreOptions::default()) {
    ///     for failure in err.failures() {
    ///         eprintln!("{failure}");
    ///     }
    ///     eprintln!("{err}");
    /// }
    /// # Ok::<(), metastore::Error>(())
    /// ```
    ///
    /// [`ErrorKind::Incomplete`]: crate::ErrorKind::Incomplete
    /// [`ErrorKind::Invalid`]: crate::ErrorKind::Invalid
    /// [`ErrorKind::Failed`]: crate::ErrorKind::Failed
    /// [`ErrorKind::Interrupted`]: crate::ErrorKind::Interrupted
    pub fn restore(
        &self,
        paths: &[PathBuf],
        options: &RestoreOptions,
    ) -> std::result::Result<Outcome, Error> {
        self.tree
            .call(|kind| commands::compare(self, paths, options, true, None, kind))
    }
    /// Do the same as [`Self::restore`], and pass on each change that was made. This
    /// takes longer, as each changed file is compared once more.
    ///
    /// The changes of one path follow each other, but a folder comes after what is in
    /// it, unless it is new. A new folder is one [`Property::Missing`], and a removed
    /// one is [`Property::Extra`]. What could not be restored exactly is not passed
    /// on, but is in [`Error::failures`].
    ///
    /// # Errors
    ///
    /// Those of [`Self::restore`]. An error of `changed` ends the command as in
    /// [`Self::diff`]. What was done stays done.
    pub fn restore_with(
        &self,
        paths: &[PathBuf],
        options: &RestoreOptions,
        mut changed: impl FnMut(Difference) -> io::Result<()>,
    ) -> std::result::Result<Outcome, Error> {
        self.tree
            .call(|kind| commands::compare(self, paths, options, true, Some(&mut changed), kind))
    }
    /// Write it as the text of a snapshot file.
    ///
    /// Everybody who can read `out` sees all of it. Unlike [`Metastore::save`], this
    /// does not protect metadata that only root may read, so create a private file.
    ///
    /// # Errors
    ///
    /// The kind is [`ErrorKind::Failed`](crate::ErrorKind::Failed) if `out` fails, or
    /// [`ErrorKind::Interrupted`](crate::ErrorKind::Interrupted).
    pub fn write(&self, out: impl Write) -> std::result::Result<(), Error> {
        self.tree
            .call(|_| write(&self.header, Fields::ALL, &self.entries, out))
    }
}
impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("settings", &self.settings())
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// What a snapshot says about one path.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Entry {
    /// Where, relative to the top of the tree. The top itself is `.`.
    pub path: PathBuf,
    /// What it is.
    pub kind: Kind,
    /// What could not be read when it was saved, named as in [`Settings::fields`].
    pub unknown: Vec<String>,
    values: Map<String, Value>,
}
impl Entry {
    fn new(e: crate::entry::Entry, fields: Fields) -> Result<Self> {
        let (path, kind) = (e.path.path().into(), e.kind);
        // A line leaves out what the file does not have. Here that has to differ from
        // what nobody knows.
        let attributes = e.xattrs.iter().next().is_some() || !e.security.labels.is_empty();
        let nothing = [
            (
                "default",
                e.permissions.is_some() && kind == Kind::Dir,
                Value::Null,
            ),
            ("windows_perms", e.windows.is_some(), json!([])),
            ("project", e.project == Some(Identity::Id(0)), json!(0)),
            ("flags", !e.flags.is_empty(), json!([])),
            ("xattrs", attributes, json!({})),
            ("caps", e.security.capabilities == Some(None), Value::Null),
        ];
        let Value::Object(mut values) = serde_json::to_value(Line::new(e, fields))? else {
            return Err("an entry is no object".into());
        };
        values.remove("path");
        values.remove("type");
        let unknown = values.remove("unknown").map(serde_json::from_value);
        for (name, known, value) in nothing {
            if known && !values.contains_key(name) {
                values.insert(name.into(), value);
            }
        }
        Ok(Self {
            path,
            kind,
            unknown: unknown.transpose()?.unwrap_or_default(),
            values,
        })
    }
    /// The value of a property, written as in [`Difference::saved`]. All flags are one
    /// list, and all attributes one object.
    ///
    /// [`Value::Null`] or an empty list or object means that the file has none. `None`
    /// means that the snapshot does not say: it was not recorded, or could not be read.
    pub fn get(&self, property: Property) -> Option<&Value> {
        self.values.get(property.as_str())
    }
}
