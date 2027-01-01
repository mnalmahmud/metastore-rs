//! Save, compare and restore the permissions, owners, access lists, extended
//! attributes and other metadata of files.
//!
//! It is for programs that keep files where their metadata gets lost, such as in
//! Git or an archive, or that want to put it back after something changed it.
//!
//! - [`Metastore`] is a folder. It can [save](Metastore::save) the metadata to a file,
//!   [read](Metastore::read) that file, and [scan](Metastore::scan) what is there now.
//! - [`Snapshot`] is the metadata at some moment. Look at its
//!   [entries](Snapshot::entries), [compare](Snapshot::diff) the folder with it, or
//!   [restore](Snapshot::restore) it.
//!
//! ```no_run
//! use metastore::{Metastore, RestoreOptions, escape};
//!
//! let etc = Metastore::new("/etc", |warning| eprintln!("warning: {warning}"));
//! etc.save(&[])?;
//!
//! // Later, look at what has changed, and put it back.
//! let snapshot = etc.read()?;
//! snapshot.diff(&[], &RestoreOptions::default(), |difference| {
//!     println!("{}: {}", escape(&difference.path), difference.property);
//!     Ok(())
//! })?;
//! let restored = snapshot.restore(&["ssh".into()], &RestoreOptions::default())?;
//! println!("{} files changed", restored.changed);
//! # Ok::<(), metastore::Error>(())
//! ```
//!
//! The [manual] says what each system can save, and the [snapshot format] what the
//! values mean.
//!
//! # Add it
//!
//! The package is `metastore-rs`, the library `metastore`. This leaves out what only
//! the program of the same name needs:
//!
//! ```sh
//! cargo add metastore-rs --no-default-features
//! ```
//!
//! # Before you restore
//!
//! - **A snapshot decides who may use your files.** Only restore one that you trust,
//!   or look at it first. A [`Snapshot`] does not change after you looked.
//! - **Nobody gets more access than was recorded,** unless you set
//!   [`RestoreOptions::permissive`].
//! - **One refused change does not stop the others.** The error is then
//!   [`ErrorKind::Incomplete`], and [`Error::failures`] names the files.
//! - **Files are never created or deleted.** Missing folders are created, and only
//!   [`RestoreOptions::prune`] removes folders, if they are empty.
//! - **Names of files can hold anything,** so print them with [`escape`].
//!
//! [manual]: https://github.com/mnalmahmud/metastore-rs/blob/main/docs/manual.md
//! [snapshot format]: https://github.com/mnalmahmud/metastore-rs/blob/main/docs/snapshot-format.md
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
// The BSDs and macOS define these types with different sizes.
#![cfg_attr(not(target_os = "linux"), allow(clippy::unnecessary_cast))]
mod accounts;
mod aliases;
#[cfg_attr(windows, allow(dead_code))]
mod attributes;
#[cfg_attr(windows, allow(dead_code))]
mod batch;
#[cfg(all(unix, not(target_os = "linux")))]
mod bsd;
mod bytes;
mod capture;
mod change;
mod commands;
mod difference;
mod entries;
mod entry;
mod execution;
mod fields;
mod file_id;
mod flags;
mod identity;
mod inspection;
mod line;
mod links;
#[cfg(target_os = "linux")]
mod linux;
mod open_file_limit;
#[cfg_attr(
    any(windows, target_os = "openbsd", target_os = "dragonfly"),
    allow(dead_code)
)]
mod ordered;
mod os_conversion;
mod path_index;
mod permission_plan;
mod permissions;
mod perms_json;
mod plan;
mod positions;
mod project;
mod reading;
mod relpath;
mod report;
mod security;
mod selection;
mod signals;
mod simplify;
mod snapshot;
mod spelling;
mod storage;
mod time;
mod traversal;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
mod wire;

// What each system supplies under the same names.
#[cfg(all(unix, not(target_os = "linux")))]
use bsd::{flags as flag_bits, native, rules, xattrs};
#[cfg(target_os = "linux")]
use linux::{flags as flag_bits, native, rules, xattrs};
#[cfg(unix)]
use unix::lent_access;
#[cfg(windows)]
use windows::{flags as flag_bits, lent_access, native, rules, xattrs};

use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
};

pub use difference::{Difference, Property};
pub use entry::Kind;
pub use reading::{Entry, Settings, Snapshot};
pub use report::Message;
pub use signals::Interrupts;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// One tree and its snapshot.
///
/// Commands on trees that overlap must not run at the same time. Outside Linux,
/// `save` changes the creation mask of the whole process for a moment. What the
/// process may do is looked up once, so do not change its user, groups or
/// capabilities between commands. On Windows, a thread that acts for somebody else
/// does so no longer after a command.
#[derive(Clone)]
#[non_exhaustive]
pub struct Metastore {
    /// The top of the tree. Paths are relative to it.
    pub dir: PathBuf,
    /// The snapshot, `.metadata` unless changed. A relative path starts at `dir`.
    pub file: PathBuf,
    /// Take names and numbers from `passwd`, `group` and `projid` in this
    /// directory, not from this system. A relative path starts at `dir`.
    pub accounts: Option<PathBuf>,
    /// Also warn about what this system does not support.
    pub verbose: bool,
    warnings: report::Listener,
}
impl fmt::Debug for Metastore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Metastore")
            .field("dir", &self.dir)
            .field("file", &self.file)
            .field("accounts", &self.accounts)
            .field("verbose", &self.verbose)
            .finish_non_exhaustive()
    }
}

/// How [`Snapshot::restore`] restores. Start with `RestoreOptions::default()` and change
/// what you need.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestoreOptions {
    /// Remove extra empty directories beneath recorded directories.
    pub prune: bool,
    /// When an access list has to be simplified, keep all requested access.
    /// Otherwise nothing is granted that was not recorded.
    pub permissive: bool,
}

/// What a command did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outcome {
    /// The entries that were saved, compared or restored.
    pub entries: usize,
    /// How many of them were different before. For `save`, this also counts
    /// what is no longer in the snapshot.
    pub changed: usize,
}

impl Metastore {
    /// Name a tree. Nothing is read yet.
    ///
    /// `warnings` hears what the user should know although the command goes on, such as
    /// that something could not be read and is saved as unknown. What makes a command
    /// fail is in its [`Error`].
    pub fn new(
        dir: impl Into<PathBuf>,
        warnings: impl Fn(Message) + Send + Sync + 'static,
    ) -> Self {
        Self {
            dir: dir.into(),
            file: ".metadata".into(),
            accounts: None,
            verbose: false,
            warnings: Arc::new(warnings),
        }
    }
    /// Start a snapshot with these settings, without recording anything yet. Only
    /// needed if the usual ones do not fit: [`Self::save`] also starts a snapshot, and
    /// then sets [`Settings::git`] by itself in a Git repository.
    ///
    /// # Errors
    ///
    /// An existing snapshot is never replaced: the kind is then
    /// [`ErrorKind::SnapshotExists`]. It is [`ErrorKind::Invalid`] if a setting is not
    /// valid, [`ErrorKind::Interrupted`] or [`ErrorKind::Failed`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use metastore::{Metastore, Settings};
    ///
    /// let site = Metastore::new("/srv/www", |warning| eprintln!("{warning}"));
    /// let mut settings = Settings::default();
    /// settings.fields = vec!["perms".into(), "owner".into(), "group".into()];
    /// settings.ignore = vec!["*.log".into(), "/cache".into()];
    /// site.create(&settings)?;
    /// site.save(&[])?;
    /// # Ok::<(), metastore::Error>(())
    /// ```
    pub fn create(&self, settings: &Settings) -> std::result::Result<(), Error> {
        self.call(|kind| commands::create(self, settings, kind))
    }
    /// Record the tree. With paths, only those and everything below them are
    /// updated or added.
    ///
    /// The tree is not changed. What cannot be read is marked `unknown` in the
    /// snapshot, and a message says so. A recorded path that is gone is removed from
    /// it, but never the last one of [`Settings::paths`]: that is an error.
    ///
    /// # Errors
    ///
    /// Whatever goes wrong, a complete snapshot is there, the old one or the new one.
    /// The kind is [`ErrorKind::Invalid`] if the old one or a path is not valid,
    /// [`ErrorKind::Interrupted`] or [`ErrorKind::Failed`].
    pub fn save(&self, paths: &[PathBuf]) -> std::result::Result<Outcome, Error> {
        self.call(|kind| commands::save(self, paths, kind))
    }
    /// Read the snapshot, which is checked to its end first. Lines that its own
    /// [`Settings::paths`] or [`Settings::ignore`] leave out are skipped with a warning.
    ///
    /// # Errors
    ///
    /// The kind is [`ErrorKind::NoSnapshot`] if there is none, [`ErrorKind::Invalid`]
    /// if it is not valid, [`ErrorKind::Interrupted`] or [`ErrorKind::Failed`].
    ///
    /// # Examples
    ///
    /// Save the first time, and compare later:
    ///
    /// ```no_run
    /// use metastore::{ErrorKind, Metastore, RestoreOptions};
    ///
    /// let etc = Metastore::new("/etc", |warning| eprintln!("{warning}"));
    /// match etc.read() {
    ///     Err(err) if err.kind() == ErrorKind::NoSnapshot => etc.save(&[])?,
    ///     snapshot => snapshot?.diff(&[], &RestoreOptions::default(), |difference| {
    ///         println!("{difference:?}");
    ///         Ok(())
    ///     })?,
    /// };
    /// # Ok::<(), metastore::Error>(())
    /// ```
    pub fn read(&self) -> std::result::Result<Snapshot, Error> {
        self.call(|kind| commands::read(self, kind))
    }
    /// Look at the tree as it is now, without reading or writing a snapshot file.
    ///
    /// Everything below the paths is included, also what Git does not track. Without
    /// paths, that is the whole tree. A warning names each path that is never recorded,
    /// such as the snapshot itself.
    ///
    /// # Errors
    ///
    /// The kind is [`ErrorKind::Invalid`] if a path is not valid,
    /// [`ErrorKind::Interrupted`] or [`ErrorKind::Failed`].
    ///
    /// # Examples
    ///
    /// Undo what another program does to the metadata:
    ///
    /// ```no_run
    /// use metastore::{Metastore, RestoreOptions};
    ///
    /// let site = Metastore::new("/srv/www", |warning| eprintln!("{warning}"));
    /// let before = site.scan(&[])?;
    /// // Run the other program here.
    /// before.restore(&[], &RestoreOptions::default())?;
    /// # Ok::<(), metastore::Error>(())
    /// ```
    pub fn scan(&self, paths: &[PathBuf]) -> std::result::Result<Snapshot, Error> {
        self.call(|kind| commands::scan(self, paths, kind))
    }
    /// Run a command, which can say itself what its error means.
    fn call<T>(
        &self,
        command: impl FnOnce(&mut Option<ErrorKind>) -> Result<T>,
    ) -> std::result::Result<T, Error> {
        let listening = report::listen(self.warnings.clone());
        let mut kind = None;
        let result = command(&mut kind);
        // Now everything is cleaned up, which can fail too.
        let failures = listening.failures();
        let err = match result {
            Ok(done) if failures.is_empty() => return Ok(done),
            Ok(_) => report::Incomplete("not everything could be done".into()).into(),
            Err(err) => err,
        };
        Err(Error {
            // A signal can also show up as the reason why one path failed.
            kind: if Interrupts::check().is_err() {
                ErrorKind::Interrupted
            } else if let Some(kind) = kind {
                kind
            } else if err.is::<report::Incomplete>() {
                ErrorKind::Incomplete
            } else if err
                .downcast_ref::<io::Error>()
                .is_some_and(|err| err.kind() == io::ErrorKind::Interrupted)
            {
                ErrorKind::Interrupted
            } else {
                ErrorKind::Failed
            },
            message: if err.is::<snapshot::InvalidRecord>() {
                format!("{}: {err}", snapshot::display(&self.file))
            } else {
                err.to_string()
            },
            failures,
        })
    }
}
/// A path as snapshots and messages show it. Invisible characters and bytes that are
/// not UTF-8 are written as `%FF`, and `%` itself as `%25`, so a name cannot send
/// commands to a terminal.
pub fn escape(path: &Path) -> String {
    snapshot::display(path)
}

/// Why a command did not finish.
#[derive(Clone, Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    failures: Vec<Message>,
}
/// What an [`Error`] means for the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The snapshot or the paths are not valid. Nothing was changed.
    Invalid,
    /// There is no snapshot yet. Call [`Metastore::save`] first.
    NoSnapshot,
    /// There is a snapshot already. Nothing was changed.
    SnapshotExists,
    /// Some things were refused, and [`Error::failures`] names them. The others are done.
    Incomplete,
    /// A signal arrived, see [`Interrupts`]. Part of the work can be done.
    Interrupted,
    /// Anything else, which can leave part of the work done.
    Failed,
}
impl Error {
    /// What went wrong, in broad terms.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
    /// What was not done, file by file. It can also hold something if the kind is
    /// not [`ErrorKind::Incomplete`], and came before the error itself.
    pub fn failures(&self) -> &[Message] {
        &self.failures
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}
