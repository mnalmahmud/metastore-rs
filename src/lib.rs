//! Save, compare and restore the permissions, owners, access lists, extended
//! attributes and other metadata of files.
//!
//! It is for programs that keep files where their metadata gets lost, such as in
//! Git or an archive. [`Metastore`] names one folder and its snapshot, a text file.
//! Its methods do what the commands of the program `metastore` do, so the [manual]
//! also explains this library, and the [snapshot format] what the values mean.
//!
//! ```no_run
//! use metastore::{Metastore, Restore};
//!
//! let etc = Metastore::new("/etc", |message| {
//!     eprintln!("{}: {message}", message.level)
//! });
//! etc.save(&[])?;
//! // Later, look at what has changed, and put it back.
//! etc.diff(&[], Restore::default(), |difference| {
//!     println!("{}: {}", difference.path.display(), difference.property);
//!     Ok(())
//! })?;
//! let restored = etc.restore(&["ssh".into()], Restore::default())?;
//! println!("{} files changed", restored.changed);
//! # Ok::<(), metastore::Error>(())
//! ```
//!
//! # Add it
//!
//! The package is `metastore-rs`, the library `metastore`. This leaves out what only
//! the program needs:
//!
//! ```sh
//! cargo add metastore-rs --no-default-features
//! ```
//!
//! # Before you restore
//!
//! - **A snapshot decides who may use your files.** Only restore one that you trust.
//! - **Nobody gets more access than was recorded,** unless you set
//!   [`Restore::permissive`].
//! - **One refused change does not stop the others.** The error is then
//!   [`ErrorKind::Incomplete`], and only the [messages](Message) name the files.
//! - **Files are never created or deleted.** Missing folders are created, and only
//!   [`Restore::prune`] removes folders, if they are empty.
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
mod binding;
#[cfg(all(unix, not(target_os = "linux")))]
mod bsd;
mod budget;
mod bytes;
mod capture;
mod commands;
mod difference;
mod effect;
mod entries;
mod entry;
mod execution;
mod fields;
mod flags;
mod foreign;
mod identity;
mod inspection;
mod line;
mod links;
#[cfg(target_os = "linux")]
mod linux;
#[cfg_attr(
    any(windows, target_os = "openbsd", target_os = "dragonfly"),
    allow(dead_code)
)]
mod ordered;
mod path_index;
mod permissions;
mod perms;
mod plan;
mod policy;
mod project;
mod relpath;
mod report;
mod security;
mod selection;
mod show;
mod signals;
mod snapshot;
mod spelling;
mod storage;
mod time;
mod translation;
mod traversal;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
mod wire;
mod work;

// What each system supplies under the same names.
#[cfg(all(unix, not(target_os = "linux")))]
use bsd::{flags as flag_bits, native, rules, xattrs};
#[cfg(target_os = "linux")]
use linux::{flags as flag_bits, native, rules, xattrs};
#[cfg(unix)]
use unix::protected;
#[cfg(windows)]
use windows::{flags as flag_bits, native, protected, rules, xattrs};

use std::{
    fmt,
    io::{self, Write},
    path::PathBuf,
    sync::Arc,
};

pub use difference::{Difference, Property};
pub use report::{Level, Message};
pub use show::Report;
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
    /// The snapshot, `.metadata` in `dir` unless changed.
    pub file: PathBuf,
    /// Take names and numbers from `passwd`, `group` and `projid` in this
    /// directory, not from this system.
    pub accounts: Option<PathBuf>,
    /// Report every affected path and unsupported property.
    pub verbose: bool,
    messages: report::Listener,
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

/// How [`Metastore::restore`] restores. Start with `Restore::default()` and change
/// what you need.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Restore {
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
    /// `messages` receives everything worth telling the user. Errors do not repeat
    /// it, so do not discard it.
    ///
    /// # Examples
    ///
    /// Collect the files that could not be restored:
    ///
    /// ```no_run
    /// use metastore::{ErrorKind, Level, Metastore, Restore};
    /// use std::sync::{Arc, Mutex};
    ///
    /// let failed = Arc::new(Mutex::new(vec![]));
    /// let list = failed.clone();
    /// let mut site = Metastore::new("/srv/www", move |message| {
    ///     if message.level == Level::Error {
    ///         list.lock().unwrap().extend(message.path);
    ///     }
    /// });
    /// // Otherwise files with the same problem share one message without a path.
    /// site.verbose = true;
    /// match site.restore(&[], Restore::default()) {
    ///     Err(err) if err.kind() == ErrorKind::Incomplete => {
    ///         println!("not restored: {:?}", failed.lock().unwrap());
    ///     }
    ///     result => println!("{} files changed", result?.changed),
    /// }
    /// # Ok::<(), metastore::Error>(())
    /// ```
    pub fn new(
        dir: impl Into<PathBuf>,
        messages: impl Fn(Message) + Send + Sync + 'static,
    ) -> Self {
        Self {
            dir: dir.into(),
            file: ".metadata".into(),
            accounts: None,
            verbose: false,
            messages: Arc::new(messages),
        }
    }
    /// Record the tree. With paths, only those and everything below them are
    /// updated or added.
    ///
    /// The tree is not changed. What cannot be read is marked `unknown` in the
    /// snapshot, and a message says so.
    ///
    /// # Errors
    ///
    /// Whatever goes wrong, a complete snapshot is there, the old one or the new one.
    /// The kind is [`ErrorKind::Invalid`] if the old one or a path is not valid,
    /// [`ErrorKind::Interrupted`] or [`ErrorKind::Failed`].
    pub fn save(&self, paths: &[PathBuf]) -> std::result::Result<Outcome, Error> {
        self.run(paths, commands::Task::Save)
    }
    /// Pass on each thing that [`Self::restore`] would change with these options, and
    /// change nothing.
    ///
    /// Without paths, compare everything recorded and look for files that are not.
    ///
    /// # Errors
    ///
    /// The kind is [`ErrorKind::Incomplete`] if something could not be compared, and
    /// [`ErrorKind::NoSnapshot`] if there is none. An error of `found` ends the command
    /// and becomes [`ErrorKind::Failed`] with the same text. All other kinds are
    /// possible too.
    ///
    /// # Examples
    ///
    /// Save the first time, and later warn about files that everybody can write:
    ///
    /// ```no_run
    /// use metastore::{ErrorKind, Metastore, Property, Restore};
    ///
    /// let etc = Metastore::new("/etc", |message| eprintln!("{message}"));
    /// let result = etc.diff(&[], Restore::default(), |difference| {
    ///     // Such as `rw-rw-rw-`. With an access list, it would be an array.
    ///     let now = difference.now.as_ref().and_then(|mode| mode.as_str());
    ///     if difference.property == Property::Perms
    ///         && now.is_some_and(|mode| mode.chars().nth(7) == Some('w'))
    ///     {
    ///         println!("everybody can write {}", difference.path.display());
    ///     }
    ///     Ok(())
    /// });
    /// match result {
    ///     Err(err) if err.kind() == ErrorKind::NoSnapshot => etc.save(&[])?,
    ///     result => result?,
    /// };
    /// # Ok::<(), metastore::Error>(())
    /// ```
    pub fn diff(
        &self,
        paths: &[PathBuf],
        options: Restore,
        mut found: impl FnMut(Difference) -> io::Result<()>,
    ) -> std::result::Result<Outcome, Error> {
        self.run(paths, commands::Task::Diff(options, &mut found))
    }
    /// Restore the tree. Without paths, restore everything recorded.
    ///
    /// What this system does not support is skipped, and is no error.
    ///
    /// # Errors
    ///
    /// Nothing was changed if the kind is [`ErrorKind::Invalid`] or
    /// [`ErrorKind::NoSnapshot`]. With [`ErrorKind::Incomplete`], everything is done
    /// except what the messages name. After [`ErrorKind::Interrupted`] or
    /// [`ErrorKind::Failed`], part of the work can be done.
    pub fn restore(
        &self,
        paths: &[PathBuf],
        options: Restore,
    ) -> std::result::Result<Outcome, Error> {
        self.run(paths, commands::Task::Restore(options))
    }
    /// Write the snapshot, or what `save` would record for the given paths. The first
    /// line is the header, and each other line is JSON for one path.
    ///
    /// # Errors
    ///
    /// The kind is [`ErrorKind::NoSnapshot`] if there is none and no paths are given,
    /// [`ErrorKind::Invalid`] if it or a path is not valid, [`ErrorKind::Interrupted`],
    /// or [`ErrorKind::Failed`], also if `out` fails.
    pub fn dump(&self, paths: &[PathBuf], mut out: impl Write) -> std::result::Result<(), Error> {
        self.run(paths, commands::Task::Dump(&mut out)).map(drop)
    }
    fn run(&self, paths: &[PathBuf], task: commands::Task) -> std::result::Result<Outcome, Error> {
        let _listening = report::listen(self.messages.clone());
        let mut kind = None;
        commands::run(self, paths, task, &mut kind).map_err(|err| Error {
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
        })
    }
}

/// Why a command did not finish.
#[derive(Clone, Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}
/// What an [`Error`] means for the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The snapshot or the paths are not valid. Nothing was changed.
    Invalid,
    /// There is no snapshot yet. Call [`Metastore::save`] first.
    NoSnapshot,
    /// Some paths were refused and the messages name them. The others are done.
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
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}
