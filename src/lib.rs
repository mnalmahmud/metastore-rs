//! Save, compare and restore file metadata.
//!
//! [`Metastore`] names one tree and its snapshot. Its methods are the commands
//! of the program, so docs/manual.md and docs/snapshot-format.md also explain this
//! library.
//!
//! ```no_run
//! use metastore::{ErrorKind, Metastore, Restore};
//!
//! let etc = Metastore::new("/etc", |message| {
//!     eprintln!("{}: {message}", message.level)
//! });
//! etc.save(&[])?;
//! etc.diff(&[], Restore::default(), |difference| {
//!     println!("{} {}", difference.path.display(), difference.property);
//!     Ok(())
//! })?;
//! match etc.restore(&["ssh".into()], Restore::default()) {
//!     Err(err) if err.kind() == ErrorKind::Incomplete => println!("some changes were refused"),
//!     result => println!("{} files restored", result?.changed),
//! }
//! # Ok::<(), metastore::Error>(())
//! ```
#![deny(unsafe_code)]
#![warn(missing_docs)]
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
    /// `messages` receives everything worth telling the user. Errors do not repeat
    /// it, so do not discard it.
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
    pub fn save(&self, paths: &[PathBuf]) -> std::result::Result<Outcome, Error> {
        self.run(paths, commands::Task::Save)
    }
    /// Pass on each thing that [`Self::restore`] would change with these options, and
    /// change nothing. Without paths, compare
    /// everything recorded and look for files that are not.
    pub fn diff(
        &self,
        paths: &[PathBuf],
        options: Restore,
        mut found: impl FnMut(Difference) -> io::Result<()>,
    ) -> std::result::Result<Outcome, Error> {
        self.run(paths, commands::Task::Diff(options, &mut found))
    }
    /// Restore the tree. Without paths, restore everything recorded.
    pub fn restore(
        &self,
        paths: &[PathBuf],
        options: Restore,
    ) -> std::result::Result<Outcome, Error> {
        self.run(paths, commands::Task::Restore(options))
    }
    /// Write the snapshot, or what `save` would record for the given paths.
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
