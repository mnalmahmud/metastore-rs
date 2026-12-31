//! What the user is told about changes and refusals.
#![forbid(unsafe_code)]
use crate::snapshot::display;
use std::{cell::RefCell, path::Path, sync::Arc};
/// Who may do what others may not.
pub const ROOT: &str = if cfg!(windows) {
    "an administrator"
} else {
    "root"
};
pub fn entries(n: usize) -> String {
    format!("{n} {}", if n == 1 { "entry" } else { "entries" })
}
#[allow(dead_code)] // no system has all of them
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component {
    Owner,
    Group,
    Perms,
    /// What new files in a folder get.
    Default,
    Xattrs,
    Flags,
    Caps,
    Project,
    Time,
}
impl Component {
    /// The field of the snapshot that holds it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Owner if cfg!(windows) => "windows_owner",
            Self::Owner => "owner",
            Self::Group => "group",
            Self::Perms if cfg!(windows) => "windows_perms",
            Self::Perms => "perms",
            Self::Default => "default",
            Self::Xattrs => "xattrs",
            Self::Flags => "flags",
            Self::Caps => "caps",
            Self::Project => "project",
            Self::Time => "time",
        }
    }
}
/// Some paths were refused. Their messages were already reported.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Incomplete(pub String);

type Listener = Arc<dyn Fn(&str) + Send + Sync>;
thread_local! {
    // Cleanup code also has something to say and has no caller to tell.
    // Worker threads return their notices, so one per command is enough.
    static LISTENER: RefCell<Option<Listener>> = const { RefCell::new(None) };
}
/// Puts the previous listener back when the command ends.
pub struct Listening(Option<Listener>);
pub fn listen(listener: Listener) -> Listening {
    Listening(LISTENER.replace(Some(listener)))
}
impl Drop for Listening {
    fn drop(&mut self) {
        LISTENER.set(self.0.take());
    }
}
pub fn diagnostic(args: std::fmt::Arguments<'_>) {
    let listener = LISTENER.with_borrow(Clone::clone);
    if let Some(listener) = listener {
        listener(&args.to_string());
    }
}
/// Starts with `error: ` or `warning: `, like the messages of [`Summary`].
macro_rules! notice {
    ($($arg:tt)*) => { crate::report::diagnostic(format_args!($($arg)*)) };
}
pub(crate) use notice;

#[derive(Clone, Copy)]
pub enum Stage {
    Inspect,
    Aliases,
    Preflight,
    Create,
    Execute,
    Verify,
}
impl Stage {
    fn label(self) -> &'static str {
        match self {
            Self::Inspect => "cannot be checked",
            Self::Aliases => "the snapshot disagrees about its hard links",
            Self::Preflight => "cannot be changed",
            Self::Create => "cannot be created",
            Self::Execute => "not fully restored",
            Self::Verify => "cannot be checked after the change",
        }
    }
}

/// Nothing here can hold the value. Skipping it still counts as success.
#[derive(Debug, thiserror::Error)]
#[error("{0} not supported here")]
pub struct Unsupported(pub String);

pub fn denied(err: &(dyn std::error::Error + 'static)) -> bool {
    let kind = err.downcast_ref::<std::io::Error>().map(|e| e.kind());
    #[cfg(unix)]
    let kind = kind.or_else(|| Some(err.downcast_ref::<rustix::io::Errno>()?.kind()));
    kind == Some(std::io::ErrorKind::PermissionDenied)
}

/// Whether the filesystem has no such thing. Rust before 1.101 knows only one of
/// the two numbers that macOS and the BSDs use for that.
pub fn unsupported(err: &(dyn std::error::Error + 'static)) -> bool {
    let known = |e: &std::io::Error| {
        e.kind() == std::io::ErrorKind::Unsupported
            || cfg!(unix) && e.raw_os_error() == Some(libc::ENOTSUP)
    };
    #[cfg(unix)]
    if let Some(e) = err.downcast_ref::<rustix::io::Errno>() {
        return known(&(*e).into());
    }
    err.downcast_ref().is_some_and(known)
}

/// One property that was left as it was, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub component: Component,
    message: String,
}
impl Problem {
    pub fn new(component: Component, reason: impl std::fmt::Display) -> Self {
        Self {
            component,
            message: format!("{}: {reason}", component.label()),
        }
    }
    /// Nothing is known about the current value, so nothing was compared.
    pub fn unread(component: Component) -> Self {
        Self::new(component, "cannot be read, permission denied")
    }
    pub fn refused(component: Component, err: &(dyn std::error::Error + 'static)) -> Self {
        let denied = denied(err);
        match component {
            Component::Owner if denied => Self::new(component, format_args!("needs {ROOT}")),
            Component::Group if denied => {
                Self::new(component, "needs root or membership in the group")
            }
            _ => Self::new(component, err),
        }
    }
}
impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Count identical messages and print each once, even on an early return.
/// A single file is named. More are named only in verbose mode.
pub struct Summary {
    /// `error` for what was not done, `warning` for anything else.
    level: &'static str,
    verbose: bool,
    /// For each message, how many files there are and the last one.
    groups: RefCell<std::collections::BTreeMap<String, (usize, String)>>,
}
impl Summary {
    pub fn new(level: &'static str, verbose: bool) -> Self {
        Self {
            level,
            verbose,
            groups: Default::default(),
        }
    }
    pub fn add(&self, path: &Path, message: impl std::fmt::Display) {
        if self.verbose {
            return notice!("{}: {}: {message}", self.level, display(path));
        }
        let mut groups = self.groups.borrow_mut();
        let (count, last) = groups.entry(message.to_string()).or_default();
        let path = display(path);
        // The same file can have the same problem in more than one place.
        if *count == 0 || *last != path {
            (*count, *last) = (*count + 1, path);
        }
    }
}
impl Drop for Summary {
    fn drop(&mut self) {
        let level = self.level;
        for (message, (count, path)) in self.groups.get_mut() {
            if *count == 1 {
                notice!("{level}: {path}: {message}");
            } else {
                notice!("{level}: {count} files: {message}");
            }
        }
    }
}
pub struct Failures {
    messages: Summary,
    paths: std::collections::HashSet<std::path::PathBuf>,
}
impl Failures {
    pub fn new(verbose: bool) -> Self {
        Self {
            messages: Summary::new("error", verbose),
            paths: Default::default(),
        }
    }
    pub fn record(&mut self, path: &Path, stage: Stage, reason: impl std::fmt::Display) {
        self.add(path, format_args!("{}: {reason}", stage.label()));
    }
    pub fn problem(&mut self, path: &Path, problem: &Problem) {
        self.add(path, problem);
    }
    pub fn add(&mut self, path: &Path, message: impl std::fmt::Display) {
        self.messages.add(path, message);
        self.paths.insert(path.into());
    }
    pub fn count(&self) -> usize {
        self.paths.len()
    }
}
