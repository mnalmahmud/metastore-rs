//! What the user is told about changes and refusals.
#![forbid(unsafe_code)]
use crate::{difference::Property, snapshot::display};
use std::{
    cell::RefCell,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

/// What happened to a file, or to the command as a whole. It is shown as `PATH: TEXT`,
/// with the path as [`crate::escape`] writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Message {
    /// The file it is about, relative to the top of the tree, if it is about one.
    pub path: Option<PathBuf>,
    /// What there is to say, in one line. Files with the same problem have the same
    /// text, so they can be counted.
    pub text: String,
}
impl Message {
    pub(crate) fn new(path: Option<&Path>, text: impl fmt::Display) -> Self {
        Self {
            path: path.map(Into::into),
            text: text.to_string(),
        }
    }
}
impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(path) = &self.path {
            write!(f, "{}: ", display(path))?;
        }
        f.write_str(&self.text)
    }
}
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
    pub fn property(self) -> Property {
        match self {
            Self::Owner if cfg!(windows) => Property::WindowsOwner,
            Self::Owner => Property::Owner,
            Self::Group => Property::Group,
            Self::Perms if cfg!(windows) => Property::WindowsPerms,
            Self::Perms => Property::Perms,
            Self::Default => Property::Default,
            Self::Xattrs => Property::Xattrs,
            Self::Flags => Property::Flags,
            Self::Caps => Property::Caps,
            Self::Project => Property::Project,
            Self::Time => Property::Time,
        }
    }
    pub fn label(self) -> &'static str {
        self.property().as_str()
    }
}
/// Some paths were refused. Their messages were already reported.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Incomplete(pub String);

pub type Listener = Arc<dyn Fn(Message) + Send + Sync>;
struct Talk {
    listener: Listener,
    /// What was not done. The command passes it on in its error.
    failures: Vec<Message>,
}
thread_local! {
    // Cleanup code also has something to say and has no caller to tell.
    // Worker threads return their notices, so one per command is enough.
    static TALK: RefCell<Option<Talk>> = const { RefCell::new(None) };
}
/// Puts the previous listener back when the command ends.
pub struct Listening(Option<Talk>);
pub fn listen(listener: Listener) -> Listening {
    let failures = vec![];
    Listening(TALK.replace(Some(Talk { listener, failures })))
}
impl Listening {
    /// What failed so far.
    pub fn failures(&self) -> Vec<Message> {
        TALK.with_borrow_mut(|talk| talk.as_mut().map(|talk| std::mem::take(&mut talk.failures)))
            .unwrap_or_default()
    }
}
impl Drop for Listening {
    fn drop(&mut self) {
        TALK.set(self.0.take());
    }
}
/// Tell the caller at once about something that does not make the command fail.
pub fn warn(path: Option<&Path>, text: impl fmt::Display) {
    let listener = TALK.with_borrow(|talk| talk.as_ref().map(|talk| talk.listener.clone()));
    if let Some(listener) = listener {
        listener(Message::new(path, text));
    }
}
/// Something was not done, so the command does not succeed.
pub fn fail(path: Option<&Path>, text: impl fmt::Display) {
    let message = Message::new(path, text);
    TALK.with_borrow_mut(|talk| {
        if let Some(talk) = talk {
            // The same file can have the same problem in more than one place.
            let same = |m: &&Message| m.path == message.path;
            let mut earlier = talk.failures.iter().rev().take_while(same);
            if !earlier.any(|m| *m == message) {
                talk.failures.push(message);
            }
        }
    });
}

#[derive(Clone, Copy)]
pub enum Stage {
    Inspect,
    HardLinks,
    Preflight,
    Create,
    Execute,
    Verify,
}
impl Stage {
    fn label(self) -> &'static str {
        match self {
            Self::Inspect => "cannot be checked",
            Self::HardLinks => "the snapshot disagrees about its hard links",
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
    pub fn new(component: Component, reason: impl fmt::Display) -> Self {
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
impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Default)]
pub struct Failures {
    paths: std::collections::HashSet<PathBuf>,
}
impl Failures {
    pub fn record(&mut self, path: &Path, stage: Stage, reason: impl fmt::Display) {
        self.add(path, format_args!("{}: {reason}", stage.label()));
    }
    pub fn problem(&mut self, path: &Path, problem: &Problem) {
        self.add(path, problem);
    }
    pub fn add(&mut self, path: &Path, message: impl fmt::Display) {
        fail(Some(path), message);
        self.paths.insert(path.into());
    }
    pub fn count(&self) -> usize {
        self.paths.len()
    }
}
