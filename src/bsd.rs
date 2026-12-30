//! What the BSDs and macOS do.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub mod darwin;
#[allow(unsafe_code)]
pub mod flags;
#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
pub mod mac;
pub mod native;
#[cfg(any(target_os = "openbsd", target_os = "dragonfly"))]
pub mod no_rules;
#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
mod posix;
#[allow(unsafe_code)]
mod sys;
#[allow(unsafe_code)]
pub mod xattrs;

#[cfg(target_os = "macos")]
pub use darwin as rules;
#[cfg(any(target_os = "openbsd", target_os = "dragonfly"))]
pub use no_rules as rules;
#[cfg(target_os = "freebsd")]
pub use posix::nfs4 as rules;
