//! What the BSDs and macOS do.
#[allow(unsafe_code)]
pub mod flags;
#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
mod freebsd_acl;
#[cfg(target_os = "freebsd")]
#[allow(unsafe_code)]
pub mod labels;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub mod macos_rules;
pub mod native;
#[cfg(any(target_os = "openbsd", target_os = "dragonfly"))]
pub mod no_rules;
#[allow(unsafe_code)]
mod sys;
#[allow(unsafe_code)]
pub mod xattrs;

#[cfg(target_os = "freebsd")]
pub use freebsd_acl::nfs4 as rules;
#[cfg(target_os = "macos")]
pub use macos_rules as rules;
#[cfg(any(target_os = "openbsd", target_os = "dragonfly"))]
pub use no_rules as rules;
