//! What Windows does, see "Windows" in DEVELOPMENT.md.
#[allow(unsafe_code)]
mod accounts;
#[allow(unsafe_code)]
pub mod flags;
pub mod lent_access;
#[allow(unsafe_code)]
pub mod native;
#[allow(unsafe_code)]
pub mod rules;
#[allow(unsafe_code)]
mod signals;
#[cfg(test)]
mod tests;
pub mod xattrs;

use crate::report::Unsupported;
use std::io;

fn later(what: &str) -> Box<dyn std::error::Error> {
    Unsupported(format!("{what} on Windows")).into()
}
/// Check the answer of a call that returns zero if it failed.
fn checked(answer: i32) -> io::Result<()> {
    match answer {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}
/// Check the answer of a call that returns the error itself.
fn status(code: u32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
/// Text with the zero at its end that Windows expects.
fn wide(text: &str) -> io::Result<Vec<u16>> {
    if text.contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in text"));
    }
    Ok(text.encode_utf16().chain([0]).collect())
}
/// Memory that Windows allocated for an answer.
struct Local<T>(*mut T);
impl<T> Drop for Local<T> {
    fn drop(&mut self) {
        // SAFETY: only memory that the caller has to free with LocalFree
        // enters this wrapper. A null pointer is allowed.
        #[allow(unsafe_code)]
        unsafe {
            windows_sys::Win32::Foundation::LocalFree(self.0.cast())
        };
    }
}
