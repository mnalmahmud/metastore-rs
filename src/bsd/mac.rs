//! Use file descriptors and one MAC element per call. Never modify the
//! filesystem's backing extattrs directly.
use crate::{
    Result, entry::Entry, fields::Fields, inspection::Notice, report::Unsupported,
    security::Label as Policy,
};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    fs::File,
    io,
    os::fd::AsRawFd,
    ptr,
};

/// The name of a label for the system.
fn short(policy: Policy) -> &'static str {
    let key = policy.key();
    key.strip_prefix("mac.").unwrap_or(key)
}
const POLICIES: [Policy; 3] = [Policy::Biba, Policy::Mls, Policy::Lomac];
type Raw = *mut c_void;
unsafe extern "C" {
    fn mac_is_present(name: *const c_char) -> i32;
    fn mac_prepare(out: *mut Raw, names: *const c_char) -> i32;
    fn mac_from_text(out: *mut Raw, value: *const c_char) -> i32;
    fn mac_to_text(label: Raw, out: *mut *mut c_char) -> i32;
    fn mac_get_fd(fd: i32, label: Raw) -> i32;
    fn mac_set_fd(fd: i32, label: Raw) -> i32;
    fn mac_free(label: Raw) -> i32;
}
struct Label(Raw);
impl Drop for Label {
    fn drop(&mut self) {
        // SAFETY: each successful constructor transfers one owned mac_t.
        unsafe {
            mac_free(self.0);
        }
    }
}
fn check(rc: i32) -> io::Result<()> {
    (rc == 0).ok_or_else(io::Error::last_os_error)
}
fn multilabel(file: &File) -> Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: fstatfs initializes the matching FreeBSD statfs on success.
    unsafe {
        check(libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()))?;
        Ok(stat.assume_init().f_flags & 0x04000000 != 0) // MNT_MULTILABEL
    }
}
fn read(file: &File, policy: Policy) -> Result<Option<Vec<u8>>> {
    let key = short(policy);
    let name = CString::new(key)?;
    let mut raw = ptr::null_mut();
    let mut output = ptr::null_mut();
    // SAFETY: the name and fd live throughout. The allocated label is
    // released by Drop and the separate text allocation by free.
    let bytes = unsafe {
        match mac_is_present(name.as_ptr()) {
            0 => return Ok(None),
            1 => (),
            _ => return Err(io::Error::last_os_error().into()),
        }
        check(mac_prepare(&mut raw, name.as_ptr()))?;
        let label = Label(raw);
        check(mac_get_fd(file.as_raw_fd(), label.0))?;
        check(mac_to_text(label.0, &mut output))?;
        let bytes = CStr::from_ptr(output).to_bytes().to_vec();
        libc::free(output.cast());
        bytes
    };
    let value = bytes
        .strip_prefix(key.as_bytes())
        .and_then(|v| v.strip_prefix(b"/"))
        .ok_or("unexpected MAC element")?;
    Ok(Some(value.to_vec()))
}
pub fn capture(
    file: &File,
    fields: Fields,
    e: &mut Entry,
    notices: &mut Vec<Notice>,
) -> Result<()> {
    if !multilabel(file)? {
        return Ok(());
    }
    for policy in POLICIES.into_iter().filter(|p| fields.contains(p.field())) {
        match read(file, policy) {
            Ok(value) => {
                let value = value.map(|value| (policy, Some(value.into())));
                e.security.labels.extend(value);
            }
            Err(err) if crate::report::denied(err.as_ref()) => {
                notices.push(Notice::Unreadable(policy.key()));
                e.unknown.set(policy.field(), true);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}
fn element(key: Policy, value: &[u8]) -> Result<CString> {
    if !POLICIES.contains(&key)
        || value.is_empty()
        || value.iter().any(|c| matches!(c, b',' | b'/'))
    {
        return Err("invalid FreeBSD MAC element".into());
    }
    Ok(CString::new([short(key).as_bytes(), b"/", value].concat())?)
}
/// The label now, if this file can have one.
pub fn live(file: &File, key: Policy) -> Result<Option<Vec<u8>>> {
    if !multilabel(file)? {
        return Err(Unsupported(format!("{} without a multilabel mount", key.key())).into());
    }
    // Without a value the policy is not active.
    let value = read(file, key)?.ok_or_else(|| Unsupported(key.key().into()))?;
    Ok(Some(value))
}
pub fn apply(file: &File, key: Policy, before: Option<&[u8]>, after: &[u8]) -> Result<()> {
    if !multilabel(file)? || read(file, key)?.as_deref() != before {
        return Err("MAC label changed".into());
    }
    let input = element(key, after)?;
    let mut raw = ptr::null_mut();
    // SAFETY: the input outlives parsing and the label outlives mac_set_fd.
    unsafe {
        check(mac_from_text(&mut raw, input.as_ptr()))?;
        let label = Label(raw);
        check(mac_set_fd(file.as_raw_fd(), label.0))?;
    }
    if read(file, key)?.as_deref() != Some(after) {
        return Err("MAC label verification failed".into());
    }
    Ok(())
}
#[test]
fn single_policy_only() {
    assert!(element(Policy::Biba, b"high").is_ok());
    for bad in [b"low,mls/high".as_slice(), b"low\0", b"", b"mls/high"] {
        assert!(element(Policy::Biba, bad).is_err());
    }
}
