//! Account lookups through the C library.
use crate::bytes::RawBytes;
use std::{
    ffi::{CStr, CString, c_char, c_int},
    io,
    mem::MaybeUninit,
};

#[cfg_attr(not(any(target_env = "musl", test)), allow(dead_code))]
enum Key<'a> {
    Id(u32),
    Name(&'a [u8]),
}

/// Ask the system's getent about an account that a static build cannot see.
/// Only that program can load account services such as LDAP or SSSD.
#[cfg(any(target_env = "musl", test))]
fn getent(program: &str, database: &str, key: Key) -> io::Result<Option<(RawBytes, u32)>> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt, process::Command};
    let out = match Command::new(program)
        // Not all of them look for options after the name of the database.
        .args(["--", database])
        .arg(match key {
            Key::Id(id) => id.to_string().into(),
            Key::Name(name) => OsStr::from_bytes(name).to_owned(),
        })
        .stdin(std::process::Stdio::null())
        .output()
    {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        out => out?,
    };
    match out.status.code() {
        Some(0) => (),
        Some(2) => return Ok(None),
        _ => {
            let status = out.status;
            return Err(io::Error::other(format!("{program} {database}: {status}")));
        }
    }
    let mut fields = out.stdout.split(|&b| b == b':');
    let name = fields.next().unwrap_or_default().to_vec();
    let id = fields.nth(1).and_then(|id| str::from_utf8(id).ok());
    let id = id
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| io::Error::other(format!("{program} {database}: invalid answer")))?;
    // It takes a name made of digits for a number, so check what it found.
    let found = match key {
        Key::Id(wanted) => id == wanted,
        Key::Name(wanted) => name == wanted,
    };
    Ok(found.then(|| (name.into(), id)))
}

/// Reentrant account lookup: absent accounts and service failures stay distinct.
fn lookup_result<T>(
    database: &str,
    _key: Key,
    call: impl Fn(*mut T, *mut c_char, usize, *mut *mut T) -> c_int,
    fields: impl Fn(&T) -> (*const c_char, u32),
) -> io::Result<Option<(RawBytes, u32)>> {
    let mut size = 1024;
    loop {
        let mut record = MaybeUninit::<T>::uninit();
        let mut buf = vec![0 as c_char; size];
        let mut result = std::ptr::null_mut();
        let rc = call(
            record.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        );
        if rc == libc::ERANGE && size < 1 << 20 {
            size *= 4;
            continue;
        }
        // Tiny containers have no such file. Otherwise this can also come from an
        // account service that is down, which is not the same as no account.
        let no_file = || !std::path::Path::new("/etc").join(database).exists();
        if rc != 0 && !(rc == libc::ENOENT && no_file()) {
            let err = io::Error::from_raw_os_error(rc);
            return Err(io::Error::new(
                err.kind(),
                format!("account lookup failed: {err}"),
            ));
        }
        if rc != 0 || result.is_null() {
            #[cfg(target_env = "musl")]
            return getent("/usr/bin/getent", database, _key);
            #[cfg(not(target_env = "musl"))]
            return Ok(None);
        }
        // SAFETY: on success `result` points at `record`, whose strings
        // point into `buf`, both still alive here.
        let (name, id) = fields(unsafe { &*result });
        if name.is_null() {
            return Err(io::Error::other("account service returned a null name"));
        }
        let name = unsafe { CStr::from_ptr(name) }.to_bytes().to_vec();
        return Ok(Some((RawBytes::from(name), id)));
    }
}

fn passwd_fields(p: &libc::passwd) -> (*const c_char, u32) {
    (p.pw_name, p.pw_uid)
}

fn group_fields(g: &libc::group) -> (*const c_char, u32) {
    (g.gr_name, g.gr_gid)
}

fn name(record: io::Result<Option<(RawBytes, u32)>>) -> io::Result<Option<RawBytes>> {
    Ok(record?.map(|(name, _)| name))
}
fn id(record: io::Result<Option<(RawBytes, u32)>>) -> io::Result<Option<u32>> {
    Ok(record?.map(|(_, id)| id))
}
fn text(name: &[u8]) -> io::Result<CString> {
    CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in account name"))
}
pub fn user_name(uid: u32) -> io::Result<Option<RawBytes>> {
    // SAFETY: lookup_result owns the record and all buffers.
    let call = |r: *mut _, b, n, out: *mut _| unsafe { libc::getpwuid_r(uid, r, b, n, out) };
    name(lookup_result("passwd", Key::Id(uid), call, passwd_fields))
}
pub fn group_name(gid: u32) -> io::Result<Option<RawBytes>> {
    // SAFETY: lookup_result owns the record and all buffers.
    let call = |r: *mut _, b, n, out: *mut _| unsafe { libc::getgrgid_r(gid, r, b, n, out) };
    name(lookup_result("group", Key::Id(gid), call, group_fields))
}
pub fn user_id(name: &[u8]) -> io::Result<Option<u32>> {
    let c = text(name)?;
    // SAFETY: lookup_result owns the record and all buffers.
    let call = |r: *mut _, b, n, out: *mut _| unsafe { libc::getpwnam_r(c.as_ptr(), r, b, n, out) };
    id(lookup_result(
        "passwd",
        Key::Name(name),
        call,
        passwd_fields,
    ))
}
pub fn group_id(name: &[u8]) -> io::Result<Option<u32>> {
    let c = text(name)?;
    // SAFETY: lookup_result owns the record and all buffers.
    let call = |r: *mut _, b, n, out: *mut _| unsafe { libc::getgrnam_r(c.as_ptr(), r, b, n, out) };
    id(lookup_result("group", Key::Name(name), call, group_fields))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn getent_keeps_absence_and_failure_apart() {
        let program = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/bin/getent");
        let ask = |database, key: &str| getent(program, database, Key::Name(key.as_bytes()));
        let alice = Some((RawBytes::from(b"alice".to_vec()), 70001));
        assert_eq!(ask("passwd", "alice").unwrap(), alice);
        assert_eq!(getent(program, "passwd", Key::Id(70001)).unwrap(), alice);
        assert_eq!(ask("passwd", "70001").unwrap(), None);
        assert_eq!(ask("group", "staff").unwrap().unwrap().1, 70002);
        assert_eq!(ask("passwd", "nobody-here").unwrap(), None);
        assert!(ask("group", "broken").is_err());
        assert!(ask("group", "offline").is_err());
        let absent = getent("/nonexistent/getent", "passwd", Key::Id(70001));
        assert_eq!(absent.unwrap(), None);
    }
}
