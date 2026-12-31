//! Accounts and their security identifiers (SIDs), such as `S-1-5-18`.
use super::{Local, checked, wide};
use crate::bytes::RawBytes;
use std::{
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NONE_MAPPED, ERROR_NOT_ALL_ASSIGNED, LUID},
    Security::{
        AdjustTokenPrivileges,
        Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
        GetTokenInformation, ImpersonateSelf, LookupAccountNameW, LookupAccountSidW, PSID,
        RevertToSelf, SE_PRIVILEGE_ENABLED, SecurityImpersonation, SidTypeDomain, SidTypeUser,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
};

// Unix numbers name nobody here.
pub fn user_name(_: u32) -> io::Result<Option<RawBytes>> {
    Ok(None)
}
pub fn group_name(_: u32) -> io::Result<Option<RawBytes>> {
    Ok(None)
}
pub fn user_id(_: &[u8]) -> io::Result<Option<u32>> {
    Ok(None)
}
pub fn group_id(_: &[u8]) -> io::Result<Option<u32>> {
    Ok(None)
}

/// # Safety
/// `sid` must point to a valid SID.
pub(super) unsafe fn text(sid: PSID) -> io::Result<String> {
    let mut out = Local(null_mut());
    // SAFETY: the caller vouches for `sid`. The answer ends with a zero and is
    // freed after it was copied.
    unsafe {
        checked(ConvertSidToStringSidW(sid, &mut out.0))?;
        let len = (0..).take_while(|&n| *out.0.add(n) != 0).count();
        let text = std::slice::from_raw_parts(out.0, len);
        String::from_utf16(text).map_err(io::Error::other)
    }
}
/// No account is not an error, a domain controller that does not answer is.
fn found(answer: i32) -> io::Result<bool> {
    match checked(answer) {
        Err(err) if err.raw_os_error() == Some(ERROR_NONE_MAPPED as i32) => Ok(false),
        answer => answer.map(|()| true),
    }
}
// Windows allows 256 units for a name and 68 bytes for a SID.
const UNITS: usize = 512;
type Text = [u16; UNITS];
/// The name of an account with its domain or computer, such as `CORP\alice`, and
/// whether it is a user. Everything else counts as a group.
pub fn name(sid: &str) -> io::Result<Option<(String, bool)>> {
    let mut raw = Local(null_mut());
    // SAFETY: the text ends with a zero and the answer is freed.
    checked(unsafe { ConvertStringSidToSidW(wide(sid)?.as_ptr(), &mut raw.0) })?;
    let (mut name, mut domain): (Text, Text) = ([0; UNITS], [0; UNITS]);
    let (mut names, mut domains, mut kind) = (UNITS as u32, UNITS as u32, 0);
    // SAFETY: both buffers have the size that is passed with them.
    if !found(unsafe {
        LookupAccountSidW(
            null(),
            raw.0,
            name.as_mut_ptr(),
            &mut names,
            domain.as_mut_ptr(),
            &mut domains,
            &mut kind,
        )
    })? {
        return Ok(None);
    }
    let text = |data: &Text, len| String::from_utf16(&data[..len as usize]);
    let name = text(&name, names).map_err(io::Error::other)?;
    let domain = text(&domain, domains).map_err(io::Error::other)?;
    let name = if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    };
    Ok(Some((name, kind == SidTypeUser)))
}
/// The SID that a name has on this computer.
pub fn sid(name: &str) -> io::Result<Option<String>> {
    let name = wide(name)?;
    let mut sid = [0_u64; 16];
    let mut domain: Text = [0; UNITS];
    let (mut size, mut domains, mut kind) = (size_of_val(&sid) as u32, UNITS as u32, 0);
    // SAFETY: both buffers have the size that is passed with them, and the call
    // fills the first one with a SID.
    unsafe {
        let answer = LookupAccountNameW(
            null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut size,
            domain.as_mut_ptr(),
            &mut domains,
            &mut kind,
        );
        // A computer or domain can have the name of a group on Unix.
        (found(answer)? && kind != SidTypeDomain)
            .then(|| text(sid.as_mut_ptr().cast()))
            .transpose()
    }
}
/// The SID of the user that runs this process.
pub fn current() -> io::Result<String> {
    // A TOKEN_USER and the longest SID need 84 bytes.
    let mut data = [0_u64; 16];
    let mut handle = null_mut();
    let mut len = 0;
    // SAFETY: the token is closed with `token`, and the buffer is aligned and
    // has the size that is passed.
    unsafe {
        checked(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut handle,
        ))?;
        let token = File::from_raw_handle(handle);
        checked(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            data.as_mut_ptr().cast(),
            size_of_val(&data) as u32,
            &mut len,
        ))?;
        text((*data.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

// The fixed numbers of these rights, from wdm.h.
/// See and set what is written to the log.
pub(super) const SECURITY: u32 = 8;
/// Read everything, as a backup has to.
pub(super) const BACKUP: u32 = 17;
pub(super) const TAKE_OWNERSHIP: u32 = 9;
/// Give files to others.
pub(super) const RESTORE: u32 = 18;
/// Gives this thread more rights while it is alive, if the user has them at all.
/// Administrators do, but they are off at first.
pub(super) struct Privileges {
    /// Whether the user has all of them.
    pub complete: bool,
}
impl Privileges {
    pub fn enable(rights: &[u32]) -> io::Result<Self> {
        // SAFETY: this gives the thread its own copy of the user's rights.
        checked(unsafe { ImpersonateSelf(SecurityImpersonation) })?;
        let mut thread = Self { complete: true };
        let mut handle = null_mut();
        // SAFETY: the token is closed with `token`. The list has the one
        // entry that it says.
        unsafe {
            checked(OpenThreadToken(
                GetCurrentThread(),
                TOKEN_ADJUST_PRIVILEGES,
                1,
                &mut handle,
            ))?;
            let token = File::from_raw_handle(handle);
            for &right in rights {
                let mut new = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    ..Default::default()
                };
                new.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                new.Privileges[0].Luid = LUID {
                    LowPart: right,
                    HighPart: 0,
                };
                // It also succeeds for a user without the right. The change
                // itself is refused then.
                checked(AdjustTokenPrivileges(
                    token.as_raw_handle(),
                    0,
                    &new,
                    0,
                    null_mut(),
                    null_mut(),
                ))?;
                let missing = Some(ERROR_NOT_ALL_ASSIGNED as i32);
                thread.complete &= io::Error::last_os_error().raw_os_error() != missing;
            }
        }
        Ok(thread)
    }
}
impl Drop for Privileges {
    fn drop(&mut self) {
        // SAFETY: the thread goes back to the rights of the process. Going on
        // with more than that would be worse than to stop.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

#[test]
fn accounts_lead_to_their_sid_and_back() -> io::Result<()> {
    // The names of these two depend on the language of Windows.
    for known in ["S-1-5-18", "S-1-5-32-544"] {
        let (name, _) = name(known)?.expect("a name");
        assert_eq!(sid(&name)?.as_deref(), Some(known), "{name}");
    }
    let me = current()?;
    let (name, user) = name(&me)?.expect("a name");
    assert!(user);
    assert_eq!(sid(&name)?, Some(me));
    assert_eq!(self::name("S-1-5-21-1-2-3-1001")?, None);
    assert_eq!(sid("nobody-has-this-name")?, None);
    let computer = std::env::var("COMPUTERNAME").map_err(io::Error::other)?;
    assert_eq!(sid(&computer)?, None, "{computer}");
    assert!(self::name("S-1-").is_err());
    Ok(())
}
