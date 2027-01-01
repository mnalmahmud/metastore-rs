//! Access lists (DACLs) and lists of what to write to the log (SACLs).
use super::{
    Local,
    accounts::{BACKUP, Privileges, RESTORE, SECURITY, TAKE_OWNERSHIP, current, text},
    checked, status, wide,
};
use crate::{
    Result,
    accounts::SystemAccounts,
    bytes::RawBytes,
    change::Change,
    identity::{Identity, Sid},
    native::{ACCESS_SYSTEM_SECURITY, Object, list, reopen_with},
    ordered::{Action, Dialect, Entry, ListChange, convert},
    permissions::{Controls, Permissions, Rule, Rules, Special, Subject},
};
use std::{fs::File, io, os::windows::io::AsRawHandle, ptr::null_mut, sync::OnceLock};
use windows_sys::Win32::Foundation::ERROR_PRIVILEGE_NOT_HELD;
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, ACL_REVISION_DS, AddAce,
    Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT, SetSecurityInfo,
    },
    DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    INHERITED_ACE, InitializeAcl, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PROTECTED_SACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SACL_SECURITY_INFORMATION,
    SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED, SE_SACL_PROTECTED,
    UNPROTECTED_DACL_SECURITY_INFORMATION, UNPROTECTED_SACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_LIST_DIRECTORY, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

/// The rules set on a file itself. What its folder passes on is left out.
#[derive(Debug, PartialEq, Eq)]
pub struct Acl {
    /// Whether these rules say what to write to the log.
    audit: bool,
    /// Nothing is taken from the folder.
    protected: bool,
    /// Each rule as Windows stores it. Without a list everyone may do anything,
    /// while an empty one lets in nobody.
    rules: Option<Vec<Vec<u8>>>,
}
impl Acl {
    /// What a new file normally has: only the rules of its folder.
    pub const INHERITED: Self = Self {
        audit: false,
        protected: false,
        rules: Some(vec![]),
    };
    /// Only this user, administrators and the system have access.
    fn private() -> io::Result<Self> {
        let descriptor = private_descriptor()?;
        // SAFETY: the descriptor is alive, and so is the list inside it.
        unsafe {
            let (mut present, mut default, mut list) = (0, 0, null_mut());
            checked(GetSecurityDescriptorDacl(
                descriptor.0,
                &mut present,
                &mut list,
                &mut default,
            ))?;
            Ok(Self::parse(descriptor.0, list, false)?.0)
        }
    }
    fn read(f: &File, audit: bool) -> io::Result<Self> {
        Ok(Self::load(f, audit)?.0)
    }
    /// The rules, and whether the file says which ones came from its folder.
    /// Windows guesses that for files on a new disk, partly from their owner.
    fn load(f: &File, audit: bool) -> io::Result<(Self, bool)> {
        let mut list = null_mut();
        let mut descriptor = Local(null_mut());
        // Only administrators may see audit rules, and must ask for it.
        let asked = audit
            .then(|| Privileges::enable(&[SECURITY, BACKUP]))
            .transpose()?;
        let again = audit.then(|| reopen_with(f, READ_CONTROL | ACCESS_SYSTEM_SECURITY));
        let again = again.transpose()?;
        let mut unused = null_mut();
        let (information, dacl, sacl) = match audit {
            true => (SACL_SECURITY_INFORMATION, &mut unused, &mut list),
            false => (DACL_SECURITY_INFORMATION, &mut list, &mut unused),
        };
        // SAFETY: `list` points into the descriptor, which is alive until the
        // rules have been copied.
        let found = unsafe {
            status(GetSecurityInfo(
                again.as_ref().unwrap_or(f).as_raw_handle(),
                SE_FILE_OBJECT,
                information,
                null_mut(),
                null_mut(),
                dacl,
                sacl,
                &mut descriptor.0,
            ))?;
            Self::parse(descriptor.0, list, audit)
        };
        drop(asked);
        found
    }
    /// # Safety
    /// Both must be valid, and `list` may be null.
    unsafe fn parse(
        descriptor: PSECURITY_DESCRIPTOR,
        list: *const ACL,
        audit: bool,
    ) -> io::Result<(Self, bool)> {
        let (mut control, mut revision) = (0, 0);
        // SAFETY: as the caller promises. GetAce checks the number, and each
        // rule begins with its size.
        unsafe {
            checked(GetSecurityDescriptorControl(
                descriptor,
                &mut control,
                &mut revision,
            ))?;
            let protection = if audit {
                SE_SACL_PROTECTED
            } else {
                SE_DACL_PROTECTED
            };
            let protected = control & protection != 0;
            let marked = control & (SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED) != 0;
            if list.is_null() {
                let rules = audit.then(Vec::new);
                return Ok((
                    Self {
                        audit,
                        protected,
                        rules,
                    },
                    marked,
                ));
            }
            let mut rules = vec![];
            for n in 0..(*list).AceCount {
                let mut ace = null_mut();
                checked(GetAce(list, n.into(), &mut ace))?;
                let header = &*ace.cast::<ACE_HEADER>();
                // The list for the log also holds integrity labels and the like.
                // Windows keeps those apart when somebody sets the rules.
                let ours = !audit || AUDITS.contains(&header.AceType);
                if ours && u32::from(header.AceFlags) & INHERITED_ACE == 0 {
                    let len = header.AceSize.into();
                    rules.push(std::slice::from_raw_parts(ace.cast::<u8>(), len).to_vec());
                }
            }
            let rules = Some(rules);
            Ok((
                Self {
                    audit,
                    protected,
                    rules,
                },
                marked,
            ))
        }
    }
    fn store(&self, f: &File) -> io::Result<()> {
        let mut list = vec![];
        if let Some(rules) = &self.rules {
            let len = size_of::<ACL>() + rules.iter().map(Vec::len).sum::<usize>();
            list.resize(len.div_ceil(4), 0_u32);
            let room = size_of_val(list.as_slice()) as u32;
            // SAFETY: the buffer is aligned and has the size that is passed,
            // and each rule is a whole one that `parse` copied.
            unsafe {
                checked(InitializeAcl(
                    list.as_mut_ptr().cast(),
                    room,
                    ACL_REVISION_DS,
                ))?;
                for rule in rules {
                    checked(AddAce(
                        list.as_mut_ptr().cast(),
                        ACL_REVISION_DS,
                        u32::MAX,
                        rule.as_ptr().cast(),
                        rule.len() as u32,
                    ))?;
                }
            }
        }
        let (information, access) = match (self.audit, self.protected) {
            (false, true) => (PROTECTED_DACL_SECURITY_INFORMATION, WRITE_DAC),
            (false, false) => (UNPROTECTED_DACL_SECURITY_INFORMATION, WRITE_DAC),
            (true, true) => (PROTECTED_SACL_SECURITY_INFORMATION, ACCESS_SYSTEM_SECURITY),
            (true, false) => (
                UNPROTECTED_SACL_SECURITY_INFORMATION,
                ACCESS_SYSTEM_SECURITY,
            ),
        };
        let list = match self.rules {
            Some(_) => list.as_ptr().cast(),
            None => null_mut::<ACL>().cast_const(),
        };
        let none = null_mut::<ACL>().cast_const();
        let (which, dacl, sacl) = match self.audit {
            true => (SACL_SECURITY_INFORMATION, none, list),
            false => (DACL_SECURITY_INFORMATION, list, none),
        };
        let asked = self.audit.then(|| Privileges::enable(&[SECURITY, BACKUP]));
        let asked = asked.transpose()?;
        let f = reopen_with(f, READ_CONTROL | access)?;
        // SAFETY: the list is null or valid. This call adds what the folder above
        // passes on. For access rules it also renews what the files below take
        // from this one. Without that they would keep the access that the folder
        // gave them before.
        let answer = status(unsafe {
            SetSecurityInfo(
                f.as_raw_handle(),
                SE_FILE_OBJECT,
                which | information,
                null_mut(),
                null_mut(),
                dacl,
                sacl,
            )
        });
        drop(asked);
        answer
    }
    pub fn again(&self, f: &File, dir: bool) -> Result<Self> {
        Self::observe(f, dir, self.audit)
    }
    pub fn write(&self, f: &File, dir: bool) -> Result<()> {
        self.store(f)?;
        if self.audit && dir && !renew_below(f)? {
            let message = "audit rules changed, but not for everything in the folder";
            return Err(message.into());
        }
        Ok(())
    }
}
/// Windows passes new access rules of a folder on by itself, but not its audit
/// rules. Setting a file's own rules once more makes it take those of its folder.
/// Return whether that worked for everything below. An administrator may also set
/// audit rules in a folder that shows them nothing.
fn renew_below(dir: &File) -> Result<bool> {
    let open = |f: &File| -> io::Result<File> {
        let _asked = Privileges::enable(&[BACKUP])?;
        reopen_with(f, FILE_LIST_DIRECTORY)
    };
    let inspect = |folder: &File, name: &[u8]| -> io::Result<Object> {
        let _asked = Privileges::enable(&[BACKUP])?;
        Object::inspect(folder, crate::native::listed(name).as_ref())
    };
    let mut complete = true;
    let mut folders = vec![open(dir)?];
    while let Some(folder) = folders.pop() {
        let mut names = vec![];
        let listed = list(&folder, |name, _| {
            names.push(name.to_vec());
            Ok(true)
        });
        complete &= listed.is_ok();
        for name in names {
            let mut renew = || -> Result<()> {
                let obj = inspect(&folder, &name)?;
                // Never go through a link or junction.
                if !(obj.meta.is_dir() || obj.meta.is_file()) {
                    return Ok(());
                }
                let own = Acl::read(&obj.handle, true)?;
                if own.protected {
                    return Ok(());
                }
                own.store(&obj.handle)?;
                if obj.meta.is_dir() {
                    folders.push(open(&obj.handle)?);
                }
                Ok(())
            };
            crate::signals::Interrupts::check()?;
            complete &= renew().is_ok();
        }
    }
    crate::signals::Interrupts::check()?;
    Ok(complete)
}
/// For a new file that only this user, administrators and the system can use.
pub(super) fn private_descriptor() -> io::Result<Local<core::ffi::c_void>> {
    let rules = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})", current()?);
    let mut out = Local(null_mut());
    // SAFETY: the text ends with a zero, and the answer is freed.
    checked(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(&rules)?.as_ptr(),
            SDDL_REVISION_1,
            &mut out.0,
            null_mut(),
        )
    })?;
    Ok(out)
}
/// The rules of the snapshot, or none if it is private. That is what mode 600
/// says, the only one that `native` knows for a file.
pub fn current_acl(f: &File) -> Result<Option<Acl>> {
    let acl = Acl::read(f, false)?;
    Ok((acl != Acl::private()?).then_some(acl))
}
pub fn clear(f: &File) -> Result<()> {
    Ok(Acl::private()?.store(f)?)
}
/// Whether this object can hold the recorded access and audit rules as they are.
pub fn direct(_: &Permissions, _: &Object) -> Result<(bool, bool)> {
    Ok((true, true))
}
pub fn capture(obj: &Object, a: &SystemAccounts) -> Result<Option<Permissions>> {
    let dir = obj.meta.is_dir();
    Ok(Some(Permissions {
        access: Some(Acl::observe(obj.view()?, dir, false)?.describe(dir, a)?),
        ..Permissions::default()
    }))
}
/// The audit rules, or none if this user may not see them.
pub fn audit(obj: &Object, a: &SystemAccounts) -> Result<Option<Rules>> {
    let dir = obj.meta.is_dir();
    match observe_audit(obj)? {
        Some(acl) => acl.describe(dir, a).map(Some),
        None => Ok(None),
    }
}
fn observe_audit(obj: &Object) -> Result<Option<Acl>> {
    // Every file asks, and the user does not change.
    static ALLOWED: OnceLock<bool> = OnceLock::new();
    let held = || Privileges::enable(&[SECURITY]).is_ok_and(|asked| asked.complete);
    if !*ALLOWED.get_or_init(held) {
        return Ok(None);
    }
    // On a network drive the other computer decides.
    let refused = |err: &(dyn std::error::Error + 'static)| {
        let missing = Some(ERROR_PRIVILEGE_NOT_HELD as i32);
        let code = err.downcast_ref::<io::Error>().map(io::Error::raw_os_error);
        crate::report::denied(err) || code == Some(missing)
    };
    match Acl::observe(obj.view()?, obj.meta.is_dir(), true) {
        Err(err) if refused(err.as_ref()) => Ok(None),
        acl => acl.map(Some),
    }
}
/// Whether two policies set the same rules, whatever the accounts are called.
pub fn equal(a: &Permissions, b: &Permissions, dir: bool, names: &SystemAccounts) -> Result<bool> {
    let access = |v: &Permissions| Acl::compile(accesses(v)?, dir, false, names);
    let none = Rules::default();
    let audit = |v: &Permissions| {
        let rules = v.audit.as_ref().unwrap_or(&none);
        Acl::compile(rules, dir, true, names)
    };
    Ok(access(a)? == access(b)? && audit(a)? == audit(b)?)
}
fn accesses(v: &Permissions) -> Result<&Rules> {
    let rules = v.access.as_ref();
    Ok(rules.ok_or("these are not rules of Windows")?)
}
pub fn plan(obj: &Object, v: &Permissions, a: &SystemAccounts, _: u32) -> Result<Vec<Change>> {
    let dir = obj.meta.is_dir();
    let before = Acl::observe(obj.view()?, dir, false)?;
    let after = Acl::compile(accesses(v)?, dir, false, a)?;
    let change = ListChange::new(before, after, dir);
    Ok(change.map(Change::Rules).into_iter().collect())
}
/// Apart from the access rules, as only administrators can do this.
pub fn plan_audit(obj: &Object, rules: &Rules, a: &SystemAccounts) -> Result<Option<Change>> {
    let dir = obj.meta.is_dir();
    let before = observe_audit(obj)?.ok_or("only administrators can see them")?;
    let change = ListChange::new(before, Acl::compile(rules, dir, true, a)?, dir);
    Ok(change.map(Change::Audit))
}
type Row = Entry<Sid>;
const INHERIT_ONLY: u32 = 8;
// Kinds of rules, from winnt.h.
const AUDIT: u8 = 2;
const AUDITS: [u8; 4] = [AUDIT, 7, 13, 15];
/// Where `ordered` has the events that Windows keeps two bits higher.
const EVENTS: u32 = 48;
/// Rights that stand for several others, which Windows puts in their place when
/// it uses a rule: all, read, write and execute.
const GENERIC: [(u32, u32); 4] = [
    (1 << 28, FILE_ALL_ACCESS),
    (1 << 31, FILE_GENERIC_READ),
    (1 << 30, FILE_GENERIC_WRITE),
    (1 << 29, FILE_GENERIC_EXECUTE),
];
/// A rule that this program cannot write back, so it cannot describe it either.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Odd(String);
/// Read one stored rule: its type, flags, size, rights and account. A rule that
/// is only for new files, where there can be none, says nothing.
fn decode(raw: &[u8], dir: bool) -> Result<Option<Row>> {
    let Some((&[kind, flags, _, _, a, b, c, d], account)) = raw.split_first_chunk() else {
        return Err("short access rule".into());
    };
    let action = match kind {
        0 => Action::Allow,
        1 => Action::Deny,
        AUDIT => Action::Audit,
        // Such as one with a condition.
        _ => return Err(Odd(format!("access rules of type {kind} are not supported")).into()),
    };
    let mut flags = u32::from(flags);
    let mut events = 0;
    if action == Action::Audit {
        events = flags >> 2 & EVENTS;
        flags &= !(EVENTS << 2);
        if events == 0 {
            return Ok(None);
        }
    }
    if flags & !15 != 0 {
        return Err(Odd("unknown flags on an access rule".into()).into());
    }
    if !dir || flags & 3 == 0 {
        if flags & INHERIT_ONLY != 0 {
            return Ok(None);
        }
        flags = 0;
    }
    let mut mask = u32::from_le_bytes([a, b, c, d]);
    for (generic, rights) in GENERIC {
        if mask & generic != 0 {
            mask = mask & !generic | rights;
        }
    }
    Ok(Some(Entry {
        principal: Sid::from_bytes(account)?,
        action,
        mask: convert(mask, false).map_err(|err| Odd(err.to_string()))?,
        flags: flags | events,
    }))
}
fn encode(row: &Row) -> Result<Vec<u8>> {
    let account = row.principal.to_bytes();
    let kind = match row.action {
        Action::Allow => 0,
        Action::Deny => 1,
        Action::Audit => AUDIT,
        Action::Alarm => return Err("Windows has no alarm rules".into()),
    };
    let flags = row.flags & 15 | (row.flags & EVENTS) << 2;
    let len = u16::try_from(8 + account.len())?.to_le_bytes();
    let mut raw = vec![kind, u8::try_from(flags)?, len[0], len[1]];
    raw.extend(convert(row.mask, true)?.to_le_bytes());
    raw.extend(account);
    Ok(raw)
}
impl Acl {
    /// The rules in the one form that `compile` also gives.
    fn observe(f: &File, dir: bool, audit: bool) -> Result<Self> {
        let live = Self::read(f, audit)?;
        let Some(rules) = live.rules else {
            // No list at all has the same meaning as this rule.
            let everyone = Entry {
                principal: Sid::new("S-1-1-0".into())?,
                action: Action::Allow,
                mask: convert(FILE_ALL_ACCESS, false)?,
                flags: 0,
            };
            return Self::new(false, true, vec![everyone]);
        };
        let rows = rules.iter().filter_map(|raw| decode(raw, dir).transpose());
        Self::new(audit, live.protected, rows.collect::<Result<_>>()?)
    }
    fn new(audit: bool, protected: bool, rows: Vec<Row>) -> Result<Self> {
        let rules: Vec<Vec<u8>> = rows.iter().map(encode).collect::<Result<_>>()?;
        let len = size_of::<ACL>() + rules.iter().map(Vec::len).sum::<usize>();
        if len > u16::MAX.into() {
            return Err("more than the 64 KiB of rules that Windows can hold".into());
        }
        Ok(Self {
            audit,
            protected,
            rules: Some(rules),
        })
    }
    pub(super) fn compile(
        rules: &Rules,
        dir: bool,
        audit: bool,
        a: &SystemAccounts,
    ) -> Result<Self> {
        let rows = Dialect::Nfs4.compile_rows(dir, &rules.rows, |row| account(&row.subject, a))?;
        Self::new(audit, rules.controls == Controls::CLOSED, rows)
    }
    fn describe(&self, dir: bool, a: &SystemAccounts) -> Result<Rules> {
        let rule = |raw: &Vec<u8>| -> Result<Option<Rule>> {
            let Some(row) = decode(raw, dir)? else {
                return Ok(None);
            };
            let subject = subject(row.principal, a)?;
            Dialect::Nfs4
                .decode(subject, row.action, row.mask, row.flags)
                .map(Some)
        };
        let rows = self.rules.iter().flatten().map(rule);
        Ok(Rules {
            rows: rows.filter_map(Result::transpose).collect::<Result<_>>()?,
            controls: if self.protected {
                Controls::CLOSED
            } else {
                Controls::default()
            },
        })
    }
}
/// How an account is recorded, and whether it is a user. An unknown one counts
/// as a user.
pub fn identity(sid: Sid, a: &SystemAccounts) -> Result<(Identity, bool)> {
    let known = a.sid_name_checked(sid.as_str())?;
    let user = known.as_ref().is_none_or(|(_, user)| *user);
    let name = known.map(|(name, _)| RawBytes::from(name.as_bytes()).try_into());
    let name = name.transpose()?;
    Ok((Identity::Windows { name, sid }, user))
}
fn subject(sid: Sid, a: &SystemAccounts) -> Result<Subject> {
    let same = |(_, who): &(&str, Special)| who.sid() == Some(sid.as_str());
    if let Some((_, who)) = Special::ALL.into_iter().find(same) {
        return Ok(Subject::Special(who));
    }
    let (id, user) = identity(sid, a)?;
    Ok(if user {
        Subject::User(id)
    } else {
        Subject::Group(id)
    })
}
fn account(subject: &Subject, a: &SystemAccounts) -> Result<Sid> {
    match subject {
        Subject::Special(who) => Sid::new(who.sid().ok_or("unknown on Windows")?.into()),
        Subject::User(id) | Subject::Group(id) => resolve(id, a),
        Subject::Uuid(_) => Err("an account of another system".into()),
    }
}
/// The number counts if this computer knows it, and otherwise the name. Local
/// accounts have other numbers on every computer.
pub fn resolve(id: &Identity, a: &SystemAccounts) -> Result<Sid> {
    let Identity::Windows { name, sid } = id else {
        return Err("an account of another system".into());
    };
    if let Some(name) = name
        && a.sid_name_checked(sid.as_str())?.is_none()
        && let Some(here) = a.sid_checked(str::from_utf8(name.as_bytes())?)?
    {
        return Sid::new(here);
    }
    Ok(sid.clone())
}

pub fn owner(f: &File) -> Result<Sid> {
    let mut owner = null_mut();
    let mut descriptor = Local(null_mut());
    // SAFETY: `owner` points into the descriptor, which is alive until the
    // account has been copied.
    unsafe {
        status(GetSecurityInfo(
            f.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor.0,
        ))?;
        if owner.is_null() {
            return Err("the file has no owner".into());
        }
        Sid::new(text(owner)?)
    }
}
pub fn plan_owner(obj: &Object, id: &Identity, a: &SystemAccounts) -> Result<Vec<Change>> {
    let (before, after) = (owner(obj.view()?)?, resolve(id, a)?);
    let change = (before != after).then_some(Change::WindowsOwner(before, after));
    Ok(change.into_iter().collect())
}
pub fn set_owner(f: &File, before: &Sid, after: &Sid) -> Result<()> {
    if owner(f)? != *before {
        return Err("owner changed".into());
    }
    let bytes = after.to_bytes();
    // The numbers inside must start at a multiple of four.
    let mut sid = vec![0_u32; bytes.len().div_ceil(4)];
    for (to, from) in sid.iter_mut().zip(bytes.as_chunks().0) {
        *to = u32::from_ne_bytes(*from);
    }
    let _privileges = Privileges::enable(&[TAKE_OWNERSHIP, RESTORE])?;
    // With another owner the guess would be another one.
    let (rules, marked) = Acl::load(f, false)?;
    if !marked {
        rules.store(f)?;
    }
    let writer = reopen_with(f, WRITE_OWNER)?;
    // SAFETY: the account is a whole one, aligned and alive.
    status(unsafe {
        SetSecurityInfo(
            writer.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            sid.as_mut_ptr().cast(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    })?;
    if owner(f)? != *after {
        return Err("owner verification failed".into());
    }
    Ok(())
}

#[test]
fn a_list_that_is_too_long_is_refused_by_name() -> Result<()> {
    let row = || -> Result<Row> {
        Ok(Entry {
            principal: Sid::new("S-1-1-0".into())?,
            action: Action::Allow,
            mask: convert(FILE_GENERIC_READ, false)?,
            flags: 0,
        })
    };
    // Each rule needs 20 bytes and the list 8 more. Leave some room, as the owner
    // and group can count too.
    let list = |n| Acl::new(false, true, (0..n).map(|_| row()).collect::<Result<_>>()?);
    let file = tempfile::NamedTempFile::new()?;
    list(3200)?.store(file.as_file())?;
    assert!(list(3277).unwrap_err().to_string().contains("64 KiB"));
    Ok(())
}
#[test]
fn a_rule_with_a_condition_does_not_stop_save() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let at = |name: &str| dir.path().join(name);
    for name in ["a", "b"] {
        std::fs::write(at(name), b"x")?;
    }
    // Everyone may read, under an empty condition.
    let mut raw = vec![9, 0, 24, 0];
    raw.extend(FILE_GENERIC_READ.to_le_bytes());
    raw.extend(Sid::new("S-1-1-0".into())?.to_bytes());
    raw.extend(b"artx");
    let odd = Acl {
        audit: false,
        protected: false,
        rules: Some(vec![raw]),
    };
    let snapshot = |rows: &str| {
        let text = format!("{{\"metastore\":1}}\n{rows}");
        std::fs::write(at(".metadata"), text)
    };
    // Permissions of Unix would otherwise be converted and put in its place.
    snapshot("{\"path\":\"a\",\"type\":\"file\",\"perms\":\"rw-------\"}\n")?;
    let root = crate::native::open_directory(dir.path())?;
    let read =
        || Acl::read(Object::inspect(&root, "a".as_ref())?.view()?, false).map_err(Into::into);
    odd.store(Object::inspect(&root, "a".as_ref())?.view()?)?;
    let before: Result<Acl> = read();
    let before = before?;
    assert_eq!(before.rules, odd.rules);
    let notes = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let notices = notes.clone();
    let m = crate::Metastore::new(dir.path(), move |text| {
        notices.lock().unwrap().push(text.to_string())
    });
    m.save(&[])?;
    let text = std::fs::read_to_string(at(".metadata"))?;
    let rows: Vec<_> = text.lines().collect();
    assert_eq!(rows.len(), 4, "{text}");
    // The line did not mention the first two, and Windows cannot tell.
    let unknown = r#""unknown":["xattrs.user","caps","windows_perms"]"#;
    assert!(rows[2].contains(unknown), "{text}");
    assert!(!rows[3].contains("perms"), "{text}");
    let said = notes.lock().unwrap().join("\n");
    assert!(said.contains("a: access list: not saved"), "{said}");
    m.read()?
        .diff(&[], &Default::default(), |d| panic!("{d:?}"))?;
    m.read()?.restore(&[], &Default::default())?;
    let after: Result<Acl> = read();
    assert_eq!(after?, before);
    Ok(())
}
