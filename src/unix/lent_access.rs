//! Temporary owner rights, used only by restore. Every grant puts the old mode
//! back before permanent changes to the same object, also on early exits.
use crate::{
    Result,
    attributes::Attributes,
    change::Change,
    native::{Object, attribute, change_mode},
    permission_plan::ACCESS,
    report::{denied, fail},
};
use std::{fs::File, os::unix::fs::MetadataExt};

pub struct LentAccess {
    file: File,
    mode: u32,
    active: bool,
    acl: Option<Vec<u8>>,
}
impl LentAccess {
    pub fn finish(&mut self) -> Result<()> {
        // On FreeBSD this run may have given a folder its recorded rules already, for
        // what is made in it. They replaced the temporary mode, so there is nothing
        // to take back, and the old mode could lock this run out again.
        if self.active && attribute(&self.file, ACCESS)?.is_some_and(|acl| acl.is_empty()) {
            self.active = false;
            return Ok(());
        }
        change_mode(&self.file, self.mode)?;
        if self.file.metadata()?.mode() & 0o7777 != self.mode {
            return Err("temporary access cleanup verification failed".into());
        }
        if attribute(&self.file, ACCESS)? != self.acl {
            return Err("temporary access changed the access ACL".into());
        }
        self.active = false;
        Ok(())
    }
}
impl Drop for LentAccess {
    fn drop(&mut self) {
        if self.active
            && let Err(e) = self.finish()
        {
            let text = format_args!("cannot take back temporary access: {e}");
            fail(None, text);
        }
    }
}
/// Whether chmod by this process keeps the set-group-ID bit.
fn member(gid: u32) -> bool {
    rustix::process::getegid().as_raw() == gid
        || rustix::process::getgroups()
            .is_ok_and(|groups| groups.iter().any(|group| group.as_raw() == gid))
}
/// Give the owner more rights until the returned guard finishes. Refuse any
/// object where a chmod could lose something that chmod cannot put back.
pub fn grant(obj: &Object, rights: u32) -> Result<LentAccess> {
    let m = obj.now()?;
    if !(m.is_file() || m.is_dir())
        || m.mode & 0o4000 != 0
        || m.mode & 0o2000 != 0 && !(m.is_dir() && member(m.gid))
        || m.mode & rights == rights
        || m.uid != rustix::process::geteuid().as_raw()
    {
        return Err("cannot safely obtain owner access".into());
    }
    let mode = m.mode & 0o7777;
    crate::signals::Interrupts::check()?;
    let file = obj.hold()?;
    // chmod of the owner class on a POSIX ACL leaves the mask and all
    // latent named grants intact. Refuse ordered ACLs and integrity labels.
    let acl = attribute(&file, ACCESS)?;
    if let Some(bytes) = &acl {
        let classes = crate::permission_plan::decode_acl(bytes, None)?;
        if classes.stat_mode() != mode & 0o777 {
            return Err("access ACL disagrees with the observed mode".into());
        }
    }
    #[cfg(target_os = "linux")]
    for key in [
        "system.nfs4_acl",
        "system.nfs4_dacl",
        "system.nfs4_sacl",
        crate::security::CAPABILITY,
        "security.ima",
        "security.evm",
    ] {
        if !matches!(attribute(&file, key), Ok(None)) {
            return Err(format!("cannot establish absence of {key}").into());
        }
    }
    let mut lent = LentAccess {
        file,
        mode,
        active: false,
        acl,
    };
    change_mode(&lent.file, mode | rights)?;
    lent.active = true;
    Ok(lent)
}
pub fn open_with_lent_access(obj: &Object) -> Result<File> {
    match obj.reopen() {
        Ok(f) => return Ok(f),
        Err(err) if denied(&err) => (),
        Err(err) => return Err(err.into()),
    }
    if obj.now()?.mode != obj.meta.mode {
        return Err("mode changed".into());
    }
    let mut lent = grant(obj, 0o400)?;
    let result = obj.reopen().map_err(Into::into);
    crate::execution::combine_errors(result, lent.finish())
}
/// Changing a user attribute needs read and write permission even for the
/// owner, and adding a name needs write permission on the directory.
pub fn with_write<T>(obj: &Object, change: impl Fn() -> Result<T>) -> Result<T> {
    let refused = match change() {
        Err(err) if denied(err.as_ref()) => err,
        result => return result,
    };
    let Ok(mut lent) = grant(obj, 0o600) else {
        return Err(refused);
    };
    let result = change();
    crate::execution::combine_errors(result, lent.finish())
}
/// Reading an attribute needs read permission on the file itself, even
/// through an open descriptor. Only an object prepared for restore may get it.
pub fn plan_attributes(obj: &Object, wanted: &Attributes) -> Result<Vec<Result<Vec<Change>>>> {
    let f = obj.view()?;
    let parts = crate::xattrs::plan(f, wanted);
    let refused = |part: &Result<_>| part.as_ref().is_err_and(|err| denied(err.as_ref()));
    if !obj.for_restore || !parts.iter().any(refused) {
        return Ok(parts);
    }
    let Ok(mut lent) = grant(obj, 0o400) else {
        return Ok(parts);
    };
    let parts = crate::xattrs::plan(f, wanted);
    lent.finish()?;
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, fs::Permissions, os::unix::fs::PermissionsExt};
    #[test]
    fn dropped_grant_restores_the_mode_and_special_files_are_refused() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = File::open(dir.path())?;
        let mode = |name: &str| fs::metadata(dir.path().join(name)).unwrap().mode() & 0o7777;
        for (name, before, granted) in [("a", 0o040, true), ("b", 0o4040, false)] {
            fs::create_dir(dir.path().join(name))?;
            fs::set_permissions(dir.path().join(name), Permissions::from_mode(before))?;
            let obj = Object::inspect(&root, name.as_ref())?;
            let guard = grant(&obj, 0o100);
            assert_eq!(guard.is_ok(), granted);
            assert_eq!(mode(name), if granted { before | 0o100 } else { before });
            drop(guard);
            assert_eq!(mode(name), before);
        }
        Ok(())
    }
}
