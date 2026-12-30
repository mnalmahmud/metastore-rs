//! Project assignments are independent of Unix user and group identities.
use crate::{Result, accounts::SystemAccounts, snapshot::display};
#[cfg(target_os = "linux")]
use crate::{effect::Effect, identity::Identity};
#[cfg(target_os = "linux")]
use std::fs::File;
use std::{collections::BTreeMap, io, path::Path};

#[derive(Default)]
pub struct Projects {
    by_name: BTreeMap<Vec<u8>, u32>,
    by_id: BTreeMap<u32, Vec<u8>>,
}
impl Projects {
    fn parse(data: &[u8]) -> Result<Self> {
        let mut result = Self::default();
        for row in data.split(|&c| c == b'\n') {
            let row = row.split(|&c| c == b'#').next().unwrap().trim_ascii();
            if row.is_empty() {
                continue;
            }
            let colon = row.iter().position(|&c| c == b':').ok_or("invalid entry")?;
            let key = row[..colon].trim_ascii();
            if key.is_empty() || key.contains(&0) {
                return Err("invalid project name".into());
            }
            let id = std::str::from_utf8(row[colon + 1..].trim_ascii())?.parse::<u32>()?;
            if result.by_name.insert(key.to_vec(), id).is_some()
                || result.by_id.insert(id, key.to_vec()).is_some()
            {
                return Err("ambiguous project mapping".into());
            }
        }
        Ok(result)
    }
    fn read(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => Self::parse(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
    /// Read the mapping once for each set of accounts.
    pub fn of(a: &SystemAccounts) -> Result<&Self> {
        a.projects
            .get_or_init(|| {
                let path = a.directory().join("projid");
                Self::read(&path).map_err(|err| format!("{}: {err}", display(&path)))
            })
            .as_ref()
            .map_err(|err| err.clone().into())
    }
    pub fn id(&self, name: &[u8]) -> Option<u32> {
        self.by_name.get(name).copied()
    }
    pub fn name(&self, id: u32) -> Option<&[u8]> {
        self.by_id.get(&id).map(Vec::as_slice)
    }
}
#[cfg(target_os = "linux")]
pub fn capture(f: &File, a: &SystemAccounts) -> Result<Option<Identity>> {
    // As in `plan`, an answer alone does not mean that a project can be stored.
    let state = match sys::get(f)? {
        Some(state) if crate::flags::projects(f)? => state,
        _ => return Ok(None),
    };
    let id = state.fsx_projid;
    let name = Projects::of(a)?.name(id).map(Into::into);
    Identity::observed(id, name).map(Some)
}
#[cfg(target_os = "linux")]
pub fn plan(f: &File, after: u32) -> Result<Option<Effect>> {
    // Btrfs, tmpfs and ext4 without its project feature answer the query but
    // never store a project.
    let before = match sys::get(f)? {
        Some(state) if crate::flags::projects(f)? => state.fsx_projid,
        // Without project support every object is in project 0.
        _ if after == 0 => return Ok(None),
        _ => return Err(unsupported()),
    };
    Ok((before != after).then_some(Effect::Project(before, after)))
}
/// Whether an ext4 filesystem can store projects. Kernels before 6.18 do not
/// say, so there a recorded project keeps showing as a difference.
#[cfg(target_os = "linux")]
pub fn on_ext4(f: &File) -> bool {
    const RO_COMPAT_PROJECT: u32 = 0x2000;
    sys::ext4_features(f).is_none_or(|bits| bits & RO_COMPAT_PROJECT != 0)
}
#[cfg(target_os = "linux")]
fn unsupported() -> Box<dyn std::error::Error> {
    crate::report::Unsupported("project IDs".into()).into()
}
#[cfg(target_os = "linux")]
pub fn assign(f: &File, before: u32, after: u32) -> Result<()> {
    let mut state = sys::get(f)?.ok_or("project IDs unavailable")?;
    if state.fsx_projid != before {
        return Err("project ID changed".into());
    }
    let flags = state.fsx_xflags;
    state.fsx_projid = after;
    sys::set(f, &state).map_err(|err| match err.raw_os_error() {
        Some(libc::EOPNOTSUPP) => unsupported(),
        _ => err.into(),
    })?;
    let verified = sys::get(f)?.ok_or("project ID verification unavailable")?;
    if verified.fsx_projid != after || flags != verified.fsx_xflags {
        return Err("project assignment or flag verification failed".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys {
    use linux_raw_sys::{
        general::fsxattr,
        ioctl::{FS_IOC_FSGETXATTR, FS_IOC_FSSETXATTR},
    };
    use std::{fs::File, io, os::fd::AsRawFd};
    pub(super) fn get(f: &File) -> io::Result<Option<fsxattr>> {
        let mut state = fsxattr {
            fsx_xflags: 0,
            fsx_extsize: 0,
            fsx_nextents: 0,
            fsx_projid: 0,
            fsx_cowextsize: 0,
            fsx_pad: [0; 8],
        };
        // SAFETY: the kernel writes one native fsxattr to our initialized buffer.
        if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FSGETXATTR as _, &mut state) } < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::ENOTTY | libc::EOPNOTSUPP) => Ok(None),
                // The handle was opened without read permission.
                Some(libc::EBADF) => Err(io::ErrorKind::PermissionDenied.into()),
                _ => Err(e),
            };
        }
        Ok(Some(state))
    }
    /// The `feature_ro_compat` word of `struct ext4_tune_sb_params`.
    pub(super) fn ext4_features(f: &File) -> Option<u32> {
        // The structure is 232 bytes long and has the word at offset 72.
        let mut state = [0u32; 58];
        const GET: libc::Ioctl = libc::_IOR::<[u32; 58]>(b'f' as u32, 45);
        // SAFETY: the kernel writes exactly the size encoded in the request.
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), GET, &mut state) };
        (rc == 0).then_some(state[18])
    }
    pub(super) fn set(f: &File, state: &fsxattr) -> io::Result<()> {
        // SAFETY: this write ioctl reads one fsxattr during the call.
        if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FSSETXATTR as _, state) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Role;
    use serde_json::json;
    #[test]
    fn project_resolution_preserves_zero_and_checks_collisions() -> Result<()> {
        let a = SystemAccounts::default();
        let map = Projects::parse(b"# local mappings\nzero:0\nbuild:42\n")?;
        assert!(a.projects.set(Ok(map)).is_ok());
        let resolve =
            |v| crate::identity::resolve(&a, Role::Project, &serde_json::from_value(v).unwrap());
        assert_eq!(resolve(json!(["zero", 42]))?, 0);
        assert_eq!(resolve(json!(["build", 0]))?, 42);
        assert!(
            resolve(json!(["missing", 42]))
                .unwrap_err()
                .is::<crate::identity::Unresolved>()
        );
        assert_eq!(resolve(json!(["unknown", 9]))?, 9);
        assert_eq!(resolve(json!(u32::MAX))?, u32::MAX);
        assert!(Projects::parse(b"a:1\nb:1").is_err());
        assert!(Projects::parse(b"a:1\na:2").is_err());
        Ok(())
    }
}
