//! The inode flags of Linux and what each filesystem makes of them.
use crate::{Result, native::Object};
use linux_raw_sys::general::{
    BTRFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, F2FS_SUPER_MAGIC, FS_CASEFOLD_FL, FS_DAX_FL, FS_NOCOMP_FL,
    TMPFS_MAGIC, XFS_SUPER_MAGIC,
};
use rustix::{
    fs::{self, IFlags},
    io::Errno,
};
use std::{fs::File, io};

pub const IMMUTABLE: u32 = IFlags::IMMUTABLE.bits();
pub const APPEND: u32 = IFlags::APPEND.bits();
pub const PROJECT_INHERIT: u32 = IFlags::PROJECT_INHERIT.bits();
const COMPRESS: u32 = IFlags::COMPRESSED.bits();
const JOURNAL: u32 = IFlags::JOURNALING.bits();
const NOCOW: u32 = IFlags::NOCOW.bits();
/// Flags that a new file takes from its directory.
pub const LAYOUT: u32 =
    PROJECT_INHERIT | FS_CASEFOLD_FL | COMPRESS | FS_NOCOMP_FL | NOCOW | FS_DAX_FL | JOURNAL;
/// Name, bit and whether only directories have it.
pub const FLAGS: &[(&str, u32, bool)] = &[
    ("casefold", FS_CASEFOLD_FL, true),
    ("compress", COMPRESS, false),
    ("dax", FS_DAX_FL, false),
    ("journal_data", JOURNAL, false),
    ("nocompress", FS_NOCOMP_FL, false),
    ("nocow", NOCOW, false),
    ("dirsync", IFlags::DIRSYNC.bits(), true),
    ("noatime", IFlags::NOATIME.bits(), false),
    ("nodump", IFlags::NODUMP.bits(), false),
    ("project_inherit", PROJECT_INHERIT, true),
    ("append", APPEND, false),
    ("immutable", IMMUTABLE, false),
    ("sync", IFlags::SYNC.bits(), false),
    ("topdir", IFlags::TOPDIR.bits(), true),
];
fn applicable(name: &str, fs_type: u32) -> bool {
    match name {
        "compress" | "nocompress" | "nocow" => fs_type == BTRFS_SUPER_MAGIC,
        "journal_data" => fs_type == EXT4_SUPER_MAGIC,
        "dax" => matches!(fs_type, EXT4_SUPER_MAGIC | XFS_SUPER_MAGIC),
        "casefold" => matches!(fs_type, EXT4_SUPER_MAGIC | F2FS_SUPER_MAGIC),
        "topdir" => fs_type == EXT4_SUPER_MAGIC,
        "project_inherit" => !matches!(fs_type, BTRFS_SUPER_MAGIC | TMPFS_MAGIC),
        "sync" => fs_type != TMPFS_MAGIC,
        "dirsync" => !matches!(fs_type, TMPFS_MAGIC | XFS_SUPER_MAGIC),
        _ => true,
    }
}
/// Whether the filesystem of this object stores project IDs.
pub fn projects(f: &File) -> Result<bool> {
    let fs_type = fs::fstatfs(f)?.f_type as u32;
    Ok(applicable("project_inherit", fs_type)
        && (fs_type != EXT4_SUPER_MAGIC || crate::project::on_ext4(f)))
}
pub fn read(f: &File) -> io::Result<Option<u32>> {
    match fs::ioctl_getflags(f) {
        Ok(bits) => Ok(Some(bits.bits())),
        Err(Errno::NOTTY | Errno::NOTSUP) => Ok(None),
        // The handle was opened without read permission.
        Err(Errno::BADF) => Err(Errno::ACCESS.into()),
        Err(e) => Err(e.into()),
    }
}
pub fn write(f: &File, bits: u32) -> io::Result<()> {
    Ok(fs::ioctl_setflags(f, IFlags::from_bits_retain(bits))?)
}
/// The flags of an object and which ones its filesystem has.
pub fn observe(obj: &Object) -> Result<Option<(u32, impl Fn(&str) -> bool + use<>)>> {
    let f = obj.view()?;
    let Some(bits) = read(f)? else {
        return Ok(None);
    };
    let fs_type = fs::fstatfs(f)?.f_type as u32;
    Ok(Some((bits, move |name: &str| applicable(name, fs_type))))
}
/// Undo only the conflicting part of a change and say why.
pub fn possible(obj: &Object, before: u32, wanted: u32) -> Result<(u32, Vec<String>)> {
    let filled = obj.meta.is_file() && obj.now()?.len != 0;
    Ok(settle(before, wanted, filled))
}
fn settle(before: u32, wanted: u32, filled: bool) -> (u32, Vec<String>) {
    let mut after = wanted;
    let mut problems = vec![];
    let mut undo = |after: &mut u32, group: u32, reason: &str| {
        let refused = (before ^ *after) & group;
        if refused != 0 {
            let names = crate::flags::names(refused);
            problems.push(format!("{names} not changed, {reason}"));
            *after = (*after & !group) | (before & group);
        }
    };
    if filled {
        undo(&mut after, NOCOW, "possible only on an empty file");
    }
    if after & COMPRESS != 0 && after & (FS_NOCOMP_FL | NOCOW) != 0 {
        undo(
            &mut after,
            COMPRESS | FS_NOCOMP_FL | NOCOW,
            "compression excludes nocompress and nocow",
        );
    }
    if after & FS_DAX_FL != 0 && after & JOURNAL != 0 {
        undo(&mut after, FS_DAX_FL | JOURNAL, "dax excludes journal_data");
    }
    (after, problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_flags_require_compatible_filesystems_and_layouts() {
        assert!(applicable("journal_data", EXT4_SUPER_MAGIC));
        assert!(!applicable("journal_data", BTRFS_SUPER_MAGIC));
        assert!(applicable("nocow", BTRFS_SUPER_MAGIC));
        assert!(applicable("casefold", F2FS_SUPER_MAGIC));
        let keep = IFlags::NODUMP.bits();
        for (before, wanted, filled, after) in [
            (0, NOCOW | keep, true, keep),
            (0, NOCOW, false, NOCOW),
            (0, FS_DAX_FL | JOURNAL | keep, false, keep),
            (0, COMPRESS | FS_NOCOMP_FL, false, 0),
            (0, COMPRESS | NOCOW, false, 0),
            // Keeping nocow on a file with data also rules out compression.
            (NOCOW, COMPRESS, true, NOCOW),
        ] {
            let (settled, problems) = settle(before, wanted, filled);
            assert_eq!(settled, after);
            assert_eq!(problems.is_empty(), settled == wanted);
        }
    }
}
