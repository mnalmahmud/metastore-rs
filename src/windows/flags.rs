//! The attributes that people set, under the names that FreeBSD's flags have in
//! the snapshot.
use super::native::{information, reopen_with, set_information};
use crate::{Result, native::Object};
use std::{fs::File, io};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
    FILE_BASIC_INFO, FILE_WRITE_ATTRIBUTES, FileBasicInfo,
};

// `readonly` protects the contents, while other metadata can still change.
pub const IMMUTABLE: u32 = 0;
pub const APPEND: u32 = 0;
pub const PROJECT_INHERIT: u32 = 0;
pub const LAYOUT: u32 = 0;
/// Name, bit and whether only directories have it.
pub const FLAGS: &[(&str, u32, bool)] = &[
    ("hidden", FILE_ATTRIBUTE_HIDDEN, false),
    ("noindex", FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, false),
    ("readonly", FILE_ATTRIBUTE_READONLY, false),
    ("system", FILE_ATTRIBUTE_SYSTEM, false),
    ("archive", FILE_ATTRIBUTE_ARCHIVE, false),
];
const ALL: u32 = FILE_ATTRIBUTE_ARCHIVE
    | FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
    | FILE_ATTRIBUTE_READONLY
    | FILE_ATTRIBUTE_SYSTEM;

pub fn projects(_: &File) -> Result<bool> {
    Ok(false)
}
fn attributes(f: &File) -> io::Result<u32> {
    Ok(information::<FILE_BASIC_INFO>(f, FileBasicInfo)?.FileAttributes)
}
pub fn read(f: &File) -> io::Result<Option<u32>> {
    Ok(Some(attributes(f)? & ALL))
}
pub fn write(f: &File, bits: u32) -> io::Result<()> {
    let attributes = attributes(f)? & !ALL & !FILE_ATTRIBUTE_NORMAL | bits;
    let info = FILE_BASIC_INFO {
        // Zero leaves something as it is, so having none needs its own bit.
        FileAttributes: match attributes {
            0 => FILE_ATTRIBUTE_NORMAL,
            some => some,
        },
        ..Default::default()
    };
    set_information(
        &reopen_with(f, FILE_WRITE_ATTRIBUTES)?,
        FileBasicInfo,
        &info,
    )
}
/// The flags of an object and which ones its filesystem has.
pub fn observe(obj: &Object) -> Result<Option<(u32, impl Fn(&str) -> bool + use<>)>> {
    Ok(read(obj.view()?)?.map(|bits| (bits, |_: &str| true)))
}
pub fn possible(_: &Object, _: u32, wanted: u32) -> Result<(u32, Vec<String>)> {
    Ok((wanted, vec![]))
}

#[test]
fn attributes_change_without_the_others() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("item");
    std::fs::write(&path, b"x")?;
    let f = File::open(&path)?;
    let modified = f.metadata()?.modified()?;
    let others = attributes(&f)? & !ALL & !FILE_ATTRIBUTE_NORMAL;
    for bits in [ALL, FILE_ATTRIBUTE_HIDDEN, 0] {
        write(&f, bits)?;
        assert_eq!(read(&f)?, Some(bits));
        assert_eq!(attributes(&f)? & !ALL & !FILE_ATTRIBUTE_NORMAL, others);
    }
    assert_eq!(f.metadata()?.modified()?, modified);
    Ok(())
}
