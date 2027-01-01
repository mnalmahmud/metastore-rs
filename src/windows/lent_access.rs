//! `restore` needs no temporary access here. An owner may always change the rules,
//! and a closed folder does not hide the names below it.
#![forbid(unsafe_code)]
use crate::{Result, attributes::Attributes, change::Change, native::Object};

pub struct LentAccess(());
impl LentAccess {
    pub fn finish(&mut self) -> Result<()> {
        Ok(())
    }
}
pub fn grant(_: &Object, _: u32) -> Result<LentAccess> {
    Err("temporary access is not used on Windows".into())
}
pub fn with_write<T>(_: &Object, change: impl Fn() -> Result<T>) -> Result<T> {
    change()
}
pub fn plan_attributes(obj: &Object, wanted: &Attributes) -> Result<Vec<Result<Vec<Change>>>> {
    Ok(crate::xattrs::plan(obj.view()?, wanted))
}
