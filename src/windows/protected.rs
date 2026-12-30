//! `restore` needs no temporary access here. An owner may always change the rules,
//! and a closed folder does not hide the names below it.
#![forbid(unsafe_code)]
use crate::{Result, attributes::Attributes, effect::Effect, native::Object};

pub struct Restore(());
impl Restore {
    pub fn finish(&mut self) -> Result<()> {
        Ok(())
    }
}
pub fn grant(_: &Object, _: u32) -> Result<Restore> {
    Err("temporary access is not used on Windows".into())
}
pub fn with_write<T>(_: &Object, change: impl Fn() -> Result<T>) -> Result<T> {
    change()
}
pub fn plan_attributes(obj: &Object, wanted: &Attributes) -> Result<Vec<Result<Vec<Effect>>>> {
    Ok(crate::xattrs::plan(obj.view()?, wanted))
}
