//! These systems have no access lists.
use crate::{
    Result, accounts::SystemAccounts, change::Change, native::Object, permissions::Permissions,
};
use std::fs::File;
#[derive(PartialEq, Eq)]
pub enum Acl {}
impl Acl {
    pub fn again(&self, _: &File, _: bool) -> Result<Self> {
        match *self {}
    }
    pub fn write(&self, _: &File, _: bool) -> Result<()> {
        match *self {}
    }
}
pub fn current_acl(_: &File) -> Result<Option<Acl>> {
    Ok(None)
}
pub fn clear(_: &File) -> Result<()> {
    Ok(())
}
pub fn direct(_: &Permissions, _: &Object) -> Result<(bool, bool)> {
    Ok((false, false))
}
pub fn capture(_: &Object, _: &SystemAccounts) -> Result<Option<Permissions>> {
    Ok(None)
}
pub fn plan(_: &Object, _: &Permissions, _: &SystemAccounts, _: u32) -> Result<Vec<Change>> {
    Err("this system has no access lists".into())
}
