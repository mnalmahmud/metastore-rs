//! Windows has no attributes that others can use. Hidden streams come closest,
//! but nothing would show that they were restored.
#![forbid(unsafe_code)]
use crate::{
    Result,
    attributes::{Attributes, Space},
    batch::AttributeChange,
    change::Change,
    entry::Kind,
    inspection::Notice,
    snapshot::Entries,
};
use std::{fs::File, path::Path};

pub fn supported(_: Space) -> bool {
    false
}
pub fn preserve(_: Space, _: &[u8], limited: bool) -> bool {
    limited
}
pub fn capture(
    _: &File,
    _: &Path,
    _: &Entries,
    _: Kind,
    _: &[Space],
    _: &mut crate::fields::Fields,
    _: &mut Vec<Notice>,
) -> Result<Attributes> {
    Ok(Attributes::default())
}
#[derive(PartialEq, Eq)]
pub enum Batch {}
impl Batch {
    pub fn apply(&self, _: &File) -> Result<()> {
        match *self {}
    }
}
pub fn changes(batch: &Batch) -> std::iter::Empty<(String, &AttributeChange)> {
    match *batch {}
}
pub fn plan(_: &File, _: &Attributes) -> Vec<Result<Vec<Change>>> {
    vec![]
}
