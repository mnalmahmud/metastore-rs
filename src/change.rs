//! Every change that restore can make to one object. No system has all of them.
//! `native` carries them out.
#![forbid(unsafe_code)]
use crate::{
    Result,
    identity::Sid,
    native::{Object, change_mode, put_attribute},
    permission_plan::DEFAULT,
    report::Component,
    security::Label,
    time::Time,
};

#[allow(dead_code)]
#[derive(PartialEq, Eq)]
pub enum Change {
    Owner(u32),
    Group(u32),
    /// The owner on Windows before and after.
    WindowsOwner(Sid, Sid),
    /// The project before and after.
    Project(u32, u32),
    /// A POSIX access list, which comes with the mode.
    Acl(&'static str, Option<Vec<u8>>),
    Mode(u32),
    /// Take away what this mode lacks, before a list changes.
    Narrow(u32),
    /// Ordered rules, which replace the mode.
    Rules(crate::ordered::ListChange),
    /// What Windows writes to the log.
    Audit(crate::ordered::ListChange),
    /// Only the special mode bits, because chmod can rewrite ordered rules.
    Special(u32),
    /// A security label before and after.
    Label(Label, Option<Vec<u8>>, Option<Vec<u8>>),
    Capabilities(Option<Vec<u8>>),
    Attr(crate::xattrs::Batch),
    /// When the contents last changed, before and after.
    Time(Time, Time),
    /// All flags before and after.
    Flags(u32, u32),
}
impl Change {
    pub fn component(&self) -> Component {
        match self {
            Self::Owner(_) | Self::WindowsOwner(..) => Component::Owner,
            Self::Group(_) => Component::Group,
            Self::Project(..) => Component::Project,
            Self::Acl(DEFAULT, _) => Component::Default,
            Self::Acl(..) | Self::Rules(_) | Self::Audit(_) => Component::Perms,
            Self::Mode(_) | Self::Narrow(_) | Self::Special(_) => Component::Perms,
            Self::Attr(_) | Self::Label(..) => Component::Xattrs,
            Self::Capabilities(_) => Component::Caps,
            Self::Flags(..) => Component::Flags,
            Self::Time(..) => Component::Time,
        }
    }
    /// Whether both change the same thing, whatever the values are.
    pub fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Label(one, ..), Self::Label(two, ..)) => one == two,
            (Self::Acl(one, _), Self::Acl(two, _)) => one == two,
            _ => std::mem::discriminant(self) == std::mem::discriminant(other),
        }
    }
    /// The order in which one object is changed.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Project(..) | Self::Group(_) | Self::Owner(_) => 0,
            Self::Attr(_) => 1,
            Self::Acl(..) | Self::Narrow(_) => 2,
            // On macOS a mode must not open a file before its rules deny somebody.
            Self::Rules(_) | Self::Audit(_) => 3,
            Self::Mode(_) => 4,
            Self::Special(_) | Self::Label(..) | Self::Capabilities(_) => 5,
            // Flags can forbid this.
            Self::Time(..) => 6,
            Self::Flags(..) => 7,
            // Only the owner may always change the rest.
            Self::WindowsOwner(..) => 8,
        }
    }
    pub fn special_bits(&mut self) -> Option<&mut u32> {
        match self {
            Self::Mode(bits) | Self::Special(bits) => Some(bits),
            _ => None,
        }
    }
    // Default ACLs affect children, while chmod and access ACLs share the mask.
    fn access_policy(&self) -> bool {
        match self {
            Self::Acl(key, _) => *key != DEFAULT,
            Self::Mode(_) | Self::Narrow(_) | Self::Special(_) | Self::Rules(_) => true,
            _ => false,
        }
    }
    pub fn permissions(&self) -> bool {
        self.access_policy() || matches!(self, Self::Acl(..) | Self::Audit(_))
    }
    pub fn installs_capabilities(&self) -> bool {
        matches!(self, Self::Capabilities(Some(_)))
    }
    // Identities have their own rules in the planner and executor.
    pub fn requires(&self, prior: &Self) -> bool {
        match prior {
            // A flag operation preceding other writes clears protection.
            Self::Flags(..) => true,
            Self::Project(..) => matches!(self, Self::Flags(before, after)
                if crate::flags::changed(*before, *after).any(|c| c == ("project_inherit", true))),
            Self::Label(Label::Smack, ..) => {
                matches!(self, Self::Label(Label::SmackTransmute, _, Some(_)))
            }
            _ => prior.access_policy() && self.access_policy(),
        }
    }
    pub fn apply(&self, obj: &Object) -> Result<()> {
        obj.now()?;
        match self {
            Self::Owner(_) | Self::Group(_) => {
                let (user, group) = match self {
                    Self::Owner(id) => (Some(*id), None),
                    Self::Group(id) => (None, Some(*id)),
                    _ => unreachable!(),
                };
                obj.chown(user, group)?;
                let m = obj.now()?;
                if user.is_some_and(|id| id != m.uid) || group.is_some_and(|id| id != m.gid) {
                    return Err("ownership verification failed".into());
                }
            }
            // Never open a device or a pipe for this.
            Self::Mode(mode) if !(obj.meta.is_file() || obj.meta.is_dir()) => {
                obj.chmod(*mode)?;
                if obj.now()?.mode & 0o7777 != *mode {
                    return Err("mode verification failed".into());
                }
            }
            Self::Mode(mode) => change_mode(obj.access()?, *mode)?,
            Self::Acl(key, value) => {
                put_attribute(obj.access()?, key, value.as_deref()).map_err(|err| {
                    // Not `Unsupported`, or the mode would still be set. Its group bits
                    // are the limit of the list and could give the group more.
                    if crate::report::unsupported(err.as_ref()) {
                        return "this filesystem has no access lists".into();
                    }
                    err
                })?
            }
            Self::Rules(change) | Self::Audit(change) => change.apply(obj.access()?)?,
            Self::Flags(before, after) => crate::flags::set(obj.access()?, *before, *after)?,
            Self::Time(_, time) => obj.set_modified(*time)?,
            Self::Attr(batch) => {
                let f = obj.access()?;
                crate::lent_access::with_write(obj, || batch.apply(f))?
            }
            _ => crate::native::apply(self, obj.access()?)?,
        }
        Ok(())
    }
}

#[test]
fn a_list_comes_between_a_narrower_and_the_new_mode() {
    let list = Change::Acl(crate::permission_plan::ACCESS, None).rank();
    assert!(Change::Narrow(0).rank() == list && list < Change::Mode(0).rank());
    assert!(Change::Mode(0).rank() < Change::Special(0).rank());
    assert!(Change::Mode(0).requires(&Change::Narrow(0)));
}
#[test]
fn one_label_does_not_stand_for_another() {
    let label = |label| Change::Label(label, None, None);
    let selinux = label(Label::Selinux);
    assert!(selinux.same(&Change::Label(Label::Selinux, None, Some(vec![1]))));
    // All of these are shown as xattrs or perms.
    assert!(!selinux.same(&label(Label::Smack)));
    assert!(!Change::Mode(0).same(&Change::Special(0)));
}
