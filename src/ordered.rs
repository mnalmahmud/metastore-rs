#![forbid(unsafe_code)]
//! Rules as the bits that each system uses for them.
pub use crate::permissions::Action;
use crate::{
    Result,
    permissions::{Events, Inherit, Operations, Rule, Subject},
    rules::Acl,
};
use std::fs::File;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Darwin,
    #[cfg_attr(all(target_os = "macos", not(test)), allow(dead_code))]
    Nfs4,
}
/// Targets and denial scope have been checked against the dialect. The
/// native adapter supplies the resolved identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<P> {
    pub principal: P,
    pub action: Action,
    pub mask: u32,
    pub flags: u32,
}
impl<P> Entry<P> {
    pub fn compile(dialect: Dialect, dir: bool, row: &Rule, principal: P) -> Result<Self> {
        let (mask, flags) = dialect.parts(row)?;
        let action = row.action;
        if !dir && !row.inherit.is_empty() {
            return Err("only a folder passes rules on".into());
        }
        Ok(Self {
            principal,
            action,
            mask,
            flags,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
pub fn replace<P>(rows: &mut Vec<Entry<P>>, audit: bool, incoming: Vec<Entry<P>>) -> Result<()> {
    if incoming.iter().any(|entry| entry.action.event() != audit) {
        return Err("wrong ACL family".into());
    }
    let mut incoming = incoming.into_iter();
    *rows = std::mem::take(rows)
        .into_iter()
        .filter_map(|row| {
            if row.action.event() == audit {
                incoming.next()
            } else {
                Some(row)
            }
        })
        .collect();
    rows.extend(incoming);
    Ok(())
}
/// One access list before and after.
#[derive(PartialEq, Eq)]
pub struct ListChange {
    before: Acl,
    after: Acl,
    dir: bool,
}
impl ListChange {
    pub fn new(before: Acl, after: Acl, dir: bool) -> Option<Self> {
        (before != after).then_some(Self { before, after, dir })
    }
    pub fn apply(&self, f: &File) -> Result<()> {
        if self.before.again(f, self.dir)? != self.before {
            return Err("access list changed".into());
        }
        self.after.write(f, self.dir)?;
        if self.after.again(f, self.dir)? != self.after {
            return Err("access list verification failed".into());
        }
        Ok(())
    }
}
/// Each right on macOS and with NFSv4. For a folder the first four mean to list
/// it, to create files, to create folders and to enter it.
const RIGHTS: [(Operations, u32, u32); 14] = [
    (Operations::READ, 2, 8),
    (Operations::WRITE, 4, 16),
    (Operations::APPEND, 32, 32),
    (Operations::EXEC, 8, 1),
    (Operations::DELETE_CHILD, 64, 256),
    (Operations::DELETE, 16, 2048),
    (Operations::READ_INFO, 128, 512),
    (Operations::WRITE_INFO, 256, 1024),
    (Operations::READ_XATTRS, 512, 64),
    (Operations::WRITE_XATTRS, 1024, 128),
    (Operations::READ_PERMS, 2048, 4096),
    (Operations::WRITE_PERMS, 4096, 8192),
    (Operations::SET_OWNER, 8192, 16384),
    (Operations::SYNC, 1 << 20, 32768),
];
// Rights as NFSv4 sends them and as Windows stores them, by the position of the
// bit that the BSDs and this codec use.
#[cfg(any(target_os = "linux", windows))]
const WIRE_BITS: [u32; 16] = [
    32, 0, 0, 1, 2, 4, 8, 16, 64, 128, 256, 65536, 131072, 262144, 524288, 1048576,
];
/// Turn a mask of this codec into the one of NFSv4 and Windows, or back.
#[cfg(any(target_os = "linux", windows))]
pub fn convert(mask: u32, to_wire: bool) -> Result<u32> {
    let mut result = 0;
    let mut remaining = mask;
    for (i, wire) in WIRE_BITS.iter().enumerate() {
        if *wire == 0 {
            continue;
        }
        let (from, to) = if to_wire {
            (1 << i, *wire)
        } else {
            (*wire, 1 << i)
        };
        if mask & from != 0 {
            result |= to;
            remaining &= !from;
        }
    }
    if remaining != 0 {
        return Err("unknown access right".into());
    }
    Ok(result)
}
const INHERIT: [(Inherit, u32, u32); 4] = [
    (Inherit::FILE, 32, 1),
    (Inherit::DIR, 64, 2),
    (Inherit::ONLY, 256, 8),
    (Inherit::ONCE, 128, 4),
];
const EVENTS: [(Events, u32); 2] = [(Events::SUCCESS, 16), (Events::FAILURE, 32)];
impl Dialect {
    fn bit(self, mac: u32, nfs: u32) -> u32 {
        if self == Self::Darwin { mac } else { nfs }
    }
    pub fn decode(self, subject: Subject, action: Action, mask: u32, flags: u32) -> Result<Rule> {
        let mut inherit = Inherit::default();
        for (target, m, n) in INHERIT {
            inherit.set(target, flags & self.bit(m, n) != 0);
        }
        let mut known = 0;
        let mut operations = Operations::default();
        for (op, m, n) in RIGHTS {
            let bit = self.bit(m, n);
            operations.set(op, mask & bit != 0);
            known |= bit;
        }
        if mask & !known != 0 {
            return Err("unregistered ordered ACL right".into());
        }
        let mut on = Events::default();
        if action.event() {
            for (event, bit) in EVENTS {
                on.set(event, flags & bit != 0);
            }
        }
        Ok(Rule {
            subject,
            action,
            operations,
            on,
            inherit,
            inherited: flags & self.bit(16, 128) != 0,
        })
    }
    pub fn compile_rows<P>(
        self,
        dir: bool,
        rows: &[Rule],
        resolve: impl Fn(&Rule) -> Result<P>,
    ) -> Result<Vec<Entry<P>>> {
        let rows = rows.iter();
        rows.map(|row| Entry::compile(self, dir, row, resolve(row)?))
            .collect()
    }
    /// The rights and the flags of a rule.
    fn parts(self, row: &Rule) -> Result<(u32, u32)> {
        if self == Self::Darwin && row.action.event() {
            return Err("macOS has no such rules for its log".into());
        }
        let rights = RIGHTS.into_iter();
        let rights = rights.filter(|(op, ..)| row.operations.contains(*op));
        let mask = rights.fold(0, |mask, (_, m, n)| mask | self.bit(m, n));
        let mut flags = if row.inherited { self.bit(16, 128) } else { 0 };
        for (target, m, n) in INHERIT {
            if row.inherit.contains(target) {
                flags |= self.bit(m, n);
            }
        }
        for (event, bit) in EVENTS {
            if row.on.contains(event) {
                flags |= bit;
            }
        }
        Ok((mask, flags))
    }
    #[cfg(any(test, target_os = "macos"))]
    pub fn encode(self, dir: bool, row: &Rule) -> Result<(Action, u32, u32)> {
        let entry = Entry::compile(self, dir, row, ())?;
        Ok((entry.action, entry.mask, entry.flags))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::perms_json::sample::rule;
    use serde_json::json;
    #[test]
    fn replacing_a_family_preserves_interleaved_unmanaged_entries() -> Result<()> {
        let read = rule(json!({"who":"owner","allow":["read"]}));
        let access = Entry::compile(Dialect::Nfs4, false, &read, 1)?;
        let log = rule(json!({"who":"group","log":["read"],"on":["failure"]}));
        let event = Entry::compile(Dialect::Nfs4, false, &log, 2)?;
        let mut rows = vec![event.clone(), access.clone(), event.clone()];
        assert!(replace(&mut rows, false, vec![event.clone()]).is_err());
        assert_eq!(rows.len(), 3);
        replace(&mut rows, false, vec![])?;
        assert_eq!(rows, vec![event.clone(), event]);
        replace(&mut rows, true, vec![])?;
        assert!(rows.is_empty());
        assert_eq!(access.action, Action::Allow);
        Ok(())
    }
    #[test]
    fn every_bit_comes_back() -> Result<()> {
        let everyone = || rule(json!({"who":"everyone","allow":[]})).subject;
        for dialect in [Dialect::Darwin, Dialect::Nfs4] {
            let bits = |rows: &[(u32, u32)]| -> Vec<u32> {
                rows.iter().map(|&(m, n)| dialect.bit(m, n)).collect()
            };
            let rights = bits(&RIGHTS.map(|(_, m, n)| (m, n)));
            let mut flags = bits(&INHERIT.map(|(_, m, n)| (m, n)));
            flags.extend([0, dialect.bit(16, 128)]);
            for mask in rights {
                for &flags in &flags {
                    let row = dialect.decode(everyone(), Action::Deny, mask, flags)?;
                    assert_eq!(dialect.encode(true, &row)?, (Action::Deny, mask, flags));
                    let inherits = !row.inherit.is_empty();
                    assert_eq!(dialect.encode(false, &row).is_err(), inherits);
                }
            }
            assert!(
                dialect
                    .decode(everyone(), Action::Allow, 1 << 30, 0)
                    .is_err()
            );
        }
        let row = json!({"group":3,"log":["read","exec"],"on":["failure"],"inherited":true});
        let row = rule(row);
        assert_eq!(Dialect::Nfs4.encode(false, &row)?, (Action::Audit, 9, 160));
        assert!(Dialect::Darwin.encode(false, &row).is_err());
        Ok(())
    }
}
