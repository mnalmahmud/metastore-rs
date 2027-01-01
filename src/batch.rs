//! One group of attribute changes that is applied completely or undone.
#![forbid(unsafe_code)]
use crate::{Result, attributes::Namespace, snapshot::encode};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

#[derive(PartialEq, Eq)]
pub struct AttributeChange {
    pub key: Vec<u8>,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}
#[derive(PartialEq, Eq)]
pub struct Batch {
    sets: Vec<AttributeChange>,
    // Kept apart, because a removal can make room for a refused value.
    removals: Vec<AttributeChange>,
}

/// Where one object keeps its attributes.
pub trait Store {
    fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>>;
    fn put(&self, key: &[u8], value: Option<&[u8]>, exists: bool) -> io::Result<()>;
}
impl AttributeChange {
    fn restore(&self, store: &impl Store) -> Result<()> {
        let current = store.get(&self.key)?;
        if current == self.before {
            return Ok(());
        }
        if current != self.after {
            return Err("value changed externally".into());
        }
        store.put(&self.key, self.before.as_deref(), current.is_some())?;
        if store.get(&self.key)? != self.before {
            return Err("restore verification failed".into());
        }
        Ok(())
    }
}
impl Batch {
    /// Collect the changes, or nothing if every value already matches.
    fn new(changes: Vec<AttributeChange>) -> Option<Self> {
        let (sets, removals): (Vec<_>, _) = changes.into_iter().partition(|c| c.after.is_some());
        (!sets.is_empty() || !removals.is_empty()).then_some(Self { sets, removals })
    }

    /// What turns the `live` values into the recorded ones. `key` makes the name
    /// that the system uses, or none to leave that attribute alone.
    pub fn between(
        mut live: BTreeMap<Vec<u8>, Vec<u8>>,
        wanted: &Namespace,
        key: impl Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<Self> {
        let mut changes = vec![];
        for (name, after) in wanted.iter() {
            let before = live.remove(name.as_bytes());
            let Some(key) = key(name.as_bytes()) else {
                continue;
            };
            if before.as_deref() != after {
                changes.push(AttributeChange {
                    key,
                    before,
                    after: after.map(<[u8]>::to_vec),
                });
            }
        }
        if wanted.is_complete() {
            changes.extend(live.into_iter().filter_map(|(name, value)| {
                Some(AttributeChange {
                    key: key(&name)?,
                    before: Some(value),
                    after: None,
                })
            }));
        }
        Self::new(changes)
    }
    pub fn changes(&self) -> impl Iterator<Item = &AttributeChange> {
        self.sets.iter().chain(&self.removals)
    }
    pub fn apply(&self, store: &impl Store) -> Result<()> {
        let mut attempted = BTreeSet::new();
        let mut removals = self.removals.iter();
        let result = (|| -> Result<()> {
            let mut apply = |op: &AttributeChange| -> Result<()> {
                crate::signals::Interrupts::check()?;
                if store.get(&op.key).map_err(|err| {
                    let text = format!("cannot check {}: {err}", encode(&op.key));
                    io::Error::new(err.kind(), text)
                })? != op.before
                {
                    return Err(format!("{} changed before update", encode(&op.key)).into());
                }
                // Record attempts before writing so an error after a committed
                // operation can still be reconciled by reading the value.
                attempted.insert(op.key.clone());
                store.put(&op.key, op.after.as_deref(), op.before.is_some())?;
                Ok(())
            };
            for op in &self.sets {
                loop {
                    match apply(op) {
                        Ok(()) => break,
                        Err(err)
                            if err.downcast_ref::<io::Error>().is_some_and(|err| {
                                use io::ErrorKind::{QuotaExceeded, StorageFull};
                                matches!(err.kind(), StorageFull | QuotaExceeded)
                            }) =>
                        {
                            let current = store.get(&op.key)?;
                            if current == op.after {
                                break;
                            }
                            if current != op.before {
                                return Err(err);
                            }
                            let Some(extra) = removals.next() else {
                                return Err(err);
                            };
                            apply(extra)?;
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            for extra in removals {
                apply(extra)?;
            }
            crate::signals::Interrupts::check()?;
            for op in self.changes() {
                if store.get(&op.key)? != op.after {
                    return Err(format!("{} verification failed", encode(&op.key)).into());
                }
            }
            Ok(())
        })();
        if let Err(original) = result {
            let mut failures = vec![];

            // Release new allocations before restoring previously removed keys.
            let releases = |op: &&AttributeChange| {
                op.before.as_ref().map_or(0, Vec::len) <= op.after.as_ref().map_or(0, Vec::len)
            };
            for op in self
                .sets
                .iter()
                .rev()
                .filter(releases)
                .chain(self.sets.iter().rev().filter(|op| !releases(op)))
                .chain(self.removals.iter().rev())
            {
                if attempted.contains(&op.key)
                    && let Err(err) = op.restore(store)
                {
                    failures.push(format!("{}: {err}", encode(&op.key)));
                }
            }
            if failures.is_empty() {
                return Err(original);
            }
            return Err(format!(
                "{original}; incomplete attribute recovery: {}",
                failures.join(", ")
            )
            .into());
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use rustix::io::Errno;
    use std::{cell::RefCell, collections::BTreeMap};
    type Values = BTreeMap<Vec<u8>, Vec<u8>>;
    struct Fake {
        values: RefCell<Values>,
        writes: RefCell<Vec<Vec<u8>>>,
        faults: BTreeMap<usize, Errno>,
    }
    impl Store for Fake {
        fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
            Ok(self.values.borrow().get(key).cloned())
        }
        fn put(&self, key: &[u8], value: Option<&[u8]>, exists: bool) -> io::Result<()> {
            let mut writes = self.writes.borrow_mut();
            writes.push(key.to_vec());
            let mut values = self.values.borrow_mut();
            assert_eq!(exists, values.contains_key(key));
            if let Some(err) = self.faults.get(&writes.len()) {
                return Err((*err).into());
            }
            if let Some(value) = value {
                values.insert(key.to_vec(), value.to_vec());
            } else {
                values.remove(key);
            }
            Ok(())
        }
    }
    fn capacity_case(faults: &[(usize, Errno)]) -> (Batch, Fake) {
        let batch = Batch {
            sets: vec![AttributeChange {
                key: b"new".to_vec(),
                before: None,
                after: Some(vec![1]),
            }],
            removals: vec![AttributeChange {
                key: b"old".to_vec(),
                before: Some(vec![2]),
                after: None,
            }],
        };
        let store = Fake {
            values: RefCell::new(BTreeMap::from([(b"old".to_vec(), vec![2])])),
            writes: RefCell::default(),
            faults: faults.iter().copied().collect(),
        };
        (batch, store)
    }
    #[test]
    fn capacity_error_permits_one_authorized_removal() -> Result<()> {
        for code in [Errno::NOSPC, Errno::DQUOT] {
            let (batch, store) = capacity_case(&[(1, code)]);
            batch.apply(&store)?;
            assert_eq!(*store.writes.borrow(), [b"new", b"old", b"new"]);
            assert_eq!(store.get(b"new")?, Some(vec![1]));
            assert_eq!(store.get(b"old")?, None);
        }
        Ok(())
    }
    #[test]
    fn write_failures_restore_original_values() {
        for faults in [
            vec![(1, Errno::IO)],
            vec![(2, Errno::IO)],
            vec![(1, Errno::NOSPC), (3, Errno::IO)],
        ] {
            let (batch, store) = capacity_case(&faults);
            let before = store.values.borrow().clone();
            assert!(batch.apply(&store).is_err());
            assert_eq!(*store.values.borrow(), before);
            if faults[0].0 == 1 && faults[0].1 == Errno::IO {
                assert_eq!(*store.writes.borrow(), [b"new"]);
            }
        }
    }
    #[test]
    fn failed_recovery_reports_original_error_and_key() {
        let (batch, store) = capacity_case(&[(1, Errno::NOSPC), (3, Errno::IO), (4, Errno::PERM)]);
        let error = batch.apply(&store).unwrap_err().to_string();
        assert!(error.contains(&Errno::IO.to_string()));
        assert!(error.contains("incomplete attribute recovery: old"));
        assert!(error.contains(&Errno::PERM.to_string()));
    }
}
