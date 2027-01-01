#![forbid(unsafe_code)]
//! Read-only work is admitted in bounded batches. Each worker owns its
//! object handles. The coordinator consumes results in decoded path order.
use crate::{
    Result,
    accounts::SystemAccounts,
    binding::Evidence,
    entry::Entry,
    fields::Fields,
    native::Object,
    signals::Interrupts,
    snapshot::{Entries, display},
    time::Time,
};
use std::{fs::File, path::PathBuf, thread};
#[derive(Debug, thiserror::Error)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum Notice {
    #[error("caps: not saved, {0}")]
    Capabilities(&'static str),
    #[error("xattrs: not saved, there are too many")]
    ListingLimit,
    #[error("xattrs: cannot be read, permission denied")]
    ListingDenied,
    #[error("{0}: only partly saved from now on")]
    Downgrade(&'static str),
    #[error("{0}: cannot be read, permission denied")]
    Unreadable(&'static str),
    #[cfg(windows)]
    #[error("{0}: not saved, {1}")]
    Rules(&'static str, String),
    #[error("time: not saved, {0} is no usable date")]
    Undated(Time),
    #[error("{0}: some cannot be read")]
    Incomplete(&'static str),
}
struct Captured {
    record: Entry,
    notices: Vec<Notice>,
}
impl Captured {
    fn store(
        self,
        request: &Request,
        entries: &mut Entries,
        notes: &crate::report::Summary,
    ) -> Result<()> {
        for notice in self.notices {
            notes.add(&request.path, notice);
        }
        entries.insert(request.path.clone(), &self.record)
    }
}
pub struct Request {
    pub path: PathBuf,
    pub expected: Evidence,
}
impl Request {
    fn inspect(
        &self,
        root: &File,
        a: &SystemAccounts,
        history: &Entries,
        fields: Fields,
    ) -> Result<Captured> {
        self.stable(root, |obj| {
            let mut notices = Vec::new();
            let mut e = crate::capture::capture(obj, &self.path, a, history, fields, &mut notices)?;
            fields.trim(&mut e);
            Ok(Captured { record: e, notices })
        })
    }

    fn stable<T>(&self, root: &File, mut capture: impl FnMut(&Object) -> Result<T>) -> Result<T> {
        const ATTEMPTS: usize = 3;
        for _ in 0..ATTEMPTS {
            Interrupts::check()?;
            let obj = Object::inspect(root, &self.path)?;
            if obj.evidence != self.expected {
                return Err("entry replaced since discovery".into());
            }
            // Discard the entire record on a concurrent edit.
            let result = capture(&obj);
            Interrupts::check()?;
            let current = Object::inspect(root, &self.path)?;
            if current.evidence != self.expected {
                return Err("entry replaced during inspection".into());
            }
            if obj.meta == current.meta {
                return result;
            }
        }
        Err("object changed during three consecutive inspections".into())
    }
}
pub fn capture(
    root: &File,
    mut requests: Vec<Request>,
    workers: usize,
    history: &Entries,
    accounts: &SystemAccounts,
    fields: Fields,
    notes: &crate::report::Summary,
) -> Result<Entries> {
    const PER_WORKER: usize = 256;
    let mut entries = Entries::new();
    let mut process = |batch: &[Request]| -> Result<()> {
        let inspect = |request: &Request| {
            request
                .inspect(root, accounts, history, fields)
                .map_err(|err| format!("{}: {err}", display(&request.path)))
        };
        if batch.len() <= PER_WORKER || workers == 1 {
            for request in batch {
                inspect(request)?.store(request, &mut entries, notes)?
            }
            return Ok(());
        }
        // One batch bounds the completed records.
        thread::scope(|scope| {
            let mut jobs = Vec::new();
            for chunk in batch.chunks(PER_WORKER) {
                let work = move || chunk.iter().map(inspect).collect::<Vec<_>>();
                jobs.push((chunk, thread::Builder::new().spawn_scoped(scope, work)?));
            }
            for (chunk, job) in jobs {
                let records = job.join().map_err(|_| "inspection worker panicked")?;
                for (request, record) in chunk.iter().zip(records) {
                    record?.store(request, &mut entries, notes)?;
                }
            }
            Ok(())
        })
    };
    requests.sort_unstable_by(|a, b| a.path.as_os_str().cmp(b.path.as_os_str()));
    if let Some(pair) = requests.windows(2).find(|w| w[0].path == w[1].path) {
        return Err(format!("{}: selected twice", display(&pair[0].path)).into());
    }
    for batch in requests.chunks(workers * PER_WORKER) {
        process(batch)?;
    }
    Ok(entries)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unstable_records_are_discarded_and_retries_are_bounded() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = crate::native::open_directory(dir.path())?;
        let path = dir.path().join("item");
        let file = File::create(&path)?;
        let request = Request {
            path: "item".into(),
            expected: Evidence::read(&file)?,
        };
        let mut calls = 0;
        let size = request.stable(&root, |obj| {
            calls += 1;
            if calls == 1 {
                file.set_len(12)?;
            }
            Ok(obj.meta.len)
        })?;
        assert_eq!((calls, size), (2, 12));
        calls = 0;
        let err = request
            .stable(&root, |obj| {
                calls += 1;
                file.set_len(obj.meta.len + 1)?;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(calls, 3);
        assert!(err.to_string().contains("three consecutive"));
        calls = 0;
        let err = request
            .stable(&root, |_| {
                calls += 1;
                std::fs::rename(&path, dir.path().join("moved"))?;
                File::create(&path)?;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(calls, 1);
        assert!(err.to_string().contains("replaced"));
        Ok(())
    }
    #[test]
    fn the_first_failure_of_a_worker_is_reported() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = crate::native::open_directory(dir.path())?;
        let mut requests = Vec::new();
        for i in 0..256 {
            let path = PathBuf::from(format!("file{i:03}"));
            let file = File::create(dir.path().join(&path))?;
            let mut expected = Evidence::read(&file)?;
            if i == 0 {
                expected.node.1 ^= 1;
            }
            requests.push(Request { path, expected });
        }
        let result = capture(
            &root,
            requests,
            4,
            &Entries::new(),
            &SystemAccounts::default(),
            Fields::wanted(false),
            &crate::report::Summary::new(crate::report::Level::Warning, false),
        );
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("file000: entry replaced")
        );
        Ok(())
    }
    #[test]
    fn parallel_matches_serial() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = crate::native::open_directory(dir.path())?;
        let mut requests = vec![];
        for i in 0..280 {
            let path = PathBuf::from(format!("file{i}"));
            let file = File::create(dir.path().join(&path))?;
            requests.push(Request {
                path,
                expected: Evidence::read(&file)?,
            });
        }
        let reverse = requests
            .iter()
            .rev()
            .map(|r| Request {
                path: r.path.clone(),
                expected: r.expected,
            })
            .collect();
        let parallel = capture(
            &root,
            reverse,
            4,
            &Entries::new(),
            &SystemAccounts::default(),
            Fields::wanted(false),
            &crate::report::Summary::new(crate::report::Level::Warning, false),
        )?;
        let serial = capture(
            &root,
            requests,
            1,
            &Entries::new(),
            &SystemAccounts::default(),
            Fields::wanted(false),
            &crate::report::Summary::new(crate::report::Level::Warning, false),
        )?;
        assert!(parallel.keys().eq(serial.keys()));
        for p in parallel.keys() {
            assert_eq!(parallel.load(p)?, serial.load(p)?);
        }
        Ok(())
    }
}
