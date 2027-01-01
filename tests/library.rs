//! The commands as another program would call them.
#![cfg(unix)]
mod common;
use common::Tree;
use metastore::{ErrorKind, Interrupts, Level, Message, Metastore, Property, Restore};
use serde_json::json;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[test]
fn library_works_on_any_directory_and_reports_to_its_caller() {
    // The working directory of the process stays elsewhere.
    let t = Tree::new();
    let heard = Arc::new(Mutex::new(Vec::<Message>::new()));
    let listener = heard.clone();
    let mut m = Metastore::new(t.0.path(), move |s| listener.lock().unwrap().push(s));
    let err = m.diff(&[], Restore::default(), |_| Ok(())).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NoSnapshot);
    let absent = Metastore::new(t.path("absent"), |_| ());
    let err = absent.save(&[]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Failed);
    assert!(err.to_string().contains("absent: "), "{err}");
    // The folder and the file in it.
    let saved = m.save(&[]).unwrap();
    assert_eq!((saved.entries, saved.changed), (2, 2));
    // What is new or gone counts as changed.
    for (exists, entries) in [(true, 3), (false, 2)] {
        if exists {
            t.file("brief", 0o600);
        } else {
            std::fs::remove_file(t.path("brief")).unwrap();
        }
        let saved = m.save(&[]).unwrap();
        assert_eq!((saved.entries, saved.changed), (entries, 1));
    }
    assert!(t.path(".metadata").exists());
    t.chmod("item", 0o644);

    let mut found = vec![];
    m.diff(&[], Restore::default(), |d| {
        found.push(d);
        Ok(())
    })
    .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].path.to_str(), Some("item"));
    assert_eq!(found[0].property, Property::Perms);
    assert_eq!(found[0].now, Some(json!("rw-r--r--")));
    // An error of the caller stops the command.
    t.file("other", 0o600);
    m.save(&["other".into()]).unwrap();
    t.chmod("other", 0o644);
    let mut calls = 0;
    let stop = |_| {
        calls += 1;
        Err(std::io::Error::other("enough"))
    };
    let err = m.diff(&[], Restore::default(), stop).unwrap_err();
    assert_eq!((err.to_string().as_str(), calls), ("enough", 1));
    m.restore(&["item".into()], Restore::default()).unwrap();
    assert_eq!(t.mode("item"), 0o600);

    let mut text = vec![];
    m.dump(&[], &mut text).unwrap();
    assert_eq!(String::from_utf8(text).unwrap(), t.snapshot());

    std::fs::remove_file(t.path("item")).unwrap();
    let err = m.restore(&[], Restore::default()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Incomplete);
    // FreeBSD also names the attributes that only root may read.
    let missing = |m: &Message| m.path.as_deref() == Some("item".as_ref()) && m.text == "missing";
    {
        let heard = heard.lock().unwrap();
        let found = heard.iter().find(|m| missing(m)).expect("not named");
        assert_eq!(found.level, Level::Error);
        assert_eq!(found.to_string(), "item: missing");
    }
    fn shared<T: Send + Sync>(_: &T) {}
    shared(&m);
    let err = m.restore(&["typo".into()], Restore::default()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Invalid);
    for outside in [t.path("item"), "../item".into()] {
        let err = m.restore(std::slice::from_ref(&outside), Restore::default());
        let err = err.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Invalid);
        let name = outside.to_str().unwrap();
        assert!(err.to_string().starts_with(name), "{err}");
    }
    m.file = "absent".into();
    let err = m.dump(&[], vec![]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NoSnapshot);

    // So do lines that lose a field, each of them once.
    m.file = "narrow".into();
    let header = |fields: &str| format!("{{\"metastore\":1,\"fields\":[{fields}]}}");
    std::fs::write(t.path("narrow"), header("\"perms\",\"owner\"")).unwrap();
    m.save(&["other".into()]).unwrap();
    let text = std::fs::read_to_string(t.path("narrow")).unwrap();
    let (first, rows) = text.split_once('\n').unwrap();
    assert!(first.contains("owner") && rows.contains("owner"), "{text}");
    std::fs::write(t.path("narrow"), header("\"perms\"") + "\n" + rows).unwrap();
    let saved = m.save(&["other".into()]).unwrap();
    assert_eq!((saved.entries, saved.changed), (1, 1));

    // A signal ends the running command, but not those after it.
    m.file = ".metadata".into();
    let signals = Interrupts::install().unwrap();
    let me = std::process::id().to_string();
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &me])
        .status();
    assert!(sent.unwrap().success());
    // Another thread may be the one that gets it.
    let end = Instant::now() + Duration::from_secs(10);
    let err = loop {
        match m.save(&[]) {
            Err(err) => break err,
            Ok(_) => assert!(Instant::now() < end),
        }
    };
    assert_eq!(err.kind(), ErrorKind::Interrupted);
    drop(signals);
    m.save(&[]).unwrap();
}
