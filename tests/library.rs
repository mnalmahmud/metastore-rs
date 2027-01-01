//! The commands as another program would call them.
#![cfg(unix)]
mod common;
use common::Tree;
use metastore::{
    Difference, ErrorKind, Kind, Message, Metastore, Property, RestoreOptions, Settings,
};
use serde_json::json;
use std::sync::{Arc, Mutex};

#[test]
fn library_works_on_any_directory_and_reports_to_its_caller() {
    // The working directory of the process stays elsewhere.
    let t = Tree::new();
    let heard = Arc::new(Mutex::new(Vec::<Message>::new()));
    let listener = heard.clone();
    let mut m = Metastore::new(t.0.path(), move |s| listener.lock().unwrap().push(s));
    assert_eq!(m.read().unwrap_err().kind(), ErrorKind::NoSnapshot);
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
    m.read()
        .unwrap()
        .diff(&[], &RestoreOptions::default(), |d| {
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
    let err = m
        .read()
        .unwrap()
        .diff(&[], &RestoreOptions::default(), stop)
        .unwrap_err();
    assert_eq!((err.to_string().as_str(), calls), ("enough", 1));
    m.read()
        .unwrap()
        .restore(&["item".into()], &RestoreOptions::default())
        .unwrap();
    assert_eq!(t.mode("item"), 0o600);

    let mut text = vec![];
    m.read().unwrap().write(&mut text).unwrap();
    assert_eq!(String::from_utf8(text).unwrap(), t.snapshot());

    std::fs::remove_file(t.path("item")).unwrap();
    let err = m
        .read()
        .unwrap()
        .restore(&[], &RestoreOptions::default())
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Incomplete);
    let failures: Vec<_> = err.failures().iter().map(ToString::to_string).collect();
    assert_eq!(failures, ["item: missing"]);
    assert_eq!(err.failures()[0].path.as_deref(), Some("item".as_ref()));
    // What is in the error is not said twice. FreeBSD warns about the attributes that
    // only root may read.
    assert!(heard.lock().unwrap().iter().all(|m| m.text != "missing"));
    fn shared<T: Send + Sync>(_: &T) {}
    shared(&m);
    shared(&m.scan(&[]).unwrap());
    let err = m
        .read()
        .unwrap()
        .restore(&["typo".into()], &RestoreOptions::default())
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Invalid);
    for outside in [t.path("item"), "../item".into()] {
        let err = m
            .read()
            .unwrap()
            .restore(std::slice::from_ref(&outside), &RestoreOptions::default());
        let err = err.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Invalid);
        let name = outside.to_str().unwrap();
        assert!(err.to_string().starts_with(name), "{err}");
    }
    m.file = "absent".into();
    assert_eq!(m.read().unwrap_err().kind(), ErrorKind::NoSnapshot);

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
}

/// What a command passed on, sorted by path.
fn collect<T>(
    run: impl FnOnce(&mut dyn FnMut(Difference) -> std::io::Result<()>) -> T,
) -> Vec<Difference> {
    let mut all = vec![];
    run(&mut |d| {
        all.push(d);
        Ok(())
    });
    all.sort_by(|a, b| a.path.cmp(&b.path));
    all
}

#[test]
fn restore_passes_on_what_it_changed() {
    let t = Tree::new();
    let m = Metastore::new(t.0.path(), |_| ());
    for name in ["gone", "gone/inner", "shut"] {
        std::fs::create_dir(t.path(name)).unwrap();
    }
    t.file("shut/file", 0o600);
    t.file("same", 0o600);
    t.chmod("shut", 0o500);
    m.save(&[]).unwrap();
    t.chmod("item", 0o644);
    t.chmod("shut/file", 0o640);
    t.chmod("shut", 0o700);
    std::fs::remove_dir(t.path("gone/inner")).unwrap();
    std::fs::remove_dir(t.path("gone")).unwrap();
    std::fs::create_dir_all(t.path("extra/inner")).unwrap();
    let mut options = RestoreOptions::default();
    options.prune = true;
    let expected = collect(|f| m.read().unwrap().diff(&[], &options, f).unwrap());
    let names = |all: &[Difference]| Vec::from_iter(all.iter().map(|d| d.path.clone()));
    let paths = [
        "extra",
        "extra/inner",
        "gone",
        "gone/inner",
        "item",
        "shut",
        "shut/file",
    ];
    assert_eq!(names(&expected), paths.map(std::path::PathBuf::from));
    let done = collect(|f| {
        let outcome = m.read().unwrap().restore_with(&[], &options, f).unwrap();
        assert_eq!(outcome.changed, paths.len());
    });
    assert_eq!(done, expected);
    assert!(collect(|f| m.read().unwrap().restore_with(&[], &options, f).unwrap()).is_empty());
    assert!(collect(|f| m.read().unwrap().diff(&[], &options, f).unwrap()).is_empty());

    // An error of the caller stops the command.
    t.chmod("item", 0o644);
    t.chmod("same", 0o644);
    let mut calls = 0;
    let stop = |_| {
        calls += 1;
        Err(std::io::Error::other("enough"))
    };
    let err = m
        .read()
        .unwrap()
        .restore_with(&[], &options, stop)
        .unwrap_err();
    assert_eq!(
        (err.kind(), err.to_string().as_str()),
        (ErrorKind::Failed, "enough")
    );
    assert_eq!(calls, 1);
    m.read().unwrap().restore(&[], &options).unwrap();
    t.chmod("shut", 0o700);
}

#[test]
fn restore_does_not_pass_on_what_was_refused() {
    let t = Tree::new();
    if !common::can_be_refused(&t) {
        return;
    }
    // With a foreign owner, setuid would be for somebody else.
    for (perms, done) in [("rw-------", vec![Property::Perms]), ("rws------", vec![])] {
        let row = r#"{"path":"item","type":"file","owner":["root",0],"perms":"PERMS"}"#;
        t.record("", &[&row.replace("PERMS", perms)]);
        t.chmod("item", 0o644);
        let m = Metastore::new(t.0.path(), |_| ());
        let found = collect(|f| {
            let err = m
                .read()
                .unwrap()
                .restore_with(&[], &RestoreOptions::default(), f)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Incomplete);
        });
        assert_eq!(Vec::from_iter(found.iter().map(|d| d.property)), done);
        assert_eq!(t.mode("item") & 0o077, 0);
    }
}

#[test]
fn a_snapshot_can_be_read() {
    let t = Tree::new();
    let odd = t.0.path().join("50%\n");
    std::fs::write(&odd, "").unwrap();
    std::fs::create_dir(t.path("sub")).unwrap();
    std::os::unix::fs::symlink("item", t.path("link")).unwrap();
    let mut m = Metastore::new(t.0.path(), |_| ());
    assert_eq!(m.read().unwrap_err().kind(), ErrorKind::NoSnapshot);
    m.save(&[]).unwrap();
    let snapshot = m.read().unwrap();
    // It is a copy.
    std::fs::write(t.path(".metadata"), "broken").unwrap();
    assert_eq!(m.read().unwrap_err().kind(), ErrorKind::Invalid);
    assert!(snapshot.settings().fields.contains(&"perms".into()));
    let entries: Vec<_> = snapshot.entries().map(Result::unwrap).collect();
    let found = entries.iter().map(|e| (e.path.to_str().unwrap(), e.kind));
    let expected = [
        (".", Kind::Dir),
        ("50%\n", Kind::File),
        ("item", Kind::File),
        ("link", Kind::Symlink),
        ("sub", Kind::Dir),
    ];
    assert_eq!(Vec::from_iter(found), expected);
    assert!(entries.iter().all(|e| t.0.path().join(&e.path).exists()));
    assert_eq!(entries[2].get(Property::Perms), Some(&json!("rw-------")));
    assert_eq!(entries[2].get(Property::Type), None);

    m.file = "rich".into();
    let header = r#"{"metastore":1,"git":true,"fields":["perms","xattrs.user","caps","flags.nodump"],"paths":["a"],"ignore":["*.log"],"skip_mounts":true}"#;
    let row = r#"{"path":"a","type":"file","perms":"rw-------","flags":["nodump"],"xattrs":{"user.n":"1"},"owner":["alice",7],"unknown":["caps"]}"#;
    std::fs::write(t.path("rich"), format!("{header}\n{row}\n")).unwrap();
    let rich = m.read().unwrap();
    let settings = rich.settings();
    assert!(settings.git && settings.skip_mounts);
    assert_eq!(
        settings.fields,
        ["perms", "xattrs.user", "caps", "flags.nodump"]
    );
    assert_eq!(settings.paths, [std::path::PathBuf::from("a")]);
    assert_eq!(settings.ignore, ["*.log"]);
    let entry = rich.entries().next().unwrap().unwrap();
    assert_eq!(entry.get(Property::Flags), Some(&json!(["nodump"])));
    assert_eq!(entry.get(Property::Xattrs), Some(&json!({"user.n": "1"})));
    assert_eq!(entry.get(Property::Owner), Some(&json!(["alice", 7])));
    assert_eq!(entry.get(Property::Caps), None);
    assert_eq!(entry.get(Property::Time), None);
    assert!(entry.unknown.contains(&"caps".into()), "{entry:?}");
}

#[test]
fn a_program_chooses_what_to_save() {
    let t = Tree::git();
    for name in ["a.log", "100%", "sub"] {
        t.file(name, 0o600);
    }
    let m = Metastore::new(t.0.path(), |_| ());
    // A mistake leaves nothing behind.
    let wrong: [fn(&mut Settings); 4] = [
        |s| s.fields = vec!["typo".into()],
        |s| s.fields = vec!["flags".into()],
        |s| s.ignore = vec!["100%".into()],
        |s| s.paths = vec!["../out".into()],
    ];
    for change in wrong {
        let mut settings = Settings::default();
        change(&mut settings);
        assert_eq!(m.create(&settings).unwrap_err().kind(), ErrorKind::Invalid);
        assert!(!t.path(".metadata").exists());
    }
    let mut settings = Settings::default();
    settings.fields = vec!["perms".into(), "owner".into()];
    settings.ignore = vec!["*.log".into(), "100%25".into()];
    settings.paths = vec!["sub".into(), "./item".into(), "a.log".into(), "100%".into()];
    m.create(&settings).unwrap();
    assert_eq!(m.read().unwrap().entries().count(), 0);
    m.save(&[]).unwrap();
    let saved = m.read().unwrap();
    settings.paths = ["100%", "a.log", "item", "sub"].map(Into::into).into();
    assert_eq!(saved.settings(), settings);
    let paths = saved.entries().map(|e| e.unwrap().path);
    assert_eq!(
        Vec::from_iter(paths),
        ["item", "sub"].map(std::path::PathBuf::from)
    );
    let before = t.snapshot();
    let err = m.create(&Settings::default()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::SnapshotExists);
    assert_eq!(t.snapshot(), before);

    // The first save fills in what was left open.
    std::fs::remove_file(t.path(".metadata")).unwrap();
    let mut settings = Settings::default();
    settings.git = true;
    m.create(&settings).unwrap();
    m.save(&[]).unwrap();
    let filled = m.read().unwrap().settings();
    assert!(
        filled.git && filled.fields.contains(&"perms".into()),
        "{filled:?}"
    );
}

#[test]
fn nothing_differs_from_not_known() {
    let t = Tree::new();
    let m = Metastore::new(t.0.path(), |_| ());
    let value = |fields: &str, rest: &str, property| {
        let text = format!(
            "{{\"metastore\":1,\"fields\":[{fields}]}}\n{{\"path\":\"item\",\"type\":\"file\"{rest}}}\n"
        );
        std::fs::write(t.path(".metadata"), text).unwrap();
        let snapshot = m.read().unwrap();
        let entry = snapshot.entries().next().unwrap().unwrap();
        entry.get(property).cloned()
    };
    for (field, property, nothing) in [
        ("\"caps\"", Property::Caps, json!(null)),
        ("\"xattrs.user\"", Property::Xattrs, json!({})),
        ("\"flags.nodump\"", Property::Flags, json!([])),
        ("\"project\"", Property::Project, json!(0)),
    ] {
        assert_eq!(value(field, "", property), Some(nothing), "{field}");
        assert_eq!(value("\"owner\"", "", property), None, "{field}");
        if property != Property::Flags {
            let unknown = format!(",\"unknown\":[{field}]");
            assert_eq!(value(field, &unknown, property), None, "{field}");
        }
    }
    // Nobody can be without an owner, so it was not recorded.
    assert_eq!(value("\"owner\"", "", Property::Owner), None);
}

#[test]
fn a_reviewed_snapshot_is_the_one_that_is_restored() {
    let t = Tree::new();
    let m = Metastore::new(t.0.path(), |_| ());
    m.save(&[]).unwrap();
    let snapshot = m.read().unwrap();
    // Somebody opens the private file to everyone, here and in the snapshot.
    let opened = t.snapshot().replace("rw-------", "rw-rw-rw-");
    assert_ne!(opened, t.snapshot());
    std::fs::write(t.path(".metadata"), opened).unwrap();
    t.chmod("item", 0o666);
    snapshot.restore(&[], &RestoreOptions::default()).unwrap();
    assert_eq!(t.mode("item"), 0o600);
    // The file is not needed any more, but it still is no part of the tree.
    std::fs::remove_file(t.path(".metadata")).unwrap();
    t.chmod("item", 0o666);
    snapshot
        .restore(&["item".into()], &RestoreOptions::default())
        .unwrap();
    assert_eq!(t.mode("item"), 0o600);
}

#[test]
fn a_scan_undoes_what_happens_later() {
    let t = Tree::git();
    std::fs::create_dir(t.path("closed")).unwrap();
    t.file("closed/file", 0o640);
    t.file("unreadable", 0o000);
    std::fs::write(t.path(".gitignore"), "ignored\n").unwrap();
    t.file("ignored", 0o600);
    t.chmod("closed", 0o500);
    let m = Metastore::new(t.0.path(), |_| ());
    let before = m.scan(&[]).unwrap();
    assert!(!t.path(".metadata").exists());
    assert!(
        before
            .entries()
            .all(|e| !e.unwrap().path.starts_with(".git/"))
    );
    assert_eq!(
        collect(|f| before.diff(&[], &RestoreOptions::default(), f).unwrap()),
        []
    );

    t.chmod("closed", 0o755);
    for name in ["closed/file", "unreadable", "ignored"] {
        t.chmod(name, 0o666);
    }
    before.restore(&[], &RestoreOptions::default()).unwrap();
    let modes = ["closed", "closed/file", "unreadable", "ignored"].map(|name| t.mode(name));
    t.chmod("closed", 0o755);
    assert_eq!(modes, [0o500, 0o640, 0, 0o600]);

    // It can be written, and then means the same.
    let mut text = vec![];
    let part = m.scan(&["closed".into()]).unwrap();
    part.write(&mut text).unwrap();
    std::fs::write(t.path(".metadata"), &text).unwrap();
    let again = m.read().unwrap();
    assert_eq!(again.settings(), part.settings());
    let all = |s: &metastore::Snapshot| Vec::from_iter(s.entries().map(Result::unwrap));
    assert_eq!(all(&again), all(&part));
}

#[test]
fn a_snapshot_stays_with_its_folder() {
    let t = Tree::new();
    for name in ["old", "new"] {
        std::fs::create_dir(t.path(name)).unwrap();
        t.file(&format!("{name}/item"), 0o600);
    }
    let link = |to: &str| std::os::unix::fs::symlink(to, t.path("current")).unwrap();
    link("old");
    let m = Metastore::new(t.path("current"), |_| ());
    m.save(&[]).unwrap();
    for snapshot in [m.read().unwrap(), m.scan(&[]).unwrap()] {
        // The same path now leads to another folder, as when the current one changes.
        std::fs::remove_file(t.path("current")).unwrap();
        link("new");
        for name in ["old/item", "new/item"] {
            t.chmod(name, 0o644);
        }
        snapshot.restore(&[], &RestoreOptions::default()).unwrap();
        assert_eq!((t.mode("old/item"), t.mode("new/item")), (0o600, 0o644));
    }
}

#[test]
fn settings_keep_the_names_of_accounts() {
    let t = Tree::new();
    let mut m = Metastore::new(t.0.path(), |_| ());
    let mut settings = Settings::default();
    settings.paths = vec![".".into()];
    settings.user_aliases = vec![vec!["www-data".into(), "http".into()]];
    settings.group_aliases = vec![vec!["web".into(), "BUILTIN\\IIS_IUSRS".into()]];
    m.create(&settings).unwrap();
    let text =
        r#""aliases":{"users":[["www-data","http"]],"groups":[["web","BUILTIN\\IIS_IUSRS"]]}"#;
    assert!(t.snapshot().contains(text), "{}", t.snapshot());
    assert_eq!(m.read().unwrap().settings(), settings);

    m.file = "other".into();
    settings.user_aliases = vec![vec!["alone".into()]];
    assert_eq!(m.create(&settings).unwrap_err().kind(), ErrorKind::Invalid);
    assert!(!t.path("other").exists());
}

#[test]
fn saving_does_not_change_the_files_of_other_threads() {
    use std::fs;
    let (t, other) = (Tree::new(), Tree::new());
    std::thread::scope(|scope| {
        let saver = scope.spawn(|| {
            let m = Metastore::new(t.0.path(), |_| ());
            // Only a new snapshot needs the umask.
            for _ in 0..200 {
                m.save(&[]).unwrap();
                fs::remove_file(t.path(".metadata")).unwrap();
            }
        });
        while !saver.is_finished() {
            let p = other.path("new");
            fs::write(&p, "").unwrap();
            assert_eq!(other.mode("new") & 0o600, 0o600);
            fs::remove_file(p).unwrap();
        }
    });
}
