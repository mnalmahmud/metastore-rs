//! Every command on every system, against a disposable tree.
#![cfg(unix)]
mod common;
use common::*;
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
};

const HEADER: &str = "{\"metastore\":1}\n";
const ROOT: &str = r#"{"path":".","type":"dir"}"#;
const FILE: &str = r#"{"path":"item","type":"file","perms":"rw-r-----"}"#;

/// The header, then one value per entry.
fn rows(t: &Tree) -> Vec<Value> {
    let text = t.snapshot();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn paths(t: &Tree) -> Vec<String> {
    let entries = &rows(t)[1..];
    entries
        .iter()
        .map(|e| e["path"].as_str().unwrap().into())
        .collect()
}
fn write(t: &Tree, name: &str, data: impl AsRef<[u8]>) {
    fs::write(t.path(name), data).unwrap();
}
fn changed(t: &Tree, name: &str) -> (i64, i64) {
    let m = t.path(name).symlink_metadata().unwrap();
    (m.ctime(), m.ctime_nsec())
}
fn project(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(name)
}

#[test]
fn save_diff_restore() {
    let t = Tree::new();
    t.run(0, &["save"]);
    t.chmod("item", 0o644);
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0o600);
    t.run(0, &["diff"]);
    let before = changed(&t, "item");
    t.run(0, &["restore"]);
    assert_eq!(changed(&t, "item"), before);
    assert_eq!(fs::read(t.path("item")).unwrap(), b"data");
}
#[test]
fn missing_snapshot_is_never_created_by_reading() {
    let t = Tree::new();
    for (code, args) in [
        (0, &["dump", "item"][..]),
        (1, &["dump"]),
        (2, &["diff"]),
        (1, &["restore"]),
    ] {
        t.run(code, args);
        assert!(!t.path(".metadata").exists());
    }
}
#[test]
fn roots_are_sorted_and_overlap_by_component() {
    let t = Tree::new();
    fs::create_dir(t.path("d")).unwrap();
    t.file("d/file", 0o600);
    t.file("d-extra", 0o600);
    t.run(0, &["save", "d//file", "d-extra", "./d", "d"]);
    assert_eq!(rows(&t)[0]["paths"], json!(["d", "d-extra"]));
    assert_eq!(paths(&t), ["d", "d/file", "d-extra"]);
}
#[test]
fn new_snapshot_obeys_creation_mask_and_retains_private_mode() {
    let t = Tree::new();
    let save = |mask: &str| {
        let mut shell = t.command("sh");
        shell.args(["-c", &format!("umask {mask}; exec \"$0\" save"), EXE]);
        let out = shell.output().unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(!stderr(&out).contains("umask"), "{}", stderr(&out));
    };
    for (mask, mode) in [
        ("000", 0o666),
        ("022", 0o644),
        ("027", 0o640),
        ("077", 0o600),
    ] {
        let _ = fs::remove_file(t.path(".metadata"));
        save(mask);
        let text = t.snapshot();
        let protected = text.contains(r#""trusted."#) || text.contains(r#""security."#);
        assert_eq!(t.mode(".metadata"), if protected { 0o600 } else { mode });
    }
    t.file("second", 0o600);
    save("000");
    assert_eq!(t.mode(".metadata"), 0o600);
}
#[test]
fn what_the_first_line_now_leaves_out_is_dropped() {
    for (change, kept) in [
        (r#","ignore":["*.log","d/"]}"#, &[".", "item"][..]),
        (r#","paths":["item"]}"#, &["item"]),
    ] {
        let t = Tree::new();
        fs::create_dir(t.path("d")).unwrap();
        for name in ["b.log", "d/file"] {
            t.file(name, 0o600);
        }
        t.run(0, &["save"]);
        let text = t.snapshot().replacen('}', change, 1);
        write(&t, ".metadata", &text);
        t.chmod("b.log", 0o644);
        // Reading never changes the snapshot, and says what it skips.
        for command in ["diff", "restore", "dump"] {
            let out = stderr(&t.run(0, &[command]));
            assert!(out.contains("left out"), "{command}: {out}");
        }
        assert_eq!(t.mode("b.log"), 0o644);
        assert_eq!(t.snapshot(), text);
        assert!(stderr(&t.run(0, &["save"])).contains("left out"));
        assert_eq!(paths(&t), kept);
        assert_eq!(stderr(&t.run(0, &["save"])), "");
    }
}
#[test]
fn a_saved_path_that_is_gone_does_not_stop_save() {
    let t = Tree::new();
    fs::create_dir(t.path("d")).unwrap();
    t.file("d/file", 0o600);
    t.run(0, &["save", "item", "d"]);
    fs::remove_dir_all(t.path("d")).unwrap();
    let out = stderr(&t.run(0, &["save"]));
    assert!(out.contains("d: "), "{out}");
    assert_eq!(rows(&t)[0]["paths"], json!(["item"]));
    assert_eq!(paths(&t), ["item"]);
    assert_eq!(stderr(&t.run(0, &["save"])), "");
    // Without the last one nothing would be left, as if a disk was missing.
    let before = t.snapshot();
    fs::remove_file(t.path("item")).unwrap();
    t.run(1, &["save"]);
    t.run(1, &["save", "item"]);
    assert_eq!(t.snapshot(), before);

    let t = Tree::new();
    t.file("other", 0o600);
    t.run(0, &["save"]);
    fs::remove_file(t.path("other")).unwrap();
    t.run(1, &["save", "other", "typo"]);
    t.run(0, &["save", "other"]);
    assert_eq!(rows(&t)[0]["paths"], Value::Null);
    assert_eq!(paths(&t), [".", "item"]);
}
#[test]
fn dump_says_what_it_leaves_out() {
    let t = Tree::git();
    t.run(0, &["save"]);
    for name in [".metadata", ".git"] {
        let out = stderr(&t.run(0, &["dump", "item", name]));
        assert!(out.contains(&format!("{name}: left out")), "{out}");
    }
    let out = stderr(&t.run(0, &["dump", "item"]));
    assert!(!out.contains("left out"), "{out}");
}
#[test]
fn a_wrong_path_leaves_no_lock() {
    let t = Tree::new();
    t.run(2, &["save", "../out"]);
    assert!(!t.path(".metadata.lock").exists());
}
#[test]
fn saving_a_path_keeps_the_rest() {
    let t = Tree::new();
    fs::create_dir(t.path("d")).unwrap();
    t.file("d/file", 0o600);
    t.run(0, &["save", "d"]);
    assert_eq!(rows(&t)[0]["paths"], json!(["d"]));
    // Another path joins the first, and only the named one is looked at.
    t.chmod("d/file", 0o644);
    t.run(0, &["save", "item"]);
    assert_eq!(rows(&t)[0]["paths"], json!(["d", "item"]));
    assert_eq!(paths(&t), ["d", "d/file", "item"]);
    assert_eq!(t.entry("d/file")["perms"], "rw-------");
    t.file("new", 0o600);
    t.run(0, &["save"]);
    assert_eq!(paths(&t), ["d", "d/file", "item"]);
    assert_eq!(t.entry("d/file")["perms"], "rw-r--r--");
    // The whole folder takes the place of its parts.
    t.run(0, &["save", "."]);
    assert_eq!(rows(&t)[0]["paths"], Value::Null);
    let before = t.snapshot();
    t.run(2, &["save", ".", ""]);
    t.chmod("item", 0o640);
    t.run(1, &["save", "typo"]);
    assert_eq!(t.snapshot(), before);
    // A file that became a folder.
    fs::remove_file(t.path("new")).unwrap();
    fs::create_dir(t.path("new")).unwrap();
    t.file("new/file", 0o600);
    t.run(0, &["save", "new/file"]);
    assert_eq!(paths(&t), [".", "d", "d/file", "item", "new/file"]);
    assert_eq!(t.entry("item")["perms"], "rw-------");
}
#[test]
fn a_worktree_has_one_snapshot() {
    let t = Tree::git();
    fs::create_dir(t.path("sub")).unwrap();
    let below = |code: i32, args: &[&str]| {
        let mut command = t.command(env!("CARGO_BIN_EXE_metastore"));
        let out = command
            .current_dir(t.path("sub"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{}", stderr(&out));
        stderr(&out)
    };
    t.run(0, &["save"]);
    for (code, action) in [(1, "save"), (2, "diff"), (1, "restore"), (1, "dump")] {
        assert!(below(code, &[action]).contains("run metastore there"));
    }
    assert!(!t.path("sub/.metadata").exists());
    // Unless it was not there first.
    fs::remove_file(t.path(".metadata")).unwrap();
    assert!(below(2, &["diff"]).contains("no .metadata here"));
    below(0, &["save"]);
    below(0, &["diff"]);
}
#[test]
fn diff_mentions_what_is_not_recorded() {
    let t = Tree::new();
    t.run(0, &["save"]);
    fs::create_dir(t.path("closed")).unwrap();
    fs::create_dir_all(t.path("new/deep")).unwrap();
    t.file("new/deep/file", 0o600);
    t.file("other", 0o600);
    // Nothing that is recorded differs. What stops `save` is not listed.
    t.chmod("closed", 0);
    let out = t.run(0, &["diff", "--json"]);
    let readable = t.path("closed").read_dir().is_ok();
    if !readable {
        let text = stderr(&out);
        assert!(text.contains("closed: permission denied"), "{text}");
        t.run(1, &["save"]);
    }
    t.chmod("closed", 0o755);
    let text = String::from_utf8(out.stdout).unwrap();
    let found: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let row = |path, kind| json!({"path":path,"property":"unrecorded","saved":null,"now":kind});
    let mut expected = vec![row("new", "dir"), row("other", "file")];
    if readable {
        expected.insert(0, row("closed", "dir"));
    }
    assert_eq!(found, expected);
    let out = t.run(0, &["diff"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text, "closed/\nnew/\n+dir\nother\n+file\n");
    // Restoring does not touch them.
    assert!(t.run(0, &["restore", "-n"]).stdout.is_empty());
    t.run(0, &["save"]);
    assert!(t.run(0, &["diff"]).stdout.is_empty());
}
#[test]
fn completions_exist_for_every_shell() {
    let t = Tree::new();
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = t.run(0, &["completions", shell]).stdout;
        assert!(
            String::from_utf8(out).unwrap().contains("permissive"),
            "{shell}"
        );
    }
}
#[test]
fn exclusions_hold_and_an_unchanged_save_keeps_the_file() {
    let t = Tree::new();
    fs::create_dir(t.path("private")).unwrap();
    t.file("private/secret", 0o600);
    // A line with only `!` means nothing, as in Git.
    write(
        &t,
        ".metadata",
        "{\"metastore\":1,\"ignore\":[\"/private/\",\"!\"]}\n",
    );
    t.run(0, &["save"]);
    assert_eq!(rows(&t)[0]["ignore"], json!(["/private/", "!"]));
    assert_eq!(paths(&t), [".", "item"]);
    let inode = || t.path(".metadata").metadata().unwrap().ino();
    let before = (t.snapshot(), inode());
    t.run(0, &["save"]);
    assert_eq!((t.snapshot(), inode()), before);
}
#[test]
fn failed_save_keeps_the_snapshot_and_its_mode() {
    let t = Tree::new();
    t.run(0, &["save"]);
    t.chmod(".metadata", 0o600);
    t.chmod("item", 0o640);
    t.run(0, &["save"]);
    assert_eq!(t.mode(".metadata"), 0o600);
    let before = t.snapshot();
    t.run(2, &["save", "../outside"]);
    assert_eq!(t.snapshot(), before);
}
#[test]
fn linked_snapshots_are_not_replaced() {
    let t = Tree::new();
    t.run(0, &["save"]);
    let before = t.snapshot();
    fs::hard_link(t.path(".metadata"), t.path("alias")).unwrap();
    t.chmod("item", 0o640);
    t.run(1, &["save"]);
    assert_eq!(fs::read_to_string(t.path("alias")).unwrap(), before);
    assert_eq!(t.snapshot(), before);

    let t = Tree::new();
    symlink("item", t.path(".metadata")).unwrap();
    t.run(1, &["save"]);
    assert!(t.path(".metadata").is_symlink());
    assert_eq!(fs::read(t.path("item")).unwrap(), b"data");
}
#[test]
fn invalid_headers_are_refused() {
    let t = Tree::new();
    for header in [
        "MeTaSt00r3\0\0\0\0\0\0\0\0", // of the older program in C
        r#"{"git":true}"#,
        r#"{"metastore":2}"#,
        "[1]",
        r#"{"metastore":1,"fields":["mode"]}"#,
        r#"{"metastore":1,"paths":[]}"#,
        r#"{"metastore":1,"paths":["../a"]}"#,
        r#"{"metastore":1,"git":true,"git":true}"#,
        r#"{"metastore":1,"aliases":{"users":[["www"]]}}"#,
        r#"{"metastore":1,"aliases":{"groups":[["a","b"],["b","c"]]}}"#,
    ] {
        write(&t, ".metadata", header);
        t.run(2, &["save"]);
        assert_eq!(t.snapshot(), header);
    }
}
#[test]
fn invalid_input_changes_nothing() {
    let t = Tree::new();
    t.record("", &[ROOT, FILE]);
    t.run(1, &["diff"]); // The valid input would change the mode.
    let encoded = FILE.replace(r#""item""#, r#""%69tem""#);
    let parent = FILE.replace(r#""item""#, r#""../item""#);
    let old_mode = FILE.replace("rw-r-----", "0640");
    for (reason, rows) in [
        ("truncated last record", &[ROOT, FILE, r#"{"path":"#][..]),
        ("duplicate path", &[FILE, FILE]),
        ("blank record", &[ROOT, ""]),
        ("octal mode", &[&old_mode]),
        ("redundant escape", &[&encoded]),
        ("parent component", &[&parent]),
        (
            "child of file",
            &[FILE, r#"{"path":"item/b","type":"file"}"#],
        ),
        (
            "null as a value",
            &[r#"{"path":"item","type":"file","xattrs":{"user.x":null}}"#],
        ),
        (
            "attribute of no known kind",
            &[r#"{"path":"item","type":"file","xattrs":{"other.x":"1"}}"#],
        ),
        (
            "uid sentinel",
            &[r#"{"path":"item","type":"file","owner":4294967295}"#],
        ),
        (
            "owner of a network domain",
            &[r#"{"path":"item","type":"file","owner":"alice@example.org"}"#],
        ),
        (
            "unknown field",
            &[r#"{"path":"item","type":"file","unknown":true}"#],
        ),
        (
            "duplicate escaped key",
            &[r#"{"path":"item","p\u0061th":"b","type":"file"}"#],
        ),
    ] {
        t.record("", rows);
        let before = (t.snapshot(), changed(&t, "item"));
        for action in ["restore", "save", "dump", "diff"] {
            let out = t.command(EXE).arg(action).output().unwrap();
            assert_eq!(out.status.code(), Some(2), "{reason}, {action}");
            let after = (t.snapshot(), changed(&t, "item"));
            assert_eq!(after, before, "{reason}, {action}");
        }
    }
}
#[test]
fn equivalent_json_and_line_endings_are_accepted() {
    let t = Tree::new();
    let text = concat!(
        "{ \"ignore\":[], \"metastore\":1 }\r\n",
        r#"{"type":"file","path":"\u0061"}"#
    );
    write(&t, ".metadata", text);
    t.run(0, &["dump"]);
}
#[test]
fn a_folder_comes_right_before_what_is_in_it() {
    let t = Tree::new();
    let mut expected = vec![".", "!", "%25FF", "a-b", "item", "z", "%E2%80%A8"];
    for name in [&b"!"[..], b"%FF", b"a-b", b"z", b"\xe2\x80\xa8"] {
        fs::write(t.0.path().join(OsStr::from_bytes(name)), "").unwrap();
    }
    // APFS refuses names that are not UTF-8.
    match fs::write(t.0.path().join(OsStr::from_bytes(b"\xff")), "") {
        Ok(()) => expected.push("%FF"),
        Err(_) if cfg!(target_os = "macos") => {}
        Err(err) => panic!("{err}"),
    }
    t.run(0, &["save"]);
    assert_eq!(paths(&t), expected);
    t.run(0, &["diff"]);
}

#[test]
fn directory_spelling_follows_the_filesystem() {
    let t = Tree::git();
    for (i, (actual, stored)) in [("Empty", "empty"), ("\u{e9}", "e\u{301}")]
        .into_iter()
        .enumerate()
    {
        let parent = format!("parent{i}");
        let (live, variant) = (format!("{parent}/{actual}"), format!("{parent}/{stored}"));
        fs::create_dir_all(t.path(&live)).unwrap();
        let same = t.path(&variant).exists();
        if !same {
            fs::create_dir(t.path(&variant)).unwrap();
        }
        t.chmod(&live, 0o755);
        t.chmod(&variant, 0o755);
        if same {
            // Only one of the two is recorded, and neither is saved itself.
            let line = |path: &str| format!(r#"{{"path":"{path}","type":"dir"}}"#);
            fs::create_dir_all(t.path(&format!("{live}/in"))).unwrap();
            t.file(&format!("{live}/in/one"), 0o600);
            t.file(&format!("{live}/in/two"), 0o600);
            let rows = [line(&live), line(&format!("{live}/in"))];
            t.record("", &rows.each_ref().map(String::as_str));
            let names = [format!("{live}/in/one"), format!("{variant}/in/two")];
            let text = stderr(&t.run(1, &["save", &names[0], &names[1]]));
            assert!(text.contains("spelling collision"), "{text}");
            fs::remove_dir_all(t.path(&format!("{live}/in"))).unwrap();
        }
        let above = format!(r#"{{"path":"{parent}","type":"dir"}}"#);
        let row = |path: &str, mode: &str| {
            format!(r#"{{"path":"{path}","type":"dir","perms":"{mode}"}}"#)
        };
        t.record(GIT, &[&above, &row(&variant, "rwx------")]);
        t.run(1, &["diff"]);
        t.run(0, &["restore"]);
        assert_eq!(t.mode(&variant), 0o700);
        assert_eq!(t.mode(&live), if same { 0o700 } else { 0o755 });
        t.run(0, &["diff"]);
        t.run(0, &["save"]);
        assert!(paths(&t).contains(&variant));
        let mut both = [(&live, "rwx--x---"), (&variant, "rwxr-x---")];
        both.sort();
        let both = both.map(|(path, mode)| row(path, mode));
        t.record(GIT, &[&above, &both[0], &both[1]]);
        if same {
            let before = t.snapshot();
            for action in ["restore", "save"] {
                t.run(1, &[action]);
                assert_eq!((t.snapshot(), t.mode(&live)), (before.clone(), 0o700));
            }
        } else {
            t.run(0, &["restore"]);
            assert_eq!((t.mode(&live), t.mode(&variant)), (0o710, 0o750));
        }
    }
}
#[test]
fn sparse_paths_survive_until_they_leave_the_index() {
    let t = Tree::git();
    t.run(0, &["save"]);
    let before = t.entry("item");
    t.tool("git", &["update-index", "--skip-worktree", "item"]);
    fs::remove_file(t.path("item")).unwrap();
    t.run(0, &["save"]);
    assert_eq!(t.entry("item"), before);
    t.run(0, &["diff"]);
    t.run(0, &["restore", "--prune"]);
    assert!(!t.path("item").exists());
    t.tool("git", &["update-index", "--force-remove", "item"]);
    t.run(0, &["save"]);
    assert!(!paths(&t).contains(&"item".into()));
}
#[test]
fn git_selects_tracked_and_empty_paths() {
    let t = Tree::git();
    write(&t, ".gitignore", "ignored/\n");
    fs::create_dir(t.path("ignored")).unwrap();
    fs::create_dir(t.path("empty")).unwrap();
    t.file("untracked", 0o600);
    t.run(0, &["save"]);
    assert_eq!(paths(&t), [".", "empty", "item"]);
    write(
        &t,
        ".metadata",
        "{\"metastore\":1,\"git\":true,\"ignore\":[\"/item\"]}\n",
    );
    t.run(0, &["save"]);
    assert_eq!(paths(&t), [".", "empty"]);
}

#[test]
fn prune_needs_a_recorded_parent_and_removes_only_empty_directories() {
    let t = Tree::new();
    let outside = tempfile::tempdir().unwrap();
    fs::create_dir(outside.path().join("empty")).unwrap();
    symlink(outside.path(), t.path("link")).unwrap();
    for name in ["extra/nested", "ignored", "occupied"] {
        fs::create_dir_all(t.path(name)).unwrap();
    }
    t.file("occupied/data", 0o600);
    write(&t, ".metadata", HEADER);
    t.run(0, &["restore", "--prune"]);
    assert!(t.path("extra/nested").exists());
    let header = HEADER.replace('}', r#","ignore":["/ignored/"]}"#);
    write(&t, ".metadata", format!("{header}{ROOT}\n"));
    t.run(0, &["restore"]);
    assert!(t.path("extra/nested").exists());
    // The preview names what goes, and nothing if restore would not get to it.
    let before = t.run(1, &["restore", "-n", "--prune"]).stdout;
    let before = String::from_utf8(before).unwrap();
    assert!(
        before.ends_with("extra/nested/\nextra/\n-dir\n"),
        "{before}"
    );
    let new = String::from_utf8(t.run(0, &["diff"]).stdout).unwrap();
    assert!(new.contains("extra/\n"), "{new}");
    assert!(t.path("extra/nested").exists());
    let missing = r#"{"path":"gone","type":"file"}"#;
    write(&t, ".metadata", format!("{header}{ROOT}\n{missing}\n"));
    let out = t.run(1, &["restore", "--dry-run", "--prune"]);
    assert!(!String::from_utf8_lossy(&out.stdout).contains("extra"));
    assert!(stderr(&out).contains("gone: missing"));
    t.run(1, &["restore", "--prune"]);
    assert!(t.path("extra/nested").exists());
    write(&t, ".metadata", format!("{header}{ROOT}\n"));
    t.run(0, &["restore", "--prune"]);
    assert!(!t.path("extra").exists());
    assert!(t.path("ignored").is_dir() && t.path("occupied/data").exists());
    assert!(t.path("link").is_symlink() && outside.path().join("empty").exists());
}
#[test]
fn restore_creates_only_recorded_directories() {
    let t = Tree::new();
    let new = r#"{"path":"new","type":"dir","perms":"rwx------"}"#;
    let missing = r#"{"path":"new/missing","type":"file"}"#;
    t.record("", &[ROOT, FILE, new, missing]);
    t.run(1, &["restore"]);
    assert!(t.path("new").is_dir() && !t.path("new/missing").exists());
    assert_eq!(t.mode("item"), 0o640);
}
#[test]
fn conflicts_stop_before_changes() {
    let t = Tree::new();
    t.record("", &[FILE]);
    assert_eq!(t.mode("item"), 0o600);
    fs::hard_link(t.path("item"), t.path("other")).unwrap();
    let other = FILE
        .replace("item", "other")
        .replace("rw-r-----", "rw-r--r--");
    t.record("", &[FILE, &other]);
    t.run(1, &["restore"]);
    assert_eq!(t.mode("item"), 0o600);
}

/// Every kind of name with a mode and a file flag, down to the same bytes.
#[test]
fn round_trip_restores_links_modes_and_flags() {
    let t = Tree::new();
    fs::create_dir(t.path("root")).unwrap();
    t.file("root/item", 0o640);
    fs::hard_link(t.path("root/item"), t.path("root/alias")).unwrap();
    symlink("item", t.path("root/link")).unwrap();
    let flags = cfg!(not(target_os = "linux"));
    if flags {
        t.tool("chflags", &["nodump", "root/item"]);
    }
    t.run(0, &["save", "root"]);
    let before = t.snapshot();
    assert_eq!(before.contains(r#""flags":["nodump""#), flags);
    t.chmod("root/item", 0o600);
    if flags {
        t.tool("chflags", &["dump", "root/item"]);
    }
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    assert_eq!(t.mode("root/item"), 0o640);
    assert!(t.path("root/link").is_symlink());
    assert!(t.run(0, &["diff"]).stdout.is_empty());
    t.run(0, &["save", "root"]);
    assert_eq!(t.snapshot(), before);
}
#[test]
fn restore_repairs_directories_its_owner_cannot_search() {
    let t = Tree::new();
    fs::create_dir_all(t.path("a/b")).unwrap();
    fs::create_dir(t.path("shut")).unwrap();
    t.file("a/b/deep", 0o640);
    t.file("shut/kept", 0o640);
    t.run(0, &["save"]);
    // This one is meant to stay closed.
    let saved = t.snapshot();
    let closed = saved.lines().map(|line| {
        if line.contains(r#""path":"shut","#) {
            line.replace("rwxr-xr-x", "---------") + "\n"
        } else {
            line.to_owned() + "\n"
        }
    });
    fs::write(t.path(".metadata"), closed.collect::<String>()).unwrap();
    for (outer, inner) in [(0o000, 0o600), (0o600, 0o000)] {
        t.chmod("a/b/deep", 0o600);
        t.chmod("shut/kept", 0o600);
        t.chmod("a/b", inner);
        t.chmod("a", outer);
        t.chmod("shut", 0o000);
        t.run(0, &["restore"]);
        assert_eq!((t.mode("a"), t.mode("a/b")), (0o755, 0o755));
        assert_eq!(t.mode("a/b/deep"), 0o640);
        assert_eq!(t.mode("shut"), 0);
        t.chmod("shut", 0o700);
        assert_eq!(t.mode("shut/kept"), 0o640);
    }
}

#[test]
fn unreadable_files_are_recorded_and_restored() {
    let t = Tree::new();
    if t.path("item").metadata().unwrap().uid() == 0 {
        return;
    }
    t.chmod("item", 0);
    t.run(0, &["save"]);
    assert_eq!(t.entry("item")["perms"], "---------");
    t.run(0, &["dump", "item"]);
    assert_eq!(t.mode("item"), 0);
    // Repair one that is closed now, and close one that is open now.
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0);
    t.chmod("item", 0o640);
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0);
    t.chmod("item", 0o640);
    t.run(0, &["save"]);
    t.chmod("item", 0);
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0o640);
}

#[test]
#[cfg(not(target_os = "linux"))]
fn a_refused_system_flag_leaves_the_user_flags_in_place() {
    let t = Tree::new();
    if t.path("item").metadata().unwrap().uid() == 0 {
        return;
    }
    let text = [
        r#"{"metastore":1}"#,
        r#"{"path":"item","type":"file","flags":["immutable","nodump"]}"#,
    ];
    write(&t, ".metadata", text.join("\n") + "\n");
    let out = t.run(1, &["restore"]);
    let message = String::from_utf8_lossy(&out.stderr);
    assert!(message.contains("immutable not changed"), "{message}");
    t.run(0, &["save"]);
    assert_eq!(t.entry("item")["flags"], json!(["nodump"]));
}

#[test]
fn file_spelling_follows_the_filesystem() {
    let t = Tree::new();
    fs::create_dir(t.path("d")).unwrap();
    t.file("d/A", 0o644);
    let row = |name, mode| format!(r#"{{"path":"d/{name}","type":"file","perms":"{mode}"}}"#);
    t.record("", &[&row("A", "rw-------"), &row("a", "rw-r-----")]);
    if !t.path("d/a").exists() {
        t.file("d/a", 0o644);
        t.run(0, &["restore"]);
        t.run(0, &["diff"]);
        assert_eq!((t.mode("d/A"), t.mode("d/a")), (0o600, 0o640));
        return;
    }
    let before = t.snapshot();
    for action in ["restore", "save"] {
        let out = t.run(1, &[action]);
        assert!(stderr(&out).contains("spelling collision"));
        assert_eq!((t.snapshot(), t.mode("d/A")), (before.clone(), 0o644));
    }
    t.record("", &[&row("a", "rw-r-----")]);
    t.run(0, &["save", "d"]);
    assert!(paths(&t).contains(&"d/a".into()));
}
#[cfg(target_os = "macos")]
#[test]
fn mac_access_lists_and_attributes_round_trip() {
    let t = Tree::new();
    let id = t.command("id").arg("-un").output().unwrap().stdout;
    let user = String::from_utf8(id).unwrap();
    let grant = format!("user:{} allow read,readattr", user.trim());
    t.tool("chmod", &["+a", &grant, "item"]);
    let key = "org.metastore.test";
    t.tool("xattr", &["-w", key, "original", "item"]);
    t.run(0, &["save", "item"]);
    let before = t.snapshot();
    assert!(before.contains(r#"{"who":""#), "{before}");
    t.tool("chmod", &["-N", "item"]);
    t.tool("xattr", &["-d", key, "item"]);
    for _ in 0..2 {
        t.run(0, &["restore"]);
        let value = t.command("xattr").args(["-p", key, "item"]).output();
        assert_eq!(value.unwrap().stdout, b"original\n");
        let list = t.command("ls").args(["-le", "item"]).output().unwrap();
        assert!(String::from_utf8_lossy(&list.stdout).contains("allow read"));
        t.run(0, &["diff"]);
    }
    t.run(0, &["save", "item"]);
    assert_eq!(t.snapshot(), before);
}

#[test]
#[cfg(target_os = "macos")]
fn mac_download_addresses_are_left_alone() {
    let t = Tree::new();
    let (address, note) = ("com.apple.metadata:kMDItemWhereFroms", "org.metastore.test");
    let read = |key| {
        let out = t.command("xattr").args(["-p", key, "item"]).output();
        String::from_utf8(out.unwrap().stdout).unwrap()
    };
    t.tool("xattr", &["-w", address, "https://example.org", "item"]);
    t.tool("xattr", &["-w", note, "kept", "item"]);
    t.run(0, &["save", "item"]);
    let text = t.snapshot();
    assert!(
        text.contains(note) && !text.contains("WhereFroms"),
        "{text}"
    );

    t.tool("xattr", &["-d", note, "item"]);
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    assert_eq!(read(note), "kept\n");
    assert_eq!(read(address), "https://example.org\n");
    t.run(0, &["diff"]);
}

#[test]
#[cfg(target_os = "macos")]
fn mac_access_lists_of_unreadable_files_are_seen() {
    let t = Tree::new();
    t.tool("chmod", &["+a", "everyone deny delete", "item"]);
    t.chmod("item", 0);
    t.run(0, &["save"]);
    let list = &t.entry("item")["perms"];
    assert!(list.to_string().contains("deny"), "{list}");
    t.run(0, &["diff"]);
    t.tool("chmod", &["-N", "item"]);
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
    assert_eq!(t.mode("item"), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn attributes_round_trip_within_their_recorded_coverage() {
    let t = Tree::new();
    let value: Vec<u8> = (0..=255).collect();
    t.set("item", "user.payload", &value);
    t.run(0, &["save"]);
    t.set("item", "user.payload", b"");
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    assert_eq!(t.get("item", "user.payload"), Some(value));
    t.run(0, &["diff"]);

    let t = Tree::new();
    for key in ["user.keep", "user.remove"] {
        t.set("item", key, b"initial");
    }
    let initial = || Some(b"initial".to_vec());
    for (extra, keep, remove, empty) in [
        (r#","unknown":["xattrs.user"]"#, initial(), initial(), None),
        (
            r#","xattrs":{"user.empty":"","user.keep":"initial"}"#,
            initial(),
            None,
            Some(vec![]),
        ),
        ("", None, None, None),
    ] {
        t.record(
            r#","fields":["xattrs.user"]"#,
            &[&format!(r#"{{"path":"item","type":"file"{extra}}}"#)],
        );
        t.run(0, &["restore"]);
        t.run(0, &["diff"]);
        assert_eq!(t.get("item", "user.keep"), keep);
        assert_eq!(t.get("item", "user.remove"), remove);
        assert_eq!(t.get("item", "user.empty"), empty);
    }
}
#[cfg(target_os = "linux")]
#[test]
fn foreign_attributes_survive_save() {
    let t = Tree::new();
    let row = r#"{"path":"item","type":"file","xattrs":{"com.apple.FinderInfo":"%00%FF"}}"#;
    t.record("", &[row]);
    t.run(0, &["save"]);
    let kept = &t.entry("item")["xattrs"];
    assert_eq!(kept, &json!({"com.apple.FinderInfo": "%00%FF"}));
}

#[test]
fn diff_shows_both_values_and_prints_json() {
    let t = Tree::new();
    let new = r#"{"path":"new:%FF","type":"dir"}"#;
    t.record("", &[FILE, new]);
    let print = |args: &[&str]| String::from_utf8(t.run(1, args).stdout).unwrap();
    assert_eq!(
        print(&["diff"]),
        "item\n-perms        rw-r-----\n+perms        rw-------\nnew:%FF/\n-dir\n"
    );
    assert_eq!(
        print(&["restore", "-n"]),
        "item\n-perms        rw-------\n+perms        rw-r-----\nnew:%FF/\n+dir\n"
    );
    assert_eq!(t.mode("item"), 0o600);
    assert_eq!(print(&["diff", "-q"]), "");
    let text = print(&["diff", "--json"]);
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines,
        [
            json!({"path":"item","property":"perms","saved":"rw-r-----","now":"rw-------"}),
            json!({"path":"new:%FF","property":"missing","saved":"dir","now":null}),
        ]
    );
    t.chmod("item", 0o640);
    t.record("", &[FILE]);
    assert!(t.run(0, &["diff", "--json"]).stdout.is_empty());
}
#[test]
fn paths_limit_diff_and_restore() {
    let t = Tree::new();
    for name in ["a", "a-b", "other"] {
        fs::create_dir(t.path(name)).unwrap();
        t.file(&format!("{name}/file"), 0o600);
    }
    t.run(0, &["save"]);
    let before = t.snapshot();
    for name in ["item", "a/file", "a-b/file", "other/file"] {
        t.chmod(name, 0o644);
    }
    fs::remove_file(t.path("other/file")).unwrap();
    fs::create_dir_all(t.path("a/extra")).unwrap();
    fs::create_dir_all(t.path("other/extra")).unwrap();
    // A name that was mistyped must not pass for success.
    t.run(2, &["restore", "a", "a-b/fil"]);
    t.run(2, &["diff", "../a"]);
    assert_eq!(t.mode("a/file"), 0o644);
    let out = t.run(1, &["diff", "a-b", "./a/"]).stdout;
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "a/file\na-b/file\n-perms        rw-------\n+perms        rw-r--r--\na/extra/\n+dir\n"
    );
    t.run(0, &["restore", "--prune", "a"]);
    assert_eq!(t.mode("a/file"), 0o600);
    assert!(!t.path("a/extra").exists() && t.path("other/extra").exists());
    assert_eq!((t.mode("a-b/file"), t.mode("item")), (0o644, 0o644));
    t.run(0, &["diff", "a"]);
    assert_eq!(t.snapshot(), before);
}
#[test]
fn accounts_of_another_system_replace_the_local_ones() {
    let t = Tree::new();
    fs::create_dir(t.path("etc")).unwrap();
    let meta = t.path("item").metadata().unwrap();
    let (uid, gid) = (meta.uid(), meta.gid());
    // The first line for a number names it. The host does not know "elsewhere".
    write(
        &t,
        "etc/passwd",
        format!("  # note\n+::::::\nelsewhere:x:{uid}:{gid}::/:\nsecond:x:{uid}:0::/:\n"),
    );
    // macOS has such numbers. The second one means that nothing changes.
    let odd = "nobody:*:-2:\nnogroup:*:-1:\n";
    write(&t, "etc/group", format!("{odd}team:x:{gid}\r\n"));
    t.run(0, &["save", "--accounts", "etc", "item"]);
    let saved = t.entry("item");
    assert_eq!(saved["owner"], json!(["elsewhere", uid]));
    assert_eq!(saved["group"], json!(["team", gid]));
    t.run(0, &["diff", "--accounts", "etc"]);

    write(&t, "etc/passwd", format!("elsewhere:x:{}:0::/:\n", uid + 1));
    let out = t.run(1, &["diff", "--accounts", "etc"]).stdout;
    let text = String::from_utf8(out).unwrap();
    let owner = format!("-owner        elsewhere\n+owner        {uid}\n");
    assert!(text.contains(&owner), "{text}");
    for broken in ["elsewhere:x\n", "elsewhere:x:4294967296:\n", ":x:1:\n"] {
        write(&t, "etc/group", broken);
        t.run(1, &["restore", "--accounts", "etc"]);
    }
    fs::remove_file(t.path("etc/group")).unwrap();
    let text = stderr(&t.run(1, &["restore", "--accounts", "etc"]));
    assert!(text.contains("etc/group"), "{text}");
}

#[test]
fn an_account_can_have_another_name_here() {
    let t = Tree::new();
    fs::create_dir(t.path("etc")).unwrap();
    let meta = t.path("item").metadata().unwrap();
    let (uid, gid) = (meta.uid(), meta.gid());
    write(&t, "etc/group", format!("http:x:{gid}:\n"));
    let row = |name: &str| {
        // The number belongs to nobody, so without the lists it would be used.
        format!(
            r#"{{"path":"item","type":"file","owner":["{name}",{0}],"group":["{name}",{0}]}}"#,
            uid + 7
        )
    };
    let same = r#"[["www-data","http","www"]]"#;
    let header = HEADER.trim_end().replace(
        '}',
        &format!(r#","aliases":{{"users":{same},"groups":{same}}}}}"#),
    );
    let accounts = ["--accounts", "etc"];
    let run = |code, command| {
        let out = t.run(code, &[&[command], &accounts[..]].concat());
        String::from_utf8(out.stdout.clone()).unwrap() + &stderr(&out)
    };
    // The name itself, then the one listed name that exists, then the number.
    for (passwd, code, says) in [
        (format!("http:x:{uid}:0::/:\n"), 0, ""),
        (format!("http:x:{uid}:0::/:\nwww:x:{uid}:0::/:\n"), 0, ""),
        (
            format!("http:x:{uid}:0::/:\nwww-data:x:{}:0::/:\n", uid + 1),
            1,
            "-owner        www-data",
        ),
        (
            format!("http:x:{uid}:0::/:\nwww:x:{}:0::/:\n", uid + 1),
            2,
            "it could be any of http, www",
        ),
        ("other:x:1:0::/:\n".into(), 1, "using number"),
    ] {
        write(&t, "etc/passwd", passwd);
        write(&t, ".metadata", format!("{header}\n{}\n", row("www-data")));
        let text = run(code, "diff");
        assert!(text.contains(says), "{text}");
    }
    // The recorded name stays, so systems do not undo each other's.
    write(&t, "etc/passwd", format!("http:x:{uid}:0::/:\n"));
    run(0, "save");
    assert_eq!(t.entry("item")["owner"][0], "www-data");
    assert_eq!(t.entry("item")["group"][0], "www-data");
}
#[test]
fn windows_accounts_give_nobody_access_here() {
    let t = Tree::new();
    // 544 is the last part of the Windows group of administrators.
    let admins = r#"["BUILTIN\\Administrators","S-1-5-32-544"]"#;
    let row = format!(
        r#"{{"path":"item","type":"file","perms":[{{"group":{admins},"allow":"rw-"}},"rw-------"],"windows_owner":{admins}}}"#
    );
    t.chmod("item", 0o640);
    t.record("", &[&row]);
    let text = stderr(&t.run(2, &["restore"]));
    assert!(text.contains("belong in windows_perms"), "{text}");
    assert_eq!(t.mode("item"), 0o640);
}

#[test]
fn examples_are_written_as_save_would() {
    let t = Tree::new();
    let mut count = 0;
    for file in fs::read_dir(project("examples")).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_some_and(|e| e == "jsonl") {
            let text = fs::read_to_string(&path).unwrap();
            write(&t, ".metadata", &text);
            let out = t.run(0, &["dump"]);
            assert_eq!(String::from_utf8(out.stdout).unwrap(), text);
            count += 1;
        }
    }
    assert_eq!(count, 3);
}
#[test]
fn dump_shows_all_that_would_be_restored() {
    let t = Tree::new();
    write(&t, "item", "");
    // The time is not among the fields, but it is on the line.
    let line = r#"{"path":"item","type":"file","perms":"rw-r--r--","time":"2001-09-09T01:46:40Z"}"#;
    t.record(r#","fields":["perms"]"#, &[line]);
    let shown = t.run(0, &["dump"]);
    assert_eq!(String::from_utf8(shown.stdout).unwrap(), t.snapshot());
    t.run(0, &["restore"]);
    let modified = fs::metadata(t.path("item")).unwrap().modified().unwrap();
    let since = modified.duration_since(std::time::UNIX_EPOCH).unwrap();
    assert_eq!(since.as_secs(), 1_000_000_000);
    // From here on only what the list names is kept.
    t.run(0, &["save"]);
    assert!(!t.snapshot().contains("time"));
}

#[test]
fn fields_must_be_known() {
    let t = Tree::new();
    for list in [r#"["windows_perms"]"#, r#"["mtime"]"#, "1"] {
        fs::write(
            t.path(".metadata"),
            format!("{{\"metastore\":1,\"fields\":{list}}}\n"),
        )
        .unwrap();
        t.run(2, &["dump"]);
    }
}
#[test]
fn nothing_is_said_twice_or_left_empty() {
    let t = Tree::new();
    let row = |rest: &str| format!(r#"{{"path":"item","type":"file",{rest}}}"#);
    for (settings, rest) in [
        (r#","aliases":{}"#, r#""perms":"rw-------""#),
        (r#","fields":["perms","perms"]"#, r#""perms":"rw-------""#),
        ("", r#""flags":[]"#),
        ("", r#""flags":["nodump","nodump"]"#),
        (
            "",
            r#""perms":["setuid","setuid",{"who":"everyone","allow":["read"]},"rw-------"]"#,
        ),
        (
            "",
            r#""perms":["closed","closed",{"who":"everyone","allow":["read"]},"rw-------"]"#,
        ),
        (
            "",
            r#""perms":[{"who":"everyone","log":["read"],"on":["failure","failure"]},"rw-------"]"#,
        ),
        (
            "",
            r#""perms":[{"who":"everyone","allow":["read","read"]},"rw-------"]"#,
        ),
        (
            "",
            r#""perms":[{"user":1,"allow":"r--","inherited":true},{"limit":"r--"},"rw-------"]"#,
        ),
    ] {
        t.record(settings, &[&row(rest)]);
        t.run(2, &["dump"]);
    }
}
#[test]
fn hard_links_keep_their_names_where_case_does_not_count() {
    let t = Tree::new();
    t.file("Foo", 0o600);
    if !t.path("foo").exists() {
        return;
    }
    fs::hard_link(t.path("Foo"), t.path("Bar")).unwrap();
    let row = |name: &str| format!(r#"{{"path":"{name}","type":"file","perms":"rw-r-----"}}"#);
    let names = || {
        let text = t.snapshot();
        let rows = text.lines().skip(1);
        let name = |row| serde_json::from_str::<serde_json::Value>(row).unwrap()["path"].clone();
        rows.map(name).collect::<Vec<_>>()
    };
    t.record("", &[&row("foo")]);
    t.run(0, &["save"]);
    assert_eq!(names(), [".", "Bar", "foo", "item"]);
    t.record("", &[&row("bar"), &row("foo")]);
    t.run(0, &["restore"]);
    assert_eq!(t.mode("Foo"), 0o640);
    t.run(0, &["save"]);
    assert_eq!(names(), [".", "bar", "foo", "item"]);
    // These two are one file here.
    t.record("", &[&row("Foo"), &row("foo")]);
    assert!(stderr(&t.run(1, &["save"])).contains("spelling collision"));
    // The same letter as one character and as two.
    fs::hard_link(t.path("Foo"), t.path("\u{e9}")).unwrap();
    if t.path("e\u{301}").exists() {
        t.record("", &[&row("bar"), &row("e\u{301}")]);
        t.run(0, &["save"]);
        assert_eq!(names(), [".", "Foo", "bar", "e\u{301}", "item"]);
    }
}
#[test]
fn names_of_one_file_are_restored_before_their_folders_close() {
    let t = Tree::new();
    for dir in ["one", "two"] {
        fs::create_dir(t.path(dir)).unwrap();
    }
    t.file("one/link", 0o600);
    fs::hard_link(t.path("one/link"), t.path("two/link")).unwrap();
    let dir = |name, mode| format!(r#"{{"path":"{name}","type":"dir","perms":"{mode}"}}"#);
    let link = |dir| format!(r#"{{"path":"{dir}/link","type":"file","perms":"rw-r-----"}}"#);
    for (one, two) in [("rwxr-xr-x", "---------"), ("---------", "rwxr-xr-x")] {
        t.chmod("one", 0o700);
        t.chmod("two", 0o700);
        t.chmod("one/link", 0o600);
        let rows = [dir("one", one), link("one"), dir("two", two), link("two")];
        t.record("", &rows.each_ref().map(String::as_str));
        t.run(0, &["restore"]);
        for (name, closed) in [("one", one == "---------"), ("two", two == "---------")] {
            assert_eq!(t.mode(name) == 0, closed, "{name}");
            t.chmod(name, 0o700);
        }
        assert_eq!(t.mode("one/link"), 0o640);
    }
}
#[test]
fn an_unreadable_folder_does_not_hide_other_differences() {
    let t = Tree::new();
    if t.path("item").metadata().unwrap().uid() == 0 {
        return;
    }
    for dir in ["empty", "known", "secret"] {
        fs::create_dir(t.path(dir)).unwrap();
    }
    let dir = |name| format!(r#"{{"path":"{name}","type":"dir","perms":"---------"}}"#);
    t.record("", &[ROOT, FILE, &dir("known")]);
    t.chmod("known", 0);
    t.chmod("secret", 0);
    let out = t.run(1, &["restore", "-n", "--prune"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.starts_with("item\n") && text.contains("\nempty/\n"),
        "{text}"
    );
    let restored = t.run(0, &["restore", "--prune"]);
    assert_eq!(t.mode("item"), 0o640, "{}", stderr(&restored));
    assert!(!t.path("empty").exists() && !t.path("secret").exists());
    t.chmod("known", 0o700);
}
#[test]
fn a_snapshot_outside_the_worktree_can_be_used() {
    let t = Tree::git();
    fs::create_dir_all(t.path("a/b")).unwrap();
    fs::write(t.path("snap"), format!("{HEADER}{ROOT}\n")).unwrap();
    let run = |file: &str| {
        let out = t
            .command(EXE)
            .current_dir(t.path("a/b"))
            .args(["-f", file, "save"])
            .output();
        out.unwrap().status.code()
    };
    assert_eq!(run("snap"), Some(1));
    assert_eq!(run("../../snap"), Some(0));
}

#[test]
fn unreadable_ignored_directory_is_never_opened() {
    let t = Tree::git();
    fs::create_dir(t.path("private")).unwrap();
    t.file("private/data", 0o600);
    fs::write(t.path(".gitignore"), "/private/\n").unwrap();
    t.chmod("private", 0);
    let before = t.path("private").metadata().unwrap().ctime_nsec();
    let out = t
        .command(env!("CARGO_BIN_EXE_metastore"))
        .arg("save")
        .output()
        .unwrap();
    let after = t.path("private").metadata().unwrap().ctime_nsec();
    t.chmod("private", 0o700);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(before, after);
    assert!(!t.snapshot().contains("private"));
}

#[test]
fn save_keeps_a_permitted_snapshot_group() {
    let t = Tree::new();
    let own = t.path("item").metadata().unwrap().gid();
    let Some(group) = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .map(|g| g.as_raw())
        .find(|&g| g != own && std::os::unix::fs::chown(t.path("item"), None, Some(g)).is_ok())
    else {
        return;
    };
    t.run(0, &["save"]);
    std::os::unix::fs::chown(t.path(".metadata"), None, Some(group)).unwrap();
    t.chmod("item", 0o640);
    t.run(0, &["save"]);
    assert_eq!(t.path(".metadata").metadata().unwrap().gid(), group);
    assert!(t.snapshot().contains("rw-r-----"));
}

#[test]
fn lock_stays_out_of_the_worktree() {
    let t = Tree::git();
    fs::create_dir(t.path("sub")).unwrap();
    t.run(0, &["save", "--file", "sub/snapshot"]);
    t.run(0, &["save"]);
    let status = t
        .command("git")
        .args(["status", "--porcelain", "-uall"])
        .output()
        .unwrap();
    let text = String::from_utf8(status.stdout).unwrap();
    assert!(!text.contains("lock"), "{text}");
    assert!(t.path(".git/.metadata.lock").is_file());

    let plain = Tree::new();
    plain.run(0, &["save", "--file", "snapshot"]);
    assert!(plain.path("snapshot.lock").is_file());
}

#[test]
fn missing_directory_is_created_below_a_read_only_one() {
    let t = Tree::new();
    fs::create_dir_all(t.path("a/b")).unwrap();
    t.chmod("a", 0o555);
    t.run(0, &["save"]);
    t.chmod("a", 0o755);
    fs::remove_dir(t.path("a/b")).unwrap();
    t.chmod("a", 0o555);
    t.run(0, &["restore"]);
    assert!(t.path("a/b").is_dir());
    assert_eq!(t.mode("a"), 0o555);
    t.chmod("a", 0o755);
}

#[test]
fn symlinked_parent_blocks_only_what_is_below_it() {
    for t in [Tree::new(), Tree::git()] {
        fs::create_dir_all(t.path("d/e")).unwrap();
        t.file("d/e/f", 0o600);
        t.file("z", 0o640);
        if t.path(".git").exists() {
            t.tool("git", &["add", "."]);
        }
        t.run(0, &["save"]);
        fs::rename(t.path("d"), t.path("moved")).unwrap();
        symlink("moved", t.path("d")).unwrap();
        t.chmod("z", 0o600);
        t.chmod("moved/e/f", 0o644);
        let text = stderr(&t.run(1, &["restore"]));
        let expected = "error: 2 files: cannot be checked: a parent is a symbolic link";
        assert!(text.contains(expected), "{text}");
        assert_eq!((t.mode("z"), t.mode("moved/e/f")), (0o640, 0o644));
    }
}

#[test]
fn other_repositories_inside_the_worktree_are_left_alone() {
    let t = Tree::git();
    t.commit("x");
    t.tool("git", &["init", "-q", "clone"]);
    t.tool("git", &["worktree", "add", "-q", "linked"]);
    for name in ["clone/deep/empty", "linked/empty", "own"] {
        fs::create_dir_all(t.path(name)).unwrap();
    }
    t.run(0, &["save"]);
    let text = t.snapshot();
    assert!(text.contains(r#""path":"own""#));
    assert!(
        !text.contains("clone") && !text.contains("linked"),
        "{text}"
    );
    fs::create_dir(t.path("own/extra")).unwrap();
    t.run(0, &["restore", "--prune"]);
    assert!(!t.path("own/extra").exists());
    assert!(t.path("clone/deep/empty").is_dir() && t.path("linked/empty").is_dir());
}

#[test]
fn repositories_with_longer_object_names_work() {
    let t = Tree::new();
    t.tool("git", &["init", "-q", "--object-format=sha256"]);
    t.tool("git", &["add", "item"]);
    t.run(0, &["save"]);
    assert_eq!(t.entry("item")["perms"], "rw-------");
    t.run(0, &["diff"]);
}

#[test]
fn warnings_about_git_entries_are_grouped() {
    let t = Tree::git();
    for name in ["a", "b", "c", "d"] {
        t.file(name, 0o644);
    }
    t.tool("git", &["add", "."]);
    t.run(0, &["save"]);
    t.chmod("a", 0o755);
    t.chmod("b", 0o755);
    fs::remove_file(t.path("c")).unwrap();
    fs::remove_file(t.path("d")).unwrap();
    let text = stderr(&t.run(0, &["save"]));
    // Git still has `c` and `d`, so their lines stay without a word.
    let expected = "warning: 2 files: Git has another executable bit for it\n";
    assert_eq!(text, expected);
    assert_eq!(paths(&t), [".", "a", "b", "c", "d", "item"]);
}

#[test]
fn storage_errors_name_the_file() {
    let t = Tree::git();
    assert!(stderr(&t.run(1, &["save", "--file", "none/x"])).contains("none/x: "));
    t.run(0, &["save"]);
    if can_be_refused(&t) {
        t.chmod(".git/.metadata.lock", 0o400);
        assert!(stderr(&t.run(1, &["save"])).contains("cannot open the lock"));
    }
}

#[test]
fn rules_from_windows_become_a_mode_and_stay_recorded() {
    let t = Tree::new();
    let row = |windows: &str| {
        let line = format!(r#"{{"path":"item","type":"file","windows_perms":{windows}}}"#);
        t.record("", &[&line]);
    };
    // The file only has the rules of its folder, which say nothing here.
    row(r#""inherit""#);
    let before = t.mode("item");
    for args in [&["restore"][..], &["restore", "--permissive"]] {
        t.run(0, args);
        assert_eq!(t.mode("item"), before);
    }
    t.run(0, &["save"]);
    assert!(!t.snapshot().contains("windows"), "{}", t.snapshot());

    let everyone = r#"{"who":"everyone","allow":["read","read_info","sync"]}"#;
    let rules = format!("[{everyone}]");
    row(&rules);
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0o644);
    t.run(0, &["diff"]);
    t.run(0, &["save"]);
    let text = t.snapshot();
    // They still say the same, so nothing has to be added.
    assert!(!text.contains(r#""item","type":"file","perms""#), "{text}");
    assert!(text.contains(&rules), "{text}");
    // From now on the mode counts here.
    t.tool("chmod", &["600", "item"]);
    t.run(1, &["diff"]);
    t.run(0, &["save"]);
    let text = t.snapshot();
    assert!(
        text.contains("rw-------") && text.contains(&rules),
        "{text}"
    );
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0o600);

    // Nobody here is known to be the one who may not write.
    let intern = r#"{"user":["X\\intern","S-1-5-21-1-2-3-9"],"deny":["write","append"]}"#;
    let everyone = r#"{"who":"everyone","allow":["read","write","append"]}"#;
    row(&format!("[{intern},{everyone}]"));
    for (option, mode) in [(None, 0o644), (Some("--permissive"), 0o666)] {
        t.run(0, &Vec::from_iter(["restore"].into_iter().chain(option)));
        assert_eq!(t.mode("item"), mode);
        t.run(0, &["save"]);
        // Neither is an edit.
        assert!(t.entry("item").get("perms").is_none(), "{}", t.snapshot());
    }
}

#[test]
fn accounts_from_windows_open_nothing_by_mistake() {
    let t = Tree::new();
    fs::create_dir(t.path("etc")).unwrap();
    let meta = t.path("item").metadata().unwrap();
    let group = format!("network:x:{}:\n", meta.gid());
    fs::write(t.path("etc/passwd"), "").unwrap();
    fs::write(t.path("etc/group"), group).unwrap();
    let mode = |rules: &str| {
        let row = format!(r#"{{"path":"item","type":"file","windows_perms":[{rules}]}}"#);
        t.chmod("item", 0o600);
        t.record("", &[&row]);
        t.run(0, &["restore", "--accounts", "etc"]);
        t.mode("item")
    };
    // Everyone who came over the network is not the group with that name.
    let network = |sid: &str| {
        mode(&format!(
            r#"{{"group":["X\\network","{sid}"],"allow":["read"]}}"#
        ))
    };
    assert_eq!(network("S-1-5-21-1-2-3-1005"), 0o640);
    assert_eq!(network("S-1-5-2"), 0o600);
    // Nobody here is known to be the one who may not read.
    let interns = r#"{"group":["X\\interns","S-1-5-21-1-2-3-9"],"deny":["read"]}"#;
    let everyone = r#"{"who":"everyone","allow":["read"]}"#;
    assert_eq!(mode(everyone), 0o644);
    assert_eq!(mode(&format!("{interns},{everyone}")), 0o600);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_removed_access_list_and_a_new_mode_are_one_difference() {
    let t = Tree::new();
    t.record(
        "",
        &[r#"{"path":"item","type":"file","perms":"rw-r--r--"}"#],
    );
    #[cfg(target_os = "linux")]
    {
        // The owner, user 0, the group, the limit and everyone else.
        let rows = [
            (1, 6, !0),
            (2, 7, 0),
            (4, 4, !0),
            (16, 7, !0),
            (32, 4, !0u32),
        ];
        let mut list = 2u32.to_le_bytes().to_vec();
        for (tag, rights, id) in rows {
            list.extend([tag, 0, rights, 0]);
            list.extend(id.to_le_bytes());
        }
        t.set("item", "system.posix_acl_access", &list);
    }
    #[cfg(target_os = "macos")]
    t.tool("chmod", &["+a", "everyone deny delete", "item"]);
    let out = t.run(1, &["diff", "--json"]).stdout;
    let found: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert!(found["now"].is_array(), "{found}");
    assert_eq!(found["saved"], "rw-r--r--");
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
}

#[test]
fn names_of_one_file_agree_on_their_rules_from_windows() {
    let t = Tree::new();
    fs::hard_link(t.path("item"), t.path("link")).unwrap();
    let row = |path: &str, name: &str, right: &str| {
        json!({"path":path,"type":"file","windows_perms":[
            {"user":[name, "S-1-5-21-1-2-3-1001"],"allow":[right]}, "inherit"]})
        .to_string()
    };
    for (name, right, same) in [("CORP\\new", "read", true), ("CORP\\old", "write", false)] {
        for (a, b) in [("item", "link"), ("link", "item")] {
            let mut rows = [row(a, "CORP\\old", "read"), row(b, name, right)];
            rows.sort();
            t.record("", &rows.each_ref().map(String::as_str));
            let out = t.command(EXE).arg("diff").output().unwrap();
            let refused = stderr(&out).contains("incompatible access requirements");
            assert_eq!(refused, !same, "{}", stderr(&out));
        }
    }
}
#[test]
fn a_closed_output_ends_the_program_quietly() {
    let t = Tree::new();
    t.run(0, &["save"]);
    t.chmod("item", 0o644);
    for (code, args) in [
        (1, &["dump"][..]),
        (2, &["diff"]),
        (2, &["diff", "--json"]),
        (2, &["restore", "-n"]),
        (1, &["completions", "bash"]),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = t.command(EXE).args(args).stdout(writer).output().unwrap();
        assert_eq!(
            (out.status.code(), stderr(&out)),
            (Some(code), String::new())
        );
    }
}

#[test]
fn concurrent_writers_keep_unchanged_generation() {
    let t = Tree::new();
    t.run(0, &["save"]);
    let before = t.snapshot();
    let inode = || fs::metadata(t.path(".metadata")).unwrap().ino();
    let old = inode();
    let writers: Vec<_> = (0..4)
        .map(|_| t.command(EXE).arg("save").spawn().unwrap())
        .collect();
    for mut child in writers {
        assert!(child.wait().unwrap().success())
    }
    assert_eq!(before, t.snapshot());
    assert_eq!(old, inode());
}
#[test]
fn failed_late_validation_preserves_mode() {
    let t = Tree::new();
    t.chmod("item", 0o600);
    t.record(
        "",
        &[
            r#"{"path":"item","type":"file","perms":"rw-r--r--"}"#,
            r#"{"path":"item-2","type":"file"}"#,
            r#"{"path":"item/sub","type":"file"}"#,
        ],
    );
    t.run(2, &["restore"]);
    assert_eq!(t.mode("item"), 0o600);
}
#[test]
fn scoped_walk_and_prune_stay_below_nested_anchor() {
    let t = Tree::new();
    let root = t.0.path();
    for path in [
        "outer/tree/a/b",
        "outer/tree/c/d",
        "outer/tree/keep",
        "outer/sibling",
        "a/b",
    ] {
        fs::create_dir_all(root.join(path)).unwrap();
    }
    fs::write(root.join("outer/tree/keep/data"), b"keep").unwrap();
    let dump = t.run(0, &["dump", "outer/tree"]);
    let mut names = String::from_utf8(dump.stdout)
        .unwrap()
        .lines()
        .skip(1)
        .map(|line| {
            let entry: serde_json::Value = serde_json::from_str(line).unwrap();
            entry["path"].as_str().unwrap().to_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        [
            "outer/tree",
            "outer/tree/a",
            "outer/tree/a/b",
            "outer/tree/c",
            "outer/tree/c/d",
            "outer/tree/keep",
            "outer/tree/keep/data"
        ]
    );
    t.record("", &[r#"{"path":"outer/tree","type":"dir"}"#]);
    t.run(0, &["restore", "--prune"]);
    for path in ["outer/tree/a", "outer/tree/c"] {
        assert!(!root.join(path).exists());
    }
    for path in ["outer/tree/keep/data", "outer/sibling", "a/b"] {
        assert!(root.join(path).exists());
    }
}
#[test]
fn prune_precedes_restrictive_directory_finalization() {
    let t = Tree::new();
    let root = t.0.path();
    fs::create_dir_all(root.join("parent/extra")).unwrap();
    t.record(
        "",
        &[r#"{"path":"parent","type":"dir","perms":"r-x------"}"#],
    );
    // The second time the folder is closed already.
    for _ in 0..2 {
        t.run(0, &["restore", "--prune"]);
        assert!(!root.join("parent/extra").exists());
        assert_eq!(t.mode("parent"), 0o500);
        t.chmod("parent", 0o700);
        fs::create_dir(root.join("parent/extra")).unwrap();
        t.chmod("parent", 0o500);
    }
    t.chmod("parent", 0o700);
}
#[test]
fn unreadable_subtree_requires_confirmed_history() {
    let t = Tree::new();
    let root = t.0.path();
    let parent = root.join("blocked");
    fs::create_dir(&parent).unwrap();
    let child = parent.join("child");
    fs::write(&child, b"data").unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o400)).unwrap();
    if child.metadata().is_ok() {
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    t.run(1, &["save"]);
    assert!(!root.join(".metadata").exists());
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    t.run(0, &["save"]);
    let before = t.snapshot();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o400)).unwrap();
    let saved = t.run(0, &["save"]);
    assert!(stderr(&saved).contains("keeping what was saved"));
    assert_eq!(t.snapshot(), before);
    t.run(2, &["diff"]);
    // This restores the recorded permissions, which opens it again.
    t.run(0, &["restore", "--prune"]);
    assert_eq!(parent.metadata().unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::read(child).unwrap(), b"data");
}
// The access list of a link needs its whole path on macOS.
#[cfg(not(target_os = "macos"))]
#[test]
fn rooted_paths_can_exceed_one_syscall_without_following_links() {
    use rustix::fs::{Mode, OFlags, mkdirat, openat, symlinkat};
    let t = Tree::new();
    let mut parent = fs::File::open(t.0.path()).unwrap();
    let part = "segment".repeat(30);
    let mut path = std::path::PathBuf::new();
    for _ in 0..21 {
        mkdirat(&parent, &part, Mode::RWXU).unwrap();
        parent = openat(
            &parent,
            &part,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap()
        .into();
        path.push(&part);
    }
    let file = openat(&parent, "leaf", OFlags::CREATE | OFlags::RDWR, Mode::RWXU).unwrap();
    symlinkat(".", &parent, "link").unwrap();
    let leaf = path.join("leaf");
    assert!(leaf.as_os_str().len() > libc::PATH_MAX as usize);
    t.run(0, &["save"]);
    assert!(t.snapshot().contains(leaf.to_str().unwrap()));
    rustix::fs::fchmod(&file, Mode::RUSR).unwrap();
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
    t.run(1, &["dump", path.join("link/leaf").to_str().unwrap()]);
}
#[test]
fn missing_and_present_names_come_in_the_order_of_the_snapshot() {
    let t = Tree::new();
    let root = t.0.path();
    fs::create_dir(root.join("a")).unwrap();
    fs::write(root.join("a/b"), b"").unwrap();
    t.chmod("a/b", 0o644);
    t.record(
        "",
        &[
            r#"{"path":"a","type":"dir"}"#,
            r#"{"path":"a-b","type":"file"}"#,
            r#"{"path":"a/b","type":"file","perms":"rw-------"}"#,
            r#"{"path":"z","type":"file"}"#,
        ],
    );
    let out = String::from_utf8(t.run(1, &["diff", "--json"]).stdout).unwrap();
    let rows = out.lines().map(|line| {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        (row["path"].clone(), row["property"].clone())
    });
    let expected: [(serde_json::Value, serde_json::Value); 4] = [
        ("a/b".into(), "perms".into()),
        ("a-b".into(), "missing".into()),
        ("z".into(), "missing".into()),
        ("item".into(), "unrecorded".into()),
    ];
    assert!(rows.eq(expected), "{out}");
}
#[test]
fn special_modes_without_opening_data_streams() {
    let t = Tree::new();
    t.tool("mkfifo", &["pipe"]);
    let _socket = std::os::unix::net::UnixListener::bind(t.path("endpoint")).unwrap();
    t.tool("chmod", &["640", "pipe", "endpoint"]);
    t.run(0, &["save", "pipe", "endpoint"]);
    t.tool("chmod", &["600", "pipe", "endpoint"]);
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    for name in ["pipe", "endpoint"] {
        assert_eq!(t.mode(name), 0o640);
    }
    t.run(0, &["diff"]);
}
#[test]
fn negation_requires_reachable_parents_even_with_explicit_roots() {
    let t = Tree::new();
    let dir = t.path("private");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("child"), "contents").unwrap();
    let path = t.path(".metadata");
    let header = r#"{"metastore":1,"ignore":["/private/","!/private/child"]}"#;
    fs::write(&path, format!("{header}\n")).unwrap();
    t.run(0, &["save", "private/child"]);
    assert_eq!(t.snapshot().lines().filter(|v| !v.is_empty()).count(), 1);
    fs::write(
        path,
        format!("{header}\n{{\"path\":\"private/child\",\"type\":\"file\"}}\n"),
    )
    .unwrap();
    let out = t.run(0, &["dump"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 1);
}
#[test]
fn blocked_parent_does_not_stop_unrelated_restoration() {
    let t = Tree::new();
    let root = t.0.path();
    fs::create_dir(root.join("a")).unwrap();
    fs::write(root.join("a/child"), "").unwrap();
    t.chmod("item", 0o600);
    t.run(0, &["save", "a/child", "item"]);
    fs::rename(root.join("a"), root.join("aside")).unwrap();
    fs::write(root.join("a"), "").unwrap();
    t.chmod("item", 0o644);
    let diff = t.run(2, &["diff"]);
    assert!(String::from_utf8_lossy(&diff.stdout).starts_with("item\n"));
    assert!(stderr(&t.run(1, &["restore"])).contains("a/child"));
    assert_eq!(t.mode("item"), 0o600);
}
#[test]
fn absent_name_with_a_reused_number_blocks_only_that_identity() {
    let t = Tree::new();
    let row = format!(
        r#"{{"path":"item","type":"file","perms":"rw-r--r--","owner":{ABSENT},"group":{ABSENT}}}"#
    );
    t.record("", &[&row]);
    let out = t.run(2, &["diff"]);
    let text = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(
        text.contains("item\n-perms        rw-r--r--\n+perms        rw-------\n"),
        "{text}"
    );
    assert!(stderr(&out).contains("metastore-absent-account"));
    let out = t.run(1, &["restore"]);
    assert_eq!(t.mode("item"), 0o644);
    let text = stderr(&out);
    assert!(text.contains("item: owner: no ") && text.contains("item: group: no "));
    assert_eq!(text.matches("belongs to another").count(), 2, "{text}");

    let out = t.run(0, &["save"]);
    assert!(stderr(&out).contains("metastore-absent-account"));
    let meta = t.path("item").metadata().unwrap();
    let saved = t.entry("item");
    let id = |v: &serde_json::Value| v.get(1).unwrap_or(v).as_u64();
    assert_eq!(id(&saved["owner"]), Some(meta.uid().into()));
    assert_eq!(id(&saved["group"]), Some(meta.gid().into()));
}
#[test]
fn absent_name_without_a_number_is_accepted_and_unresolved() {
    let t = Tree::new();
    t.record("", &[r#"{"path":"item","type":"file","perms":"rwxr-xr-x","owner":["metastore-absent-account"]}"#],
    );
    t.run(0, &["dump"]);
    t.run(1, &["restore"]);
    assert_eq!(t.mode("item"), 0o755);
}
#[test]
fn refused_owner_still_restores_mode_and_is_summarized() {
    let t = Tree::new();
    if !can_be_refused(&t) {
        return;
    }
    t.file("other", 0o600);
    t.record(
        "",
        &["item", "other"]
            .map(|p| format!(r#"{{"path":"{p}","type":"file","perms":"rw-r--r--","owner":0}}"#))
            .each_ref()
            .map(String::as_str),
    );
    let quiet = stderr(&t.run(1, &["restore"]));
    assert_eq!((t.mode("item"), t.mode("other")), (0o644, 0o644));
    assert!(
        quiet.contains("error: 2 files: owner: needs root") && !quiet.contains("other:"),
        "{quiet}"
    );
    let detailed = stderr(&t.run(1, &["restore", "--verbose"]));
    assert!(
        detailed.contains("item: owner: needs root")
            && detailed.contains("other: owner: needs root"),
        "{detailed}"
    );
}
#[test]
fn refused_group_never_exposes_a_group_dependent_mode() {
    let t = Tree::new();
    if !can_be_refused(&t) {
        return;
    }
    // Live mode, recorded mode and the result under the wrong group.
    let cases = [
        (0o600, "rw-r-----", 0o600),
        (0o666, "rw-r-----", 0o600),
        (0o600, "rwxr-x---", 0o600),
        (0o777, "rwxrwxr-x", 0o755),
        (0o600, "rw-r--r--", 0o644),
        (0o666, "rw-------", 0o600),
    ];
    for (live, recorded, expected) in cases {
        t.chmod("item", live);
        t.record(
            "",
            &[&format!(
                r#"{{"path":"item","type":"file","perms":"{recorded}","group":0}}"#
            )],
        );
        let text = stderr(&t.run(1, &["restore"]));
        assert_eq!(t.mode("item"), expected, "{live:o} to {recorded}: {text}");
        assert!(text.contains("group: needs root"), "{text}");
        let partial = matches!(recorded, "rw-r-----" | "rwxr-x---" | "rwxrwxr-x");
        assert_eq!(text.contains("group rights left out"), partial, "{text}");
    }
}
#[test]
fn refused_owner_withholds_setuid_only() {
    let t = Tree::new();
    if !can_be_refused(&t) {
        return;
    }
    for owner in [r#","owner":0"#, ""] {
        t.chmod("item", 0o600);
        t.record(
            "",
            &[&format!(
                r#"{{"path":"item","type":"file","perms":"rwsr-xr-x"{owner}}}"#
            )],
        );
        let text = stderr(&t.run(1, &["restore"]));
        assert_eq!(t.mode("item"), 0o755, "{text}");
        assert!(text.contains("setuid"), "{text}");
    }
}
#[test]
fn unknown_must_name_saved_fields() {
    let t = Tree::new();
    for fields in [
        r#""unknown":[]"#,
        r#""unknown":["perms"]"#,
        r#""unknown":["log"]"#,
        r#""caps":{},"unknown":["caps"]"#,
    ] {
        t.record(
            "",
            &[&format!(r#"{{"path":"item","type":"file",{fields}}}"#)],
        );
        t.run(2, &["dump"]);
    }
    fs::write(
        t.path(".metadata"),
        "{\"metastore\":1,\"fields\":[\"xattrs.user\"]}\n{\"path\":\"item\",\"type\":\"file\",\"unknown\":[\"caps\"]}\n",
    )
    .unwrap();
    t.run(2, &["dump"]);
}
#[test]
fn a_name_too_long_for_the_disk_stops_only_itself() {
    let t = Tree::new();
    t.chmod("item", 0o600);
    let long = "a".repeat(300);
    let rows = [
        format!(r#"{{"path":"{long}","type":"file","perms":"rw-r--r--"}}"#),
        r#"{"path":"item","type":"file","perms":"rw-r--r--"}"#.into(),
    ];
    t.record("", &rows.each_ref().map(String::as_str));
    let text = stderr(&t.run(2, &["diff"]));
    assert!(text.contains("cannot be checked"), "{text}");
    t.run(1, &["restore"]);
    assert_eq!(t.mode("item"), 0o644);
    t.run(0, &["save"]);
    assert!(!t.snapshot().contains(&long));
}
#[test]
fn file_times_are_restored_only_if_asked() {
    use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, UTIME_OMIT, utimensat};
    let t = Tree::new();
    // Older than the files themselves, which moves their birth on some systems.
    let set = |name: &str, seconds| {
        let last_access = Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT as _,
        };
        let last_modification = Timespec {
            tv_sec: seconds,
            tv_nsec: 0,
        };
        let times = Timestamps {
            last_access,
            last_modification,
        };
        utimensat(CWD, t.path(name), &times, AtFlags::SYMLINK_NOFOLLOW).unwrap();
    };
    let time = |name: &str| t.path(name).symlink_metadata().unwrap().mtime();
    fs::create_dir_all(t.path("dir/empty")).unwrap();
    t.file("dir/file", 0o600);
    fs::hard_link(t.path("dir/file"), t.path("again")).unwrap();
    std::os::unix::fs::symlink("file", t.path("dir/link")).unwrap();
    let names = ["dir/empty", "dir/file", "dir/link", "dir", "item"];
    let old = |n: usize| 1_000_000_000 + n as i64;
    let reset = || {
        for (n, name) in names.into_iter().enumerate() {
            set(name, old(n));
        }
    };
    let check = || {
        for (n, name) in names.into_iter().enumerate() {
            assert_eq!(time(name), old(n), "{name}");
        }
    };
    reset();
    t.run(0, &["save"]);
    assert!(!t.snapshot().contains(r#""time""#));

    let header = r#"{"metastore":1,"fields":["perms","time"]}"#;
    fs::write(t.path(".metadata"), format!("{header}\n")).unwrap();
    t.run(0, &["save"]);
    assert_eq!(t.entry("dir/file")["time"], "2001-09-09T01:46:41Z");
    // Writing the snapshot changes this one.
    assert_eq!(t.entry(".").get("time"), None);
    let saved = t.snapshot();
    t.run(0, &["diff"]);

    // Making the folder again changes the time of the one around it.
    fs::remove_dir(t.path("dir/empty")).unwrap();
    for name in names.into_iter().skip(1) {
        set(name, 1_500_000_000);
    }
    t.chmod("dir/file", 0o400);
    let text = String::from_utf8(t.run(1, &["diff"]).stdout).unwrap();
    let line = "-time         2001-09-09T01:46:44Z\n+time         2017-07-14T02:40:00Z\n";
    assert!(text.contains(line), "{text}");
    t.run(0, &["restore"]);
    check();
    assert_eq!(t.mode("dir/file"), 0o600);
    t.run(0, &["diff"]);
    t.run(0, &["restore"]);
    t.run(0, &["save"]);
    assert_eq!(t.snapshot(), saved);
    check();
}

/// These systems turn every access list into a mode, except for the own ones of
/// macOS.
const MODE_ONLY: bool = cfg!(any(
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "macos"
));
#[test]
fn only_restore_touches_a_file_its_owner_cannot_read() {
    for mode in [0, 0o200] {
        let t = Tree::new();
        t.chmod("item", mode);
        let before = changed(&t, "item");
        for args in [&["save"][..], &["diff"], &["dump", "item"]] {
            t.run(0, args);
            assert_eq!(changed(&t, "item"), before, "{args:?}");
        }
        t.run(0, &["restore"]);
        assert_eq!(t.mode("item"), mode);
    }
}
#[test]
fn an_unknown_user_blocks_only_a_list_that_needs_it() {
    let t = Tree::new();
    let perms = format!(r#"[{{"user":{ABSENT},"allow":"r--"}},"rw-r-----"]"#);
    let row = format!(r#"{{"path":"item","type":"file","perms":{perms}}}"#);
    t.record("", &[&row]);
    let (code, mode) = if MODE_ONLY { (0, 0o640) } else { (1, 0o600) };
    t.run(code, &["restore"]);
    assert_eq!(t.mode("item"), mode);
    t.run(0, &["save"]);
    let expected: Value = serde_json::from_str(&perms).unwrap();
    assert_eq!(t.entry("item")["perms"], expected);
}
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
#[test]
fn a_mode_never_stands_for_the_rules_of_new_files() {
    let t = Tree::new();
    fs::create_dir(t.path("parent")).unwrap();
    t.chmod("parent", 0o711);
    let rule = r#"{"who":"everyone","deny":["read"],"inherit":["file","dir","only"]}"#;
    let child = r#"{"path":"parent/new","type":"dir"}"#;
    for perms in [format!(r#"[{rule},"rwx------"]"#), r#""rwx------""#.into()] {
        let row =
            format!(r#"{{"path":"parent","type":"dir","perms":{perms},"default":"rwxrwxrwx"}}"#);
        t.record("", &[&row, child]);
        let text = stderr(&t.run(1, &["restore"]));
        assert!(text.contains("cannot establish child defaults"), "{text}");
        // Without them the new folder could be open to more people.
        assert!(!t.path("parent/new").exists());
        assert_eq!(t.mode("parent"), 0o711);
    }
}
fn ordered_acl_round_trip(t: &Tree, original: serde_json::Value) {
    let row = serde_json::json!({"path":"item","type":"file","perms":original});
    t.record("", &[&row.to_string()]);
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
    t.run(0, &["save"]);
    let bytes = t.snapshot();
    let item = t.entry("item");
    assert_eq!(item["perms"], original);
    t.run(0, &["save"]);
    assert_eq!(t.snapshot(), bytes);
}
#[test]
fn unusable_perms_are_named_as_the_reason_to_keep_the_owner() {
    let t = Tree::new();
    if !can_be_refused(&t) {
        return;
    }
    t.chmod("item", 0o4755);
    t.record("", &[r#"{"path":"item","type":"file","owner":0,"perms":[{"user":["nobody named so",0],"allow":"r--"},"rwsr-xr-x"]}"#]);
    let text = stderr(&t.run(1, &["restore"]));
    assert!(!text.contains("are not saved"), "{text}");
    if MODE_ONLY {
        // The list becomes a mode, which does not need the account.
        assert!(text.contains("setuid not set"), "{text}");
        assert_eq!(t.mode("item"), 0o744);
    } else {
        assert!(text.contains("the saved perms cannot be used"), "{text}");
        assert_eq!(t.mode("item"), 0o4755);
    }
}
#[test]
fn simplifying_append_keeps_the_source_either_way() {
    let t = Tree::new();
    t.record("", &[r#"{"path":"item","type":"file","perms":[{"who":"everyone","allow":["read","append"]}]}"#]);
    for (policy, mode, diff) in [
        (&["restore", "--permissive"][..], 0o666, 1),
        (&["restore"], 0o444, 0),
        // The last one wins.
        (&["restore", "--restrictive", "--permissive"], 0o666, 1),
        (&["restore", "--permissive", "--restrictive"], 0o444, 0),
    ] {
        // The preview with the same options sees a change before and none after.
        let preview = [&["restore", "-n"], &policy[1..]].concat();
        t.run(1, &preview);
        t.run(0, policy);
        assert_eq!(t.mode("item"), mode);
        t.run(0, &preview);
        t.run(diff, &["diff"]);
        t.run(0, &["save"]);
        let content = t.snapshot();
        assert!(content.contains(r#""allow":["read","append"]"#));
    }
}
#[test]
fn audit_only_preserves_access_and_survives_local_mode_edits() {
    let t = Tree::new();
    t.chmod("item", 0o640);
    t.record("", &[r#"{"path":"item","type":"file","perms":["log_closed",{"who":"everyone","alarm":["read"],"on":["failure"]},"rw-r-----"]}"#]);
    let out = t.run(0, &["restore", "--verbose"]);
    assert!(stderr(&out).contains("not supported here"));
    assert_eq!(t.mode("item"), 0o640);
    assert!(t.run(0, &["diff"]).stdout.is_empty());
    for (mode, basic) in [(0o640, "rw-r-----"), (0o600, "rw-------")] {
        t.chmod("item", mode);
        t.run(0, &["save"]);
        let bytes = t.snapshot();
        let file = t.entry("item");
        assert_eq!(
            file["perms"],
            serde_json::json!([
                "log_closed", {"who":"everyone","alarm":["read"],"on":["failure"]}, basic
            ])
        );
        t.run(0, &["save"]);
        assert_eq!(bytes, t.snapshot());
    }
}
#[test]
fn rights_that_a_mode_lacks_neither_stop_restore_nor_save() {
    let t = Tree::new();
    for perms in [
        r#"["closed",{"who":"owner","allow":["read","write","read_info","read_xattrs","read_perms","sync"]},"rw-------"]"#,
        r#"["auto",{"who":"owner","allow":["read","write","sync"]},"rw-------"]"#,
    ] {
        t.chmod("item", 0o644);
        t.record(
            "",
            &[&format!(
                r#"{{"path":"item","type":"file","perms":{perms}}}"#
            )],
        );
        t.run(1, &["diff"]);
        t.run(0, &["restore"]);
        assert_eq!(t.mode("item"), 0o600);
        t.run(0, &["diff"]);
        t.run(0, &["save"]);
        let kept: serde_json::Value = serde_json::from_str(perms).unwrap();
        assert_eq!(t.entry("item")["perms"], kept);
        t.chmod("item", 0o666);
        t.run(0, &["save"]);
    }
}
#[test]
fn mixed_audit_and_access_preserve_both_collections() {
    let t = Tree::new();
    let original = serde_json::json!([
        "log_auto",
        {"who":"owner","allow":["read","write"]},
        {"who":"everyone","log":["write"],"on":["success"]}
    ]);
    ordered_acl_round_trip(&t, original);
}
#[test]
fn unsupported_parent_policy_blocks_creation_before_mutation() {
    let t = Tree::new();
    let root = t.0.path();
    t.record("", &[r#"{"path":"item","type":"file","perms":"rw-------"}"#, r#"{"path":"parent","type":"dir","perms":[{"who":"everyone","allow":["read"],"inherit":["file","only","once"]}]}"#, r#"{"path":"parent/child","type":"dir"}"#]);
    let result = t.run(1, &["restore"]);
    assert!(stderr(&result).contains("cannot be changed"));
    assert!(!root.join("parent").exists());
    assert_eq!(t.mode("item"), 0o600);
}
#[test]
fn only_restore_opens_a_directory_its_owner_cannot_list() {
    let t = Tree::new();
    let parent = t.path("private");
    fs::create_dir(&parent).unwrap();
    fs::write(parent.join("child"), b"keep").unwrap();
    t.run(0, &["save"]);
    let recorded = t.snapshot();
    let edited: String = recorded
        .lines()
        .map(|l| {
            if l.contains(r#""path":"private","#) {
                let (head, tail) = l.split_once(r#""perms":""#).unwrap();
                format!("{head}\"perms\":\"-wx------{}\n", &tail[9..])
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    fs::write(t.path(".metadata"), edited).unwrap();
    fs::create_dir(parent.join("stray")).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o300)).unwrap();
    let ctime = || {
        let m = parent.metadata().unwrap();
        (m.ctime(), m.ctime_nsec())
    };
    let before = ctime();
    let unreadable = fs::read_dir(&parent).is_err();
    t.run(0, &["save"]);
    t.run(if unreadable { 2 } else { 0 }, &["diff"]);
    assert_eq!(ctime(), before);
    let snapshot = t.snapshot();
    assert!(snapshot.contains("private/child"));
    if unreadable {
        t.run(0, &["restore", "--prune"]);
        assert!(!parent.join("stray").exists());
    }
    assert!(parent.join("child").exists());
    assert_eq!(parent.metadata().unwrap().mode() & 0o777, 0o300);
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
}
#[test]
fn hard_link_compatibility_depends_on_the_simplified_rules() {
    let t = Tree::new();
    let root = t.0.path();
    fs::hard_link(t.path("item"), root.join("link")).unwrap();
    t.chmod("item", 0o640);
    t.record("", &[r#"{"path":"item","type":"file","perms":"r--r--r--"}"#, r#"{"path":"link","type":"file","perms":[{"who":"everyone","allow":["read","append"]}]}"#]);
    t.run(1, &["restore", "--permissive"]);
    assert_eq!(t.mode("item"), 0o640);
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0o444);
    t.run(0, &["diff"]);
}
#[test]
fn save_reverses_only_independent_special_bit_edits() {
    let t = Tree::new();
    let rule = serde_json::json!({"who":"everyone","allow":["read","append"]});
    let record = serde_json::json!({"path":"item","type":"file","perms":[rule]});
    t.record("", &[&record.to_string()]);
    t.run(0, &["restore", "--permissive"]);
    t.chmod("item", 0o4666);
    t.run(0, &["save"]);
    let before = t.snapshot();
    let saved = t.entry("item");
    assert_eq!(saved["perms"], serde_json::json!(["setuid", rule]));
    t.chmod("item", 0o750);
    let text = stderr(&t.run(0, &["save"]));
    assert!(
        text.contains("item: perms: kept as they were saved"),
        "{text}"
    );
    assert_eq!(before, t.snapshot());
}
// FreeBSD holds such lists only on some mounts, which freebsd.sh tests.
#[cfg(not(target_os = "freebsd"))]
#[test]
fn ordered_numeric_group_survives_named_acl_observation() {
    let t = Tree::new();
    let gid = t.0.path().metadata().unwrap().gid();
    let original = serde_json::json!([
        {"who":"owner","allow":["read","write","append"]}, {"group":gid,"allow":["read"]}
    ]);
    ordered_acl_round_trip(&t, original);
}
// FreeBSD holds such lists only on some mounts, which freebsd.sh tests.
#[cfg(not(target_os = "freebsd"))]
#[test]
fn ordered_numeric_user_survives_owner_alias_and_named_acl_observation() {
    let t = Tree::new();
    let uid = t.0.path().metadata().unwrap().uid();
    let original = serde_json::json!([
        {"who":"owner","allow":["read","write","append"]}, {"user":uid,"allow":["read"]}
    ]);
    ordered_acl_round_trip(&t, original);
}
// FreeBSD holds such lists only on some mounts, which freebsd.sh tests.
#[cfg(not(target_os = "freebsd"))]
#[test]
fn ordered_rule_and_masked_fallback_survive_native_round_trip() {
    let t = Tree::new();
    let meta = t.0.path().metadata().unwrap();
    let original = serde_json::json!([
        {"who":"everyone","allow":["exec"]},
        {"user":meta.uid(),"allow":"rw-"},
        {"group":meta.gid(),"allow":"rwx"},
        {"limit":"r--"},
        "rw-r-----"
    ]);
    ordered_acl_round_trip(&t, original);
    assert_eq!(t.mode("item"), 0o751);
}
// FreeBSD holds such lists only on some mounts, which freebsd.sh tests.
#[cfg(not(target_os = "freebsd"))]
#[test]
fn overlapping_group_upper_bound_round_trips() {
    let t = Tree::new();
    let root = t.0.path();
    let source = serde_json::json!([{"group":50111,"allow":["read"]}, {"group":50112,"allow":["write","append"]}]);
    let row = serde_json::json!({"path":"item","type":"file","perms":source});
    fs::write(
        root.join(".metadata"),
        format!("{{\"metastore\":1,\"paths\":[\"item\"]}}\n{row}\n"),
    )
    .unwrap();
    t.run(0, &["restore", "--permissive"]);
    t.run(0, &["save"]);
    let saved = t.entry("item");
    assert_eq!(saved["perms"], source);
}

#[test]
fn a_folder_opened_for_this_run_keeps_its_closed_mode() {
    let t = Tree::new();
    fs::create_dir(t.path("d")).unwrap();
    // Nobody here is this group, so the rules leave the mode as it is.
    let rules = r#"[{"group":["BUILTIN\\Administrators","S-1-5-32-544"],"allow":["all"]}]"#;
    let line = format!(r#"{{"path":"d","type":"dir","windows_perms":{rules}}}"#);
    t.record(r#","fields":["perms"]"#, &[&line]);
    t.chmod("d", 0);
    t.run(0, &["restore"]);
    let mode = t.mode("d");
    t.chmod("d", 0o700);
    assert_eq!(mode, 0);
}
#[test]
fn hard_links_in_a_folder_that_cannot_be_listed() {
    let t = Tree::new();
    fs::create_dir(t.path("d")).unwrap();
    t.file("d/one", 0o644);
    fs::hard_link(t.path("d/one"), t.path("d/two")).unwrap();
    let header = "{\"metastore\":1,\"fields\":[\"perms\"]}\n";
    write(&t, ".metadata", header);
    t.run(0, &["save"]);
    for (args, code) in [(["diff"], 1), (["save"], 0)] {
        // These can only look into a folder that they may list.
        if cfg!(any(target_os = "openbsd", target_os = "dragonfly")) && args == ["diff"] {
            continue;
        }
        t.chmod("d", 0o111);
        let out = t.command(EXE).args(args).output().unwrap();
        t.chmod("d", 0o755);
        assert_eq!(out.status.code(), Some(code), "{args:?} {}", stderr(&out));
        assert!(!stderr(&out).contains("error"), "{}", stderr(&out));
    }
    assert_eq!(paths(&t), [".", "d", "d/one", "d/two", "item"]);
}
#[test]
fn prune_goes_on_past_a_folder_that_cannot_be_opened() {
    let t = Tree::new();
    t.run(0, &["save"]);
    fs::create_dir(t.path("a")).unwrap();
    fs::create_dir(t.path("b")).unwrap();
    // `restore` does not touch a setuid folder to look into it.
    t.chmod("a", 0o4000);
    let refused = fs::read_dir(t.path("a")).is_err();
    let out = t
        .command(EXE)
        .args(["restore", "--prune"])
        .output()
        .unwrap();
    if refused {
        t.chmod("a", 0o700);
        assert!(
            stderr(&out).contains("a: permission denied"),
            "{}",
            stderr(&out)
        );
        assert_eq!(out.status.code(), Some(1));
    }
    assert!(!t.path("b").exists());
}
