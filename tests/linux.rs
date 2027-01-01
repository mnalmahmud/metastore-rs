//! What only Linux has, and mistakes there that must not come back.
#![cfg(target_os = "linux")]
mod common;
use common::*;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    process::Command,
};

#[test]
fn latent_grant_and_default_acl() {
    let t = Tree::new();
    if t.command("setfacl").arg("--version").output().is_err() {
        return;
    }
    let uid = fs::metadata(t.0.path()).unwrap().uid();
    t.tool("setfacl", &["-m", &format!("u:{uid}:rwx,m:r--"), "item"]);
    t.tool("setfacl", &["-dm", &format!("u:{uid}:rwx"), "."]);
    t.run(0, &["save"]);
    let original = t.snapshot();
    t.tool("setfacl", &["-b", "item"]);
    t.tool("setfacl", &["-k", "."]);
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
    t.run(0, &["save"]);
    assert_eq!(original, t.snapshot());
}
#[test]
fn nodump_round_trip() {
    let t = Tree::new();
    let item = fs::File::open(t.path("item")).unwrap();
    use rustix::fs::{IFlags, ioctl_getflags, ioctl_setflags};
    let Ok(flags) = ioctl_getflags(&item) else {
        return;
    };
    t.run(0, &["save"]);
    ioctl_setflags(&item, flags ^ IFlags::NODUMP).unwrap();
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    assert_eq!(flags, ioctl_getflags(item).unwrap());
}
#[test]
fn independent_requirements_share_an_inode() {
    let t = Tree::new();
    fs::hard_link(t.path("item"), t.path("link")).unwrap();
    t.record(
        r#","fields":["perms","xattrs.user"]"#,
        &[
            r#"{"path":"item","type":"file","perms":"rw-------","unknown":["xattrs.user"]}"#,
            r#"{"path":"link","type":"file","xattrs":{"user.note":"test"}}"#,
        ],
    );
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
    assert_eq!(t.mode("item"), 0o600);
    assert_eq!(t.get("item", "user.note").unwrap(), b"test");
}

#[test]
fn unavailable_parent_project_blocks_only_dependent_creation() {
    let t = Tree::new();
    fs::create_dir(t.path("parent")).unwrap();
    t.record(
        "",
        &[
            r#"{"path":"item","type":"file","perms":"rw-r-----"}"#,
            r#"{"path":"parent","type":"dir","project":42}"#,
            r#"{"path":"parent/new","type":"dir"}"#,
        ],
    );
    let result = t
        .command(EXE)
        .args(["restore", "--verbose"])
        .output()
        .unwrap();
    assert_eq!(t.mode("item"), 0o640);
    if result.status.success() {
        assert!(t.path("parent/new").is_dir());
        // Diff cannot tell when ext4 lacks its project feature.
        if !stderr(&result).contains("not supported") {
            t.run(0, &["diff"]);
        }
    } else {
        assert_eq!(result.status.code(), Some(1));
        assert!(stderr(&result).contains("cannot be created"));
        assert!(!t.path("parent/new").exists());
    }
}

#[test]
fn interrupted_waiter_leaves_snapshot_intact() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::{
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };
    let t = Tree::new();
    t.run(0, &["save"]);
    let before = t.snapshot();
    let path = t.path(".metadata.lock");
    let lock = fs::File::open(&path).unwrap();
    lock.lock().unwrap();
    let mut child = t
        .command(EXE)
        .arg("save")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut signaled = false;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("writer did not respond before lock release");
        }
        if !signaled
            && fs::read_dir(format!("/proc/{}/fd", child.id()))
                .unwrap()
                .flatten()
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|p| p == path))
        {
            kill_process(Pid::from_raw(child.id() as i32).unwrap(), Signal::TERM).unwrap();
            signaled = true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let out = child.wait_with_output().unwrap();
    assert!(signaled && out.status.code().is_some_and(|c| c != 0));
    assert!(stderr(&out).contains("interrupted"));
    assert_eq!(before, t.snapshot());
}

#[test]
fn simplified_directory_rules_prepare_defaults_before_child_creation() {
    use std::os::unix::fs::OpenOptionsExt;
    let t = Tree::new();
    let root = t.0.path();
    let uid = root.metadata().unwrap().uid();
    let perms = serde_json::json!([
        {"who":"everyone","allow":["read","write","exec"]}, "rwx------"
    ]);
    let default = serde_json::json!([{"user":uid,"allow":"rwx"}, "rwxr-x---"]);
    let parent = serde_json::json!({"path":"parent","type":"dir","perms":perms,"default":default});
    fs::write(
        root.join(".metadata"),
        format!(
            "{{\"metastore\":1}}\n{parent}\n{{\"path\":\"parent/private\",\"type\":\"dir\"}}\n"
        ),
    )
    .unwrap();
    t.run(0, &["restore"]);
    assert_eq!(t.mode("parent"), 0o755);
    let private = root.join("parent/private");
    assert_eq!(private.metadata().unwrap().mode() & 0o777, 0o700);
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o660)
        .open(private.join("report"))
        .unwrap();
    let dump = t.run(0, &["dump", "parent"]);
    let rows = dump
        .stdout
        .split(|&b| b == b'\n')
        .skip(1)
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows[1]["perms"][1], serde_json::json!({"limit":"---"}));
    // Every right that is given is in use, so no limit is written.
    assert_eq!(rows[1]["default"].as_array().unwrap().len(), 2);
    assert_eq!(rows[2]["perms"][1], serde_json::json!({"limit":"rw-"}));
    for row in &rows[1..] {
        assert_eq!(row["perms"][0]["allow"], "rwx");
    }
    t.run(0, &["diff"]);
    t.run(0, &["restore", "--permissive"]);
    assert_eq!(t.mode("parent"), 0o777);
    t.run(1, &["diff"]);
    t.run(0, &["save"]);
    let recorded = t.entry("parent");
    assert_eq!(
        (&recorded["perms"], &recorded["default"]),
        (&perms, &default)
    );
}

#[test]
fn publication_strips_inherited_named_grants_from_new_snapshot() {
    let t = Tree::new();
    let uid = t.0.path().metadata().unwrap().uid();
    t.tool("setfacl", &["-dm", &format!("u:{uid}:rwx"), "."]);
    t.run(0, &["save"]);
    let snapshot = t.path(".metadata");
    assert_eq!(snapshot.metadata().unwrap().mode() & 0o077, 0);
    let mut buf = [0; 128];
    assert_eq!(
        rustix::fs::getxattr(&snapshot, "system.posix_acl_access", &mut buf[..]),
        Err(rustix::io::Errno::NODATA)
    );
}

#[test]
fn rewriting_a_snapshot_keeps_its_own_access_list() {
    let t = Tree::new();
    let snapshot = t.path(".metadata");
    let acl = || {
        let mut buf = vec![0; 128];
        let n = rustix::fs::getxattr(&snapshot, "system.posix_acl_access", &mut buf[..]).ok()?;
        buf.truncate(n);
        Some(buf)
    };
    t.run(0, &["save"]);
    let uid = snapshot.metadata().unwrap().uid();
    t.tool("setfacl", &["-m", &format!("u:{uid}:r--"), ".metadata"]);
    let (before, mode) = (acl().unwrap(), snapshot.metadata().unwrap().mode());
    t.chmod("item", 0o700);
    let old = t.snapshot();
    t.run(0, &["save"]);
    assert_ne!(t.snapshot(), old);
    assert_eq!(acl().unwrap(), before);
    assert_eq!(snapshot.metadata().unwrap().mode(), mode);
}

#[test]
fn inherited_denials_affect_children_and_grandchildren_only() {
    use std::os::unix::fs::OpenOptionsExt;
    let t = Tree::new();
    let root = t.0.path();
    let parent = root.join("parent");
    fs::create_dir(&parent).unwrap();
    let policy = serde_json::json!([
        {"who":"everyone","deny":["read"],"inherit":["file","dir","only"]}, "rwx------"
    ]);
    let default = "rwxrwxrwx";
    let row = serde_json::json!({"path":"parent","type":"dir","perms":policy,
        "default":default});
    t.record("", &[&row.to_string()]);
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
    assert_eq!(parent.metadata().unwrap().mode() & 0o777, 0o700);
    let sub = parent.join("sub");
    fs::create_dir(&sub).unwrap();
    assert_eq!(sub.metadata().unwrap().mode() & 0o777, 0o333);
    for (path, mode) in [(parent.join("file"), 0o666), (sub.join("file"), 0o640)] {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .unwrap();
        assert_eq!(path.metadata().unwrap().mode() & 0o777, mode & 0o333);
    }
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
    t.run(0, &["save"]);
    let parent = t.entry("parent");
    assert_eq!(parent["perms"], policy);
    assert_eq!(parent["default"], default);
}

#[test]
fn foreign_properties_do_not_block_independent_linux_changes() {
    let t = Tree::new();
    let root = t.0.path();
    let file = root.join("item");
    t.record("", &[r#"{"path":"item","type":"file","perms":"rw-------","flags":["user_immutable"],"xattrs":{"com.apple.FinderInfo":"bytes","mac.biba":"high","user.note":"keep"}}"#]);
    let diff = t.run(1, &["diff"]);
    assert!(String::from_utf8_lossy(&diff.stdout).contains("user.note"));
    let result = t.run(0, &["restore", "--verbose"]);
    let diagnostics = stderr(&result);
    for key in ["com.apple", "user_immutable", "mac.biba"] {
        assert!(diagnostics.contains(key));
    }
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
    t.run(0, &["diff"]);
    t.run(0, &["save"]);
    let entry = t.entry("item");
    // Btrfs can add another one.
    let flags = entry["flags"].as_array().unwrap();
    assert!(flags.contains(&"user_immutable".into()));
    assert_eq!(
        entry["xattrs"],
        serde_json::json!({"com.apple.FinderInfo":"bytes","mac.biba":"high","user.note":"keep"})
    );
}

#[test]
fn dump_distinguishes_output_failure_from_invalid_input() {
    let t = Tree::new();
    t.run(0, &["save"]);
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let out = t.command(EXE).arg("dump").stdout(full).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let mut data = t.snapshot();
    data.push_str("{bad}\n");
    fs::write(t.path(".metadata"), data).unwrap();
    assert!(t.run(2, &["dump"]).stdout.is_empty());
}

#[test]
fn non_utf8_executable_name_does_not_hide_creation_mask() {
    use std::os::unix::ffi::OsStrExt;
    let t = Tree::new();
    let name = t.0.path().join(std::ffi::OsStr::from_bytes(b"meta-\xff"));
    std::os::unix::fs::symlink(EXE, &name).unwrap();
    let result = Command::new(name)
        .current_dir(t.0.path())
        .args(["save", "item"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(!t.snapshot().is_empty());
}

#[test]
fn temporary_access_preserves_masked_posix_grants() {
    let t = Tree::new();
    t.tool(
        "setfacl",
        &[
            "-m",
            &format!(
                "u:{}:rwx,m::---,u::---,o::---",
                fs::metadata(t.0.path()).unwrap().uid()
            ),
            "item",
        ],
    );
    let acl = || {
        t.command("getfacl")
            .args(["-cn", "item"])
            .output()
            .unwrap()
            .stdout
    };
    let before = acl();
    assert!(!before.is_empty());
    for cmd in ["save", "diff", "restore", "save"] {
        t.run(0, &[cmd]);
        assert_eq!(before, acl());
        assert_eq!(t.mode("item"), 0);
    }
}

#[test]
fn inherited_user_denial_keeps_unrelated_child_rights() {
    use std::os::unix::fs::OpenOptionsExt;
    let t = Tree::new();
    let root = t.0.path();
    let parent = root.join("parent");
    fs::create_dir(&parent).unwrap();
    let uid = parent.metadata().unwrap().uid();
    let policy = serde_json::json!([
        {"user":uid,"deny":["read"],"inherit":["file","dir","only"]}, "rwx------"
    ]);
    let default = serde_json::json!([{"user":uid,"allow":"rwx"}, "rwxrwxrwx"]);
    let row = serde_json::json!({"path":"parent","type":"dir","perms":policy,
        "default":default});
    t.record("", &[&row.to_string()]);
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
    let sub = parent.join("sub");
    fs::create_dir(&sub).unwrap();
    assert_eq!(sub.metadata().unwrap().mode() & 0o777, 0o377);
    for dir in [&parent, &sub] {
        let file = dir.join("child");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .open(&file)
            .unwrap();
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o266);
        let mut bytes = [0; 128];
        let n = rustix::fs::getxattr(&file, "system.posix_acl_access", &mut bytes[..]).unwrap();
        let grant = bytes[4..n]
            .as_chunks::<8>()
            .0
            .iter()
            .find(|row| row[..2] == 2u16.to_le_bytes() && row[4..] == uid.to_le_bytes())
            .unwrap();
        assert_eq!(grant[2..4], 3u16.to_le_bytes());
    }
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn owner_failure_blocks_special_mode_but_keeps_independent_attribute() {
    let t = Tree::new();
    // Single-ID namespaces reject the target UID before execution.
    // Require a real EPERM from the same filesystem for this fixture.
    let probe = t.path("probe");
    fs::write(&probe, b"").unwrap();
    if std::os::unix::fs::chown(&probe, Some(0), None)
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::EPERM)
        || !fs::read_to_string("/proc/self/uid_map")
            .unwrap()
            .lines()
            .any(|row| row.split_whitespace().next() == Some("0"))
    {
        return;
    }
    t.chmod("item", 0o644);
    t.record("", &[r#"{"path":"item","type":"file","owner":0,"perms":"rwS------","xattrs":{"user.note":"done"}}"#]);
    let out = t.run(1, &["restore"]);
    let error = stderr(&out);
    assert!(
        error.contains("owner: needs root") && error.contains("setuid not set"),
        "{error}"
    );
    assert_eq!(t.mode("item"), 0o600);
    assert_eq!(t.get("item", "user.note").unwrap(), b"done");
}

#[test]
fn a_pipe_keeps_its_access_list_and_is_never_opened() {
    let t = Tree::new();
    t.tool("mkfifo", &["pipe"]);
    t.tool("setfacl", &["-m", "u:12345:r--,m::r--", "pipe"]);
    // Opening it would wait for a writer.
    t.run(0, &["save", "pipe"]);
    let saved = t.snapshot();
    assert!(saved.contains(r#""user":12345,"allow":"r--""#), "{saved}");
    t.tool("setfacl", &["-b", "pipe"]);
    t.run(1, &["diff"]);
    t.run(0, &["restore"]);
    t.run(0, &["diff"]);
    t.run(0, &["save"]);
    assert_eq!(t.snapshot(), saved);
}

#[test]
fn unresolved_grant_is_kept_on_save_and_blocks_only_permissions() {
    let t = Tree::new();
    let policy = format!(r#"[{{"user":{ABSENT},"allow":"r--"}},"rw-r-----"]"#);
    let row = format!(
        r#"{{"path":"item","type":"file","perms":{policy},"xattrs":{{"user.note":"done"}}}}"#
    );
    t.record("", &[&row]);
    t.run(1, &["restore"]);
    assert_eq!(t.mode("item"), 0o600);
    let mut value = [0; 4];
    rustix::fs::getxattr(t.path("item"), "user.note", &mut value[..]).unwrap();
    assert_eq!(&value, b"done");
    t.run(0, &["save"]);
    let expected: serde_json::Value = serde_json::from_str(&policy).unwrap();
    assert_eq!(t.entry("item")["perms"], expected);
}

#[test]
fn permitted_identities_are_set_before_privileged_modes() {
    let t = Tree::new();
    // Subordinate IDs let an ordinary user give files away in a namespace.
    let map = ["--map-auto", "--map-root-user", "--user"];
    let available = t
        .command("unshare")
        .args(map)
        .args(["chown", "1:2", "item"])
        .output();
    if !available.is_ok_and(|out| out.status.success()) {
        return;
    }
    t.record(
        "",
        &[r#"{"path":"item","type":"file","perms":"rwsr-s---","owner":3,"group":4}"#],
    );
    let script =
        r#""$0" restore && stat -c "%a %u:%g" item && "$0" diff && "$0" save && chown 0:0 item"#;
    let out = t
        .command("unshare")
        .args(map)
        .args(["sh", "-ec", script, env!("CARGO_BIN_EXE_metastore")])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(out.stdout, b"6750 3:4\n");
}

#[test]
fn git_snapshot_records_owners_only_when_asked_or_privileged() {
    let t = Tree::git();
    t.file("tool", 0o4755);
    t.tool("git", &["add", "tool"]);
    t.run(0, &["save"]);
    assert_eq!(
        t.snapshot().lines().next().unwrap(),
        r#"{"metastore":1,"git":true,"fields":["perms","xattrs.user","caps"]}"#
    );
    let item = t.entry("item");
    assert!(item.get("owner").is_none() && item.get("group").is_none());
    let tool = t.entry("tool");
    assert!(tool.get("owner").is_some() && tool.get("group").is_none());

    let usual = r#""fields":["perms","xattrs.user","caps"]"#;
    let managed = r#""fields":["perms","owner","group","xattrs.user","caps"]"#;
    fs::write(t.path(".metadata"), t.snapshot().replace(usual, managed)).unwrap();
    t.run(0, &["save"]);
    assert!(
        t.snapshot()
            .starts_with(&format!("{{\"metastore\":1,\"git\":true,{managed}}}\n"))
    );
    assert!(t.entry("item").get("owner").is_some());
    assert!(t.entry("item").get("group").is_some());

    fs::write(t.path(".metadata"), t.snapshot().replace(managed, usual)).unwrap();
    // The root directory and item lose both, tool keeps its owner.
    let out = t.run(0, &["save"]);
    assert!(stderr(&out).contains("3 files lose"), "{}", stderr(&out));
    assert!(t.entry("item").get("owner").is_none());
    assert!(t.entry("tool").get("owner").is_some());
}

#[test]
fn hangup_is_handled_unless_ignored_at_startup() {
    let t = Tree::new();
    t.run(0, &["save"]);
    // Hold the writer lock so the command waits at a known point.
    let lock = fs::read_dir(t.0.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.extension()
                .is_some_and(|e| e.to_str().unwrap().contains("lock"))
        })
        .unwrap();
    let held = fs::File::options().write(true).open(lock).unwrap();
    held.lock().unwrap();
    let wait = |ignored: bool| {
        let mut shell = t.command("sh");
        let trap = if ignored { "trap '' HUP;" } else { "" };
        let mut child = shell
            .args(["-c", &format!("{trap} exec \"$0\" save")])
            .arg(env!("CARGO_BIN_EXE_metastore"))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let status = PathBuf::from(format!("/proc/{}/", child.id()));
        // Wait until the command has replaced the shell and set its handlers. The
        // folder that Cargo builds in can be a link.
        let program = fs::canonicalize(env!("CARGO_BIN_EXE_metastore")).unwrap();
        let ready = || {
            fs::read_link(status.join("exe")).is_ok_and(|p| p == program)
                && fs::read_dir(status.join("fd")).is_ok_and(|mut fds| {
                    fds.any(|fd| {
                        fs::read_link(fd.unwrap().path())
                            .is_ok_and(|p| p.to_string_lossy().ends_with("lock"))
                    })
                })
        };
        let pause = || std::thread::sleep(std::time::Duration::from_millis(10));
        assert!((0..500).any(|_| ready() || (pause(), false).1));
        let pid = rustix::process::Pid::from_child(&child);
        rustix::process::kill_process(pid, rustix::process::Signal::HUP).unwrap();
        // Nothing shows that a signal was ignored, so give it a moment.
        let tries = if ignored { 20 } else { 500 };
        let mut ended = None;
        for _ in 0..tries {
            ended = child.try_wait().unwrap();
            if ended.is_some() {
                break;
            }
            pause();
        }
        if ended.is_none() {
            rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        }
        (ended, child.wait_with_output().unwrap())
    };
    let (ended, out) = wait(false);
    assert_eq!(ended.and_then(|s| s.code()), Some(1));
    assert!(stderr(&out).contains("signal 1"));
    assert!(wait(true).0.is_none());
}

#[test]
fn neutral_values_match_without_filesystem_support() {
    // tmpfs has no project IDs. Elsewhere both values are already set.
    let t = Tree::new();
    t.record(
        "",
        &[r#"{"path":"item","type":"file","perms":"rw-r--r--","project":0}"#],
    );
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0o644);
    t.run(0, &["diff"]);
}

#[test]
fn read_only_commands_never_touch_an_unreadable_file() {
    let t = Tree::new();
    if t.path("item").metadata().unwrap().uid() == 0 {
        return;
    }
    t.set("item", "user.note", b"kept");
    t.file("plain", 0o200);
    t.chmod("item", 0o200);
    let state = || {
        ["item", "plain"].map(|p| {
            let m = t.path(p).metadata().unwrap();
            (m.ctime(), m.ctime_nsec(), m.mode())
        })
    };
    let before = state();
    let out = t.run(0, &["save"]);
    assert!(stderr(&out).contains("item"), "{}", stderr(&out));
    // Names are visible without read access, so an empty list is certain.
    let flags = serde_json::json!(["flags"]);
    assert_eq!(t.entry("plain")["unknown"], flags);
    let unknown = serde_json::json!(["xattrs.user", "flags"]);
    assert_eq!(t.entry("item")["unknown"], unknown);
    assert_eq!(t.entry("item")["perms"], "-w-------");
    t.run(0, &["diff"]);
    t.run(0, &["dump", "item", "plain"]);
    assert_eq!(state(), before);

    // Readable again: the mark goes away. Unreadable again: history stays.
    t.chmod("item", 0o600);
    t.run(0, &["save"]);
    assert_eq!(t.entry("item")["xattrs"]["user.note"], "kept");
    assert!(t.entry("item").get("unknown").is_none());
    t.chmod("item", 0o200);
    let before = state();
    t.run(0, &["save"]);
    assert_eq!(t.entry("item")["xattrs"]["user.note"], "kept");
    assert_eq!(state(), before);
    // The recorded attribute cannot be compared without reading it.
    t.run(2, &["diff"]);
    assert_eq!(state(), before);
    // Restore may read it for a moment, and closes it again.
    t.run(0, &["restore"]);
    assert_eq!(t.mode("item"), 0o200);
    // It also repairs a value, even in a file without any permission.
    for (mode, text_mode) in [(0o200, "-w-------"), (0, "---------")] {
        let text = t.snapshot().replace(r#""kept""#, r#""new""#);
        let text = text.replace("-w-------", text_mode);
        fs::write(t.path(".metadata"), text).unwrap();
        t.chmod("item", 0o600);
        t.set("item", "user.note", b"kept");
        t.chmod("item", 0);
        t.run(0, &["restore"]);
        assert_eq!(t.mode("item"), mode);
        t.chmod("item", 0o600);
        assert_eq!(t.get("item", "user.note"), Some(b"new".to_vec()));
    }
}

#[test]
fn ordinary_git_entry_is_minimal_and_omission_means_normal() {
    let t = Tree::git();
    t.run(0, &["save"]);
    let ordinary = r#"{"path":"item","type":"file","perms":"rw-------"}"#;
    assert!(
        t.snapshot().lines().any(|l| l == ordinary),
        "{}",
        t.snapshot()
    );
    t.set("item", "user.extra", b"1");
    let out = t.run(1, &["diff"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("item\n+user.extra   \"1\"\n"), "{text}");
    t.run(0, &["restore"]);
    assert_eq!(t.get("item", "user.extra"), None);
    t.run(0, &["diff"]);
}

#[test]
fn unknown_and_unmanaged_attributes_are_left_alone() {
    let t = Tree::new();
    t.set("item", "user.extra", b"1");
    t.record(
        "",
        &[r#"{"path":"item","type":"file","perms":"rw-------","unknown":["xattrs.user"]}"#],
    );
    t.run(0, &["diff"]);
    t.run(0, &["restore"]);
    assert_eq!(t.get("item", "user.extra").unwrap(), b"1");
    t.run(0, &["save"]);
    assert!(t.entry("item").get("unknown").is_none());
    assert_eq!(t.entry("item")["xattrs"]["user.extra"], "1");

    fs::write(
        t.path(".metadata"),
        "{\"metastore\":1,\"fields\":[\"perms\"]}\n{\"path\":\"item\",\"type\":\"file\",\"perms\":\"rw-------\"}\n",
    )
    .unwrap();
    t.run(0, &["diff"]);
    t.run(0, &["save"]);
    assert_eq!(t.entry("item").as_object().unwrap().len(), 3);
}

#[test]
fn unobservable_capabilities_are_unknown_and_stay_on_restore() {
    let t = Tree::new();
    // A nested namespace can hide what a capability is bound to.
    let nested = |script: &str| {
        t.command("unshare")
            .args(["--user", "--map-root-user", "sh", "-ec", script])
            .arg(env!("CARGO_BIN_EXE_metastore"))
            .output()
    };
    if !nested("setcap cap_net_raw+ep item").is_ok_and(|out| out.status.success()) {
        return;
    }
    let live = t.get("item", "security.capability").unwrap();
    // Owners read differently inside the namespace, so leave them out.
    fs::write(
        t.path(".metadata"),
        "{\"metastore\":1,\"fields\":[\"perms\",\"caps\"]}\n",
    )
    .unwrap();
    let out = nested(r#""$0" save"#).unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(t.entry("item")["unknown"], serde_json::json!(["caps"]));
    t.run(0, &["diff"]);
    t.run(0, &["restore"]);
    assert_eq!(t.get("item", "security.capability").unwrap(), live);
    t.run(0, &["save"]);
    assert!(t.entry("item").get("unknown").is_none());
    assert_eq!(
        t.entry("item")["caps"]["permitted"],
        serde_json::json!(["net_raw"])
    );
}

#[test]
fn save_admits_what_nobody_has_seen() {
    let t = Tree::new();
    t.file("other", 0o600);
    t.set("item", "user.note", b"kept");
    // Only one file is saved, and a line written by hand says very little.
    let rows = [
        r#"{"path":"item","type":"file","perms":"rw-------"}"#,
        r#"{"path":"other","type":"file","perms":"rw-------","xattrs":{"trusted.x":"1"}}"#,
    ];
    t.record("", &rows);
    t.run(0, &["save", "other"]);
    let unknown = t.entry("item")["unknown"].to_string();
    for word in ["xattrs.user", "xattrs.trusted", "caps", "flags"] {
        assert!(unknown.contains(&format!("\"{word}\"")), "{unknown}");
    }
    if t.path("item").metadata().unwrap().uid() != 0 {
        assert_eq!(t.entry("other")["unknown"][0], "xattrs.trusted");
    }
    t.run(0, &["restore", "item"]);
    assert_eq!(t.get("item", "user.note").unwrap(), b"kept");
    t.run(0, &["save"]);
    assert_eq!(t.entry("item")["xattrs"]["user.note"], "kept");

    // More names than Linux can list, if the filesystem takes them.
    let flags = rustix::fs::XattrFlags::empty();
    let mut names = (0..400).map(|n| format!("user.{n:0240}"));
    if names.any(|name| rustix::fs::setxattr(t.path("item"), name, b"", flags).is_err()) {
        return;
    }
    assert!(stderr(&t.run(0, &["save"])).contains("only partly saved"));
    let unknown = t.entry("item")["unknown"].to_string();
    assert!(unknown.contains("xattrs.user"), "{unknown}");
}

#[test]
fn hidden_trusted_attributes_do_not_block_user_attributes() {
    let t = Tree::new();
    if t.path("item").metadata().unwrap().uid() == 0 {
        return;
    }
    t.record(
        "",
        &[r#"{"path":"item","type":"file","xattrs":{"trusted.a":"1","user.note":"done"}}"#],
    );
    let out = t.run(1, &["restore"]);
    assert!(stderr(&out).contains("trusted"), "{}", stderr(&out));
    assert_eq!(t.get("item", "user.note").unwrap(), b"done");
}

#[test]
fn unsupported_properties_succeed_and_show_only_when_verbose() {
    let t = Tree::new();
    t.record("", &[r#"{"path":"item","type":"file","perms":"rw-r-----","xattrs":{"com.apple.a":"1"},"flags":["user_immutable"]}"#],
    );
    assert_eq!(stderr(&t.run(0, &["restore"])), "");
    assert_eq!(t.mode("item"), 0o640);
    let text = stderr(&t.run(0, &["restore", "--verbose"]));
    assert!(
        text.contains("com.apple") && text.contains("user_immutable"),
        "{text}"
    );
}

/// Btrfs and tmpfs have flags but no projects or journaling.
fn has_flags_without_projects(t: &Tree) -> bool {
    let kind = rustix::fs::statfs(t.0.path()).unwrap().f_type as u32;
    matches!(kind, 0x9123_683e | 0x0102_1994)
}
fn flag(t: &Tree, name: &str, key: &str) -> bool {
    t.run(0, &["save"]);
    let flags = &t.entry(name)["flags"];
    flags
        .as_array()
        .is_some_and(|flags| flags.contains(&key.into()))
}

#[test]
fn a_flag_that_btrfs_sets_itself_is_not_saved() {
    let t = Tree::new();
    t.run(0, &["save"]);
    let header = t.snapshot().lines().next().unwrap().to_owned();
    assert!(!header.contains("flags.nocompress"), "{header}");
}
#[test]
fn refused_flag_leaves_the_others_in_place() {
    let t = Tree::new();
    if t.path("item").metadata().unwrap().uid() == 0 || !has_flags_without_projects(&t) {
        return;
    }
    t.record(
        "",
        &[r#"{"path":"item","type":"file","flags":["append","immutable","noatime","nodump"]}"#],
    );
    let text = stderr(&t.run(1, &["restore"]));
    assert!(
        text.contains("append, immutable not changed, needs root"),
        "{text}"
    );
    assert!(flag(&t, "item", "nodump") && flag(&t, "item", "noatime"));
}

#[test]
fn flag_missing_on_this_filesystem_is_skipped() {
    let t = Tree::new();
    if !has_flags_without_projects(&t) {
        return;
    }
    let row = r#"{"path":"item","type":"file","flags":["journal_data","nodump"],"project":7}"#;
    t.record("", &[row]);
    assert_eq!(stderr(&t.run(0, &["restore"])), "");
    t.run(0, &["diff"]);
    let text = stderr(&t.run(0, &["restore", "--verbose"]));
    assert!(
        text.contains("journal_data") && text.contains("project"),
        "{text}"
    );
    assert!(flag(&t, "item", "nodump"));
    assert!(flag(&t, "item", "journal_data"));
}

#[test]
fn a_project_is_recorded_only_where_one_can_be_stored() {
    let t = Tree::new();
    if has_flags_without_projects(&t) {
        let row = r#"{"path":"item","type":"file","perms":"rw-------"}"#;
        t.record(r#","fields":["perms","project"],"paths":["item"]"#, &[row]);
        t.run(0, &["save"]);
        assert!(t.entry("item")["project"].is_null());
    }
}

#[test]
fn impossible_layout_change_leaves_other_flags_alone() {
    let t = Tree::new();
    if rustix::fs::statfs(t.0.path()).unwrap().f_type as u32 != 0x9123_683e {
        return;
    }
    fs::write(t.path("item"), "data").unwrap();
    t.record(
        "",
        &[r#"{"path":"item","type":"file","flags":["nocow","nodump"]}"#],
    );
    let text = stderr(&t.run(1, &["restore"]));
    assert!(text.contains("nocow not changed"), "{text}");
    assert!(flag(&t, "item", "nodump"));
}

#[test]
fn unsupported_inheritance_does_not_block_new_directories() {
    let t = Tree::new();
    if !has_flags_without_projects(&t) {
        return;
    }
    fs::create_dir(t.path("parent")).unwrap();
    t.record(
        "",
        &[
            r#"{"path":"parent","type":"dir","flags":["project_inherit"],"project":7}"#,
            r#"{"path":"parent/new","type":"dir"}"#,
        ],
    );
    t.run(0, &["restore"]);
    assert!(t.path("parent/new").is_dir());
    t.run(0, &["diff"]);
}

#[test]
fn renamed_project_never_blocks_save_and_fallback_is_reported_once() {
    let t = Tree::new();
    let row = |path: &str| format!(r#"{{"path":"{path}","type":"file","project":["old",0]}}"#);
    t.file("other", 0o600);
    fs::write(
        t.path(".metadata"),
        format!(
            "{{\"metastore\":1,\"fields\":[\"project\"]}}\n{}\n{}\n",
            row("item"),
            row("other")
        ),
    )
    .unwrap();
    // The name is unknown here and its number is free.
    let text = stderr(&t.run(0, &["save"]));
    if t.entry("item").get("project").is_none() {
        return;
    }
    if !std::path::Path::new("/etc/projid").exists() {
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("project: no old on this system"), "{text}");
        assert_eq!(t.entry("item")["project"][0], "old");
    }

    t.file("fresh", 0o600);
    fs::create_dir(t.path(".etc")).unwrap();
    fs::write(t.path(".etc/projid"), "new:0\n").unwrap();
    // The loader and the account service need their own files.
    for name in ["ld.so.cache", "passwd", "group"] {
        let _ = fs::copy(format!("/etc/{name}"), t.path(".etc").join(name));
    }
    let out = t
        .command("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-ec"])
        .arg(r#"mount --bind .etc /etc; "$0" save item fresh"#)
        .arg(env!("CARGO_BIN_EXE_metastore"))
        .output()
        .unwrap();
    if stderr(&out).starts_with("unshare:") {
        return;
    }
    assert!(out.status.success(), "{}", stderr(&out));
    // Without projects on this filesystem, what was saved stays.
    let projects = t.entry("fresh").get("project").is_some();
    let name = if projects { "new" } else { "old" };
    assert_eq!(t.entry("item")["project"][0], name);
}

#[test]
fn attributes_are_restored_on_read_only_files() {
    let t = Tree::new();
    fs::create_dir(t.path("folder")).unwrap();
    for (name, mode) in [("locked", 0o444), ("opened", 0o644), ("folder", 0o555)] {
        if name != "folder" {
            t.file(name, 0o644);
        }
        t.set(name, "user.note", b"kept");
        t.chmod(name, mode);
    }
    t.run(0, &["save"]);
    for name in ["locked", "opened", "folder"] {
        t.chmod(name, 0o755);
        rustix::fs::removexattr(t.path(name), "user.note").unwrap();
        t.chmod(name, 0o444);
    }
    t.run(0, &["restore"]);
    for (name, mode) in [("locked", 0o444), ("opened", 0o644), ("folder", 0o555)] {
        assert_eq!(t.get(name, "user.note").as_deref(), Some(&b"kept"[..]));
        assert_eq!(t.mode(name), mode, "{name}");
    }
}

#[test]
fn unmanaged_identities_do_not_block_a_git_save() {
    let t = Tree::git();
    let isolated = |args: &[&str]| {
        let mut c = t.command("unshare");
        c.arg("-U").args(args).output().unwrap()
    };
    if !isolated(&["true"]).status.success() {
        return;
    }
    // Every account is unmapped in this namespace.
    let exe = env!("CARGO_BIN_EXE_metastore");
    let out = isolated(&[exe, "save"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(t.entry("item").get("owner").is_none());
    let out = isolated(&[exe, "save", "--file", "other"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = isolated(&[exe, "dump", "item"]);
    assert!(stderr(&out).contains("unmapped native UID"));
}

/// Uses a mount in a user namespace, so it is skipped where those are off.
#[test]
fn one_filesystem_leaves_mounts_out() {
    let t = Tree::new();
    fs::create_dir_all(t.path("disk/below")).unwrap();
    fs::create_dir(t.path("plain")).unwrap();
    let header = |one: bool| {
        let one = if one { r#","skip_mounts":true"# } else { "" };
        fs::write(
            t.path(".metadata"),
            format!("{{\"metastore\":1,\"fields\":[\"perms\"]{one}}}\n"),
        )
        .unwrap();
    };
    let mounted = |script: &str| {
        let out = t
            .command("unshare")
            .args(["--user", "--map-root-user", "--mount", "sh", "-ec"])
            .arg(format!(
                "mount -t tmpfs none disk; mkdir disk/new; {script}"
            ))
            .arg(env!("CARGO_BIN_EXE_metastore"))
            .output()
            .unwrap();
        if stderr(&out).starts_with("unshare:") {
            return false;
        }
        assert!(out.status.success(), "{script} {}", stderr(&out));
        true
    };
    header(false);
    if !mounted(r#""$0" save"#) {
        return;
    }
    assert!(t.snapshot().contains("disk/new"));
    header(true);
    mounted(r#""$0" save"#);
    let saved = t.snapshot();
    assert!(saved.contains(r#""skip_mounts":true"#) && saved.contains(r#""plain""#));
    assert!(!saved.contains(r#""disk"#), "{saved}");
    // What a mount hides is neither missing nor replaced by the mount.
    t.run(0, &["save"]);
    assert!(t.snapshot().contains("disk/below"));
    mounted(
        r#"chmod 700 disk; "$0" restore -n --prune; "$0" restore --prune; test "$(stat -c %a disk)" = 700; test -d disk/new"#,
    );
    mounted(r#""$0" save disk 2>&1 | grep -q "disk: not saved""#);
    // Unless it is a root of its own.
    fs::remove_file(t.path(".metadata")).unwrap();
    mounted(r#""$0" save plain disk; grep -q disk/new .metadata"#);
}

#[test]
fn diff_names_the_part_of_an_access_list_that_changed() {
    let t = Tree::new();
    t.tool("setfacl", &["-m", "u:12345:r", "item"]);
    t.run(0, &["save"]);
    t.tool("setfacl", &["-m", "u:12345:rw", "item"]);
    let out = String::from_utf8(t.run(1, &["diff"]).stdout).unwrap();
    let rule = "item\n-perms        user 12345 r--\n+perms        user 12345 rw-\n";
    assert!(out.contains(rule), "{out}");
    t.run(0, &["restore"]);
    t.tool("setfacl", &["-b", "item"]);
    let out = String::from_utf8(t.run(1, &["diff"]).stdout).unwrap();
    assert!(out.contains("-perms        user 12345 r--\n"), "{out}");
}

#[test]
fn a_filesystem_without_user_attributes_keeps_the_recorded_ones() {
    let t = Tree::new();
    t.set("item", "user.a", b"b");
    t.run(0, &["save"]);
    // It lists the names of other attributes, but has none of these.
    let script = r#"mkdir ram && mount -t ramfs ramfs ram && cp item .metadata ram && cd ram &&
        "$0" save && cat .metadata && "$0" restore --verbose"#;
    let out = t
        .command("unshare")
        .args(["-Um", "--map-current-user", "--keep-caps"])
        .args(["sh", "-c", script, EXE])
        .output()
        .unwrap();
    if stderr(&out).starts_with("unshare:") || stderr(&out).contains("mount:") {
        return;
    }
    assert!(out.status.success(), "{}", stderr(&out));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains(r#""user.a":"b""#), "{text}");
}
