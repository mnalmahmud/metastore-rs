//! Large snapshots, full storage and few descriptors on Linux.
#![cfg(target_os = "linux")]
mod common;
use common::*;
use rustix::process::{Resource, Rlimit, setrlimit};
use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    os::unix::{fs::MetadataExt, process::CommandExt},
    process::{Command, Output, Stdio},
};

const HEADER: &str = "{\"metastore\":1}\n";
type Limit = (Resource, u64);
const FEW_FILES: Limit = (Resource::Nofile, 16);
// Address space, of which mimalloc reserves more than it uses.
const LITTLE_MEMORY: Limit = if cfg!(target_env = "musl") {
    (Resource::As, 160 << 20)
} else if cfg!(debug_assertions) {
    // The program itself is larger.
    (Resource::As, 64 << 20)
} else {
    (Resource::As, 48 << 20)
};

fn limited(t: &Tree, args: &[&str], limits: &[Limit]) -> Command {
    let mut command = t.command(EXE);
    command.args(args);
    let limits = limits.to_vec();
    // SAFETY: only async-signal-safe calls run between fork and exec.
    unsafe {
        command.pre_exec(move || {
            // Without this the kernel ends the process at the file size limit.
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            for &(kind, value) in &limits {
                let (current, maximum) = (Some(value), Some(value));
                setrlimit(kind, Rlimit { current, maximum })?;
            }
            Ok(())
        });
    }
    command
}
fn run(code: i32, command: &mut Command) -> Output {
    let out = command.output().unwrap();
    assert_eq!(out.status.code(), Some(code), "{}", stderr(&out));
    out
}
fn write_rows(t: &Tree, rows: impl Iterator<Item = String>) {
    let mut out = BufWriter::new(File::create(t.path(".metadata")).unwrap());
    out.write_all(HEADER.as_bytes()).unwrap();
    for row in rows {
        writeln!(out, "{row}").unwrap();
    }
    out.flush().unwrap();
}
fn dump_matches_snapshot(t: &Tree) {
    let output = File::create(t.path("output")).unwrap();
    let mut dump = limited(t, &["dump"], &[FEW_FILES, LITTLE_MEMORY]);
    assert!(dump.stdout(output).status().unwrap().success());
    let same = fs::read(t.path("output")).unwrap() == fs::read(t.path(".metadata")).unwrap();
    assert!(same);
}

#[test]
fn diagnostic_write_failure_preserves_restore_status() {
    let t = Tree::new();
    t.record("", &[r#"{"path":"missing","type":"file"}"#]);
    let out = t.run(1, &["restore"]);
    assert!(stderr(&out).contains("missing: missing"));
    let full = File::options().write(true).open("/dev/full").unwrap();
    let status = t.command(EXE).arg("restore").stderr(full).status().unwrap();
    assert_eq!(status.code(), Some(1));
}
#[test]
fn full_temporary_storage_leaves_snapshot_alone() {
    let t = Tree::new();
    let snapshot = File::create(t.path(".metadata")).unwrap();
    snapshot.set_len(8 << 20).unwrap();
    for action in ["dump", "save"] {
        let limit = [(Resource::Fsize, 1 << 20)];
        let out = run(1, &mut limited(&t, &[action], &limit));
        assert!(out.stdout.is_empty());
        assert!(stderr(&out).contains("os error 27"));
        assert_eq!(snapshot.metadata().unwrap().len(), 8 << 20);
    }
}
#[test]
#[ignore = "creates 700,000 files, run with --release"]
fn save_seven_hundred_thousand_tracked_paths() {
    let t = Tree::git();
    let empty = t
        .command("git")
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let blob = String::from_utf8(empty.stdout).unwrap();
    let mut update = t
        .command("git")
        .args(["update-index", "--index-info"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut index = BufWriter::new(update.stdin.take().unwrap());
    for i in 0..700 {
        let folder = format!("some/longer/project/dir{i:03}");
        fs::create_dir_all(t.path(&folder)).unwrap();
        for j in 0..1000 {
            let name = format!("{folder}/source-file-name{j:03}.ext");
            File::create(t.path(&name)).unwrap();
            writeln!(index, "100644 {}\t{name}", blob.trim()).unwrap();
        }
    }
    drop(index);
    assert!(update.wait().unwrap().success());
    run(0, &mut limited(&t, &["save"], &[(Resource::As, 2 << 30)]));
    assert_eq!(t.snapshot().matches(r#""type":"file""#).count(), 700_001);
}
#[test]
fn dump_larger_than_address_space() {
    let t = Tree::new();
    let note = "a".repeat(60_000);
    write_rows(
        &t,
        (0..2800).map(|i| {
            format!(r#"{{"path":"item{i:04}","type":"file","xattrs":{{"user.note":"{note}"}}}}"#)
        }),
    );
    dump_matches_snapshot(&t);
}
#[test]
fn stored_dump_of_many_distinct_paths() {
    let t = Tree::new();
    let tail = "a".repeat(192);
    write_rows(
        &t,
        (0..120_000).map(|i| format!(r#"{{"path":"{i:06}-{tail}","type":"file"}}"#)),
    );
    dump_matches_snapshot(&t);
}
#[test]
fn restore_with_little_memory_finishes() {
    let t = Tree::new();
    for i in 0..12_000 {
        t.file(&format!("item{i:05}"), 0o600);
    }
    let row = |i| format!(r#"{{"path":"item{i:05}","type":"file","perms":"rw-r-----"}}"#);
    write_rows(&t, (0..12_000).map(row));
    for action in ["restore", "diff"] {
        run(0, &mut limited(&t, &[action], &[FEW_FILES, LITTLE_MEMORY]));
    }
    for name in ["item00000", "item05999", "item11999"] {
        assert_eq!(t.mode(name), 0o640);
    }
}
#[test]
fn restore_checks_descriptor_headroom_before_creation() {
    let t = Tree::new();
    t.record("", &[r#"{"path":"new","type":"dir"}"#]);
    let out = run(1, &mut limited(&t, &["restore"], &[(Resource::Nofile, 9)]));
    assert!(stderr(&out).contains("os error 24"));
    assert!(!t.path("new").exists());
    t.run(0, &["restore"]);
    assert!(t.path("new").is_dir());
}
#[test]
fn deep_walk_and_prune_with_sixteen_descriptors() {
    let t = Tree::new();
    t.record("", &[r#"{"path":".","type":"dir"}"#]);
    let leaf = ["nested"; 512].join("/");
    fs::create_dir_all(t.path(&leaf)).unwrap();
    fs::create_dir(t.path("keep")).unwrap();
    t.file("keep/item", 0o600);
    let limits = [FEW_FILES, LITTLE_MEMORY, (Resource::Stack, 512 << 10)];
    let out = run(0, &mut limited(&t, &["dump", "."], &limits));
    assert!(String::from_utf8(out.stdout).unwrap().contains(&leaf));
    run(0, &mut limited(&t, &["restore", "--prune"], &limits));
    assert!(!t.path("nested").exists());
    assert!(t.path("keep/item").exists());
}
#[test]
fn failed_save_preserves_generation() {
    let t = Tree::new();
    t.run(0, &["save"]);
    let inode = || t.path(".metadata").metadata().unwrap().ino();
    let names = || fs::read_dir(t.0.path()).unwrap().count();
    let before = (t.snapshot(), inode(), names());
    t.chmod("item", 0o644);
    let out = limited(&t, &["save"], &[(Resource::Nofile, 6)])
        .output()
        .unwrap();
    assert!(out.status.code().is_some_and(|code| code > 0));
    assert!(stderr(&out).contains("os error 24"));
    assert_eq!((t.snapshot(), inode(), names()), before);
}
#[test]
fn new_snapshot_obeys_creation_mask_and_retains_private_mode() {
    let t = Tree::new();
    let save = |mask: &str| {
        let mut shell = t.command("sh");
        shell.args(["-c", &format!("umask {mask}; exec \"$0\" save"), EXE]);
        run(0, &mut shell);
    };
    save("027");
    let text = t.snapshot();
    let protected = text.contains(r#""trusted."#) || text.contains(r#""security."#);
    assert_eq!(t.mode(".metadata"), if protected { 0o600 } else { 0o640 });
    t.chmod(".metadata", 0o600);
    t.file("second", 0o600);
    save("000");
    assert_eq!(t.mode(".metadata"), 0o600);
}
