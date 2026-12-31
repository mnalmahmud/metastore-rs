//! The command line and the hooks on Windows. `src/windows/tests.rs` has the rest.
#![cfg(windows)]
use std::{env, path::Path, process::Command};

const EXE: &str = env!("CARGO_BIN_EXE_metastore");

fn run(dir: &Path, code: i32, program: &str, args: &[&str]) -> String {
    // The hooks look for the program in PATH.
    let mut path = vec![Path::new(EXE).parent().unwrap().to_owned()];
    path.extend(env::split_paths(&env::var_os("PATH").unwrap()));
    let mut command = Command::new(program);
    command.args(args).current_dir(dir);
    let out = command
        .env("PATH", env::join_paths(path).unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{program} {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn exit_codes_and_json() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::write(dir.join("item"), "data").unwrap();
    run(dir, 2, EXE, &["diff"]);
    run(dir, 0, EXE, &["save"]);
    assert_eq!(run(dir, 0, EXE, &["diff", "--json"]), "");
    std::fs::remove_file(dir.join("item")).unwrap();
    let shown = run(dir, 1, EXE, &["diff", "--json"]);
    let row: serde_json::Value = serde_json::from_str(shown.trim()).unwrap();
    assert_eq!(row["path"], "item");
    assert_eq!(row["property"], "missing");
    run(dir, 1, EXE, &["restore"]);
}
#[test]
fn a_commit_runs_the_installed_hook() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::write(dir.join("item"), "data").unwrap();
    run(dir, 0, "git", &["init", "-q"]);
    run(dir, 0, "git", &["add", "item"]);
    run(dir, 0, EXE, &["install-hooks"]);
    let identity = ["-c", "user.name=Test", "-c", "user.email=test@example.org"];
    let commit = [&identity[..], &["commit", "-qm", "first"]].concat();
    run(dir, 0, "git", &commit);
    let files = run(dir, 0, "git", &["ls-tree", "--name-only", "HEAD"]);
    assert_eq!(files, ".metadata\nitem\n");
    run(dir, 0, EXE, &["diff"]);
}
#[test]
fn ignored_folders_are_left_out_whatever_their_case() {
    let dir = tempfile::tempdir().unwrap();
    let top = dir.path().join("top");
    for name in ["kept", "ignored"] {
        std::fs::create_dir_all(top.join("child").join(name)).unwrap();
    }
    std::fs::write(top.join(".gitignore"), "/Child/Ignored/\n").unwrap();
    run(dir.path(), 0, "git", &["init", "-q"]);
    // The second one starts below the top of the repository.
    for place in [dir.path(), &top] {
        run(place, 0, EXE, &["save"]);
        let snapshot = place.join(".metadata");
        let text = std::fs::read_to_string(&snapshot).unwrap();
        assert!(text.contains("child/kept"), "{text}");
        assert!(!text.contains("child/ignored"), "{text}");
        // A repository has only one.
        std::fs::remove_file(snapshot).unwrap();
    }
}
