//! Run the example hooks in fresh repositories, mostly with a stand-in
//! program that records its calls.
#![cfg(unix)]
mod common;
use common::*;
use std::{fs, io::Write, os::unix::fs::symlink, path::Path, process::Stdio};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
struct Repo {
    tree: Tree,
    env: Vec<(&'static str, String)>,
}
impl Repo {
    fn new() -> Self {
        let tree = Tree::new();
        let path = std::env::var("PATH").unwrap();
        let mut repo = Self {
            tree,
            env: vec![("PATH", format!("{ROOT}/tests/data/bin:{path}"))],
        };
        for role in ["AUTHOR", "COMMITTER"] {
            let (name, email) = match role {
                "AUTHOR" => ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL"),
                _ => ("GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"),
            };
            repo.env.push((name, "Test".into()));
            repo.env.push((email, "test@example.org".into()));
        }
        repo.git(&["init", "-q", "-b", "main"]);
        fs::copy(
            Path::new(ROOT).join("examples/git.jsonl"),
            repo.tree.path(".metadata"),
        )
        .unwrap();
        repo
    }
    fn call(&self, code: i32, program: &str, args: &[&str], input: &str) -> String {
        let mut child = self
            .tree
            .command(program)
            .args(args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A program that never reads its input may already be gone.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = stderr(&out);
        assert_eq!(out.status.code(), Some(code), "{program} {args:?} {text}");
        String::from_utf8(out.stdout).unwrap()
    }
    fn git(&self, args: &[&str]) -> String {
        self.call(0, "git", args, "")
    }
    fn hook(&self, code: i32, name: &str, args: &[&str]) {
        self.call(code, &format!("{ROOT}/examples/hooks/{name}"), args, "");
    }
    fn calls(&self) -> Vec<String> {
        let log = fs::read_to_string(self.tree.path("calls")).unwrap_or_default();
        log.lines().map(String::from).collect()
    }
}

#[test]
fn checkout_restores_only_for_a_branch_change() {
    let r = Repo::new();
    r.hook(0, "post-checkout", &["old", "new", "0"]);
    assert!(r.calls().is_empty());
    r.hook(0, "post-checkout", &["old", "new", "1"]);
    assert_eq!(r.calls(), ["restore"]);
}
#[test]
fn hook_reports_a_failed_restore() {
    let mut r = Repo::new();
    r.env.push(("RESTORE_STATUS", "1".into()));
    r.hook(1, "post-merge", &[]);
    assert_eq!(r.calls(), ["restore"]);
}
#[test]
fn rebase_restores_once_at_the_end() {
    let r = Repo::new();
    fs::create_dir(r.tree.path(".git/rebase-merge")).unwrap();
    r.hook(0, "post-checkout", &["old", "new", "1"]);
    r.hook(0, "post-rewrite", &["amend"]);
    assert!(r.calls().is_empty());
    r.hook(0, "post-rewrite", &["rebase"]);
    assert_eq!(r.calls(), ["restore"]);
}
#[test]
fn aborted_rebase_leaves_no_suppression() {
    let r = Repo::new();
    let state = r.tree.path(".git/rebase-apply");
    fs::create_dir(&state).unwrap();
    r.hook(0, "post-merge", &[]);
    fs::remove_dir(&state).unwrap();
    r.hook(0, "post-checkout", &["old", "new", "1"]);
    assert_eq!(r.calls(), ["restore"]);
}
#[test]
fn git_itself_triggers_one_restore_per_rebase() {
    let r = Repo::new();
    let commit = |name: &str| {
        r.tree.file(name, 0o644);
        r.git(&["add", name, ".metadata"]);
        r.git(&["commit", "-qm", name]);
    };
    commit("base");
    r.git(&["checkout", "-qb", "upstream-test"]);
    commit("upstream");
    r.git(&["checkout", "-qb", "topic-test", "HEAD~"]);
    commit("topic");
    let hooks = r.tree.path(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    for name in ["post-checkout", "post-merge", "post-rewrite"] {
        symlink(format!("{ROOT}/examples/hooks/{name}"), hooks.join(name)).unwrap();
    }
    r.git(&["rebase", "upstream-test"]);
    assert_eq!(r.calls(), ["restore"]);
}
#[test]
fn missing_or_conflicted_snapshot_is_not_restored() {
    let r = Repo::new();
    fs::remove_file(r.tree.path(".metadata")).unwrap();
    r.hook(0, "post-merge", &[]);
    r.tree.file(".metadata", 0o644);
    let oid = r.git(&["hash-object", "-w", ".metadata"]);
    let row = format!("100644 {} 2\t.metadata\n", oid.trim());
    r.call(0, "git", &["update-index", "--index-info"], &row);
    r.hook(0, "post-merge", &[]);
    assert!(r.calls().is_empty());
}
#[test]
fn commit_stages_the_snapshot_only_after_a_successful_save() {
    let mut r = Repo::new();
    r.env.push(("DIFF_STATUS", "0".into()));
    r.env.push(("SAVE_STATUS", "1".into()));
    r.hook(1, "pre-commit", &[]);
    assert_eq!(r.git(&["ls-files"]), "");
    r.env.push(("SAVE_STATUS", "0".into()));
    r.hook(0, "pre-commit", &[]);
    // Once they are known to match, there is no need to look again.
    r.hook(0, "pre-commit", &[]);
    assert_eq!(r.calls(), ["diff", "save", "diff", "save", "save"]);
    assert_eq!(r.git(&["ls-files"]), ".metadata\n");
}
#[test]
fn partial_commit_is_skipped_but_an_alternate_index_is_not() {
    let mut r = Repo::new();
    r.env.push(("METASTORE_KEEP", "1".into()));
    for (index, calls) in [("next-index-123.lock", 0), ("alternate.lock", 1)] {
        let index = r.tree.path(".git").join(index);
        r.env
            .push(("GIT_INDEX_FILE", index.to_str().unwrap().into()));
        r.hook(0, "pre-commit", &[]);
        assert_eq!(r.calls().len(), calls);
    }
}
#[test]
fn a_commit_names_the_way_out_only_if_the_metadata_differs() {
    let mut r = Repo::new();
    for (status, expected) in [("1", true), ("2", false), ("127", false)] {
        r.env.push(("DIFF_STATUS", status.into()));
        let hook = format!("'{ROOT}/examples/hooks/pre-commit' 2>&1");
        let shown = r.call(1, "sh", &["-c", &hook], "");
        assert_eq!(shown.contains("METASTORE_KEEP=1"), expected, "{shown}");
    }
    assert_eq!(r.calls(), ["diff"; 3]);
}
/// A repository with the hooks and the real program, and `item` as 644.
fn real() -> Repo {
    let mut r = Repo::new();
    let bin = Path::new(EXE).parent().unwrap().to_str().unwrap();
    let path = std::env::var("PATH").unwrap();
    r.env.push(("PATH", format!("{bin}:{path}")));
    fs::remove_file(r.tree.path(".metadata")).unwrap();
    r.tree.chmod("item", 0o644);
    r.git(&[
        "config",
        "core.hooksPath",
        &format!("{ROOT}/examples/hooks"),
    ]);
    r.git(&["add", "item"]);
    r.git(&["commit", "-qm", "original"]);
    r
}
#[test]
fn a_commit_never_undoes_metadata_that_was_not_restored() {
    let commit = ["commit", "--allow-empty", "-qm", "next"];
    for (get, keep) in [
        (&["cherry-pick", "private"][..], false),
        (&["reset", "-q", "--hard", "private"], true),
        (&["merge", "-q", "private"], false),
    ] {
        let mut r = real();
        r.tree.file("both", 0o644);
        r.git(&["add", "both"]);
        r.git(&commit);
        r.git(&["checkout", "-qb", "private"]);
        r.tree.chmod("item", 0o600);
        fs::write(r.tree.path("both"), "private").unwrap();
        r.git(&["add", "both"]);
        r.git(&commit);
        r.git(&["checkout", "-q", "main"]);
        // A merge that stops at another file leaves the commit to the user.
        let stops = get[0] == "merge";
        if stops {
            fs::write(r.tree.path("both"), "main").unwrap();
            r.git(&["add", "both"]);
            r.git(&commit);
        }
        r.call(stops.into(), "git", get, "");
        if stops {
            r.git(&["add", "both"]);
        }
        assert_eq!(r.tree.mode("item"), 0o644);
        r.call(1, "git", &commit, "");
        assert_eq!(r.tree.entry("item")["perms"], "rw-------");
        let wanted = if keep {
            r.env.push(("METASTORE_KEEP", "1".into()));
            0o644
        } else {
            r.tree.run(0, &["restore"]);
            0o600
        };
        r.git(&commit);
        assert_eq!(r.tree.mode("item"), wanted);
        let perms = if keep { "rw-r--r--" } else { "rw-------" };
        assert_eq!(r.tree.entry("item")["perms"], perms);
        assert_eq!(r.git(&["show", "HEAD:.metadata"]), r.tree.snapshot());
    }
}
#[test]
fn real_program_keeps_metadata_per_branch() {
    let r = real();
    assert_eq!(r.git(&["show", "HEAD:.metadata"]), r.tree.snapshot());
    r.git(&["checkout", "-qb", "private"]);
    r.tree.chmod("item", 0o600);
    r.git(&["commit", "--allow-empty", "-qm", "restrict access"]);
    // Git trusts what it noted about a file only once a second has passed.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    r.git(&["update-index", "--refresh"]);
    for (branch, mode) in [("main", 0o644), ("private", 0o600)] {
        r.git(&["checkout", "-q", branch]);
        assert_eq!(r.tree.mode("item"), mode);
        assert_eq!(r.git(&["diff-files"]), "");
        r.tree.run(0, &["diff"]);
    }
    // The user's own change since the hook ran is no reason to stop.
    r.tree.chmod("item", 0o640);
    r.git(&["commit", "--allow-empty", "-qm", "own change"]);
    assert_eq!(r.tree.entry("item")["perms"], "rw-r-----");
}
#[test]
fn the_program_installs_the_hooks_and_replaces_none() {
    let r = real();
    let hooks = r.tree.path(".git/hooks");
    // Hooks shared by several repositories stay as they are.
    let text = stderr(&r.tree.run(1, &["install-hooks"]));
    assert!(text.contains("core.hooksPath"), "{text}");
    r.git(&["config", "--unset", "core.hooksPath"]);
    let _ = fs::remove_dir_all(&hooks);
    fs::create_dir(&hooks).unwrap();
    fs::write(hooks.join("pre-commit"), "mine").unwrap();
    let text = stderr(&r.tree.run(1, &["install-hooks"]));
    assert!(text.contains("pre-commit: another hook"), "{text}");
    assert_eq!(fs::read_dir(&hooks).unwrap().count(), 1);
    fs::remove_file(hooks.join("pre-commit")).unwrap();
    let text = stderr(&r.tree.run(2, &["install-hooks", "-f", "other"]));
    assert!(text.contains(".metadata"), "{text}");
    for _ in 0..2 {
        r.tree.run(0, &["install-hooks"]);
        // Git ignores a hook that nobody may run.
        assert_ne!(r.tree.mode(".git/hooks/pre-commit") & 0o100, 0);
        r.tree.chmod(".git/hooks/pre-commit", 0o644);
    }
    r.tree.run(0, &["install-hooks"]);
    // A link leads to a file of somebody else.
    let mine = r.tree.path("mine");
    fs::rename(hooks.join("pre-commit"), &mine).unwrap();
    r.tree.chmod("mine", 0o644);
    std::os::unix::fs::symlink(&mine, hooks.join("pre-commit")).unwrap();
    r.tree.run(0, &["install-hooks"]);
    assert_eq!(r.tree.mode("mine"), 0o644);
    r.tree.chmod("mine", 0o755);
    for example in fs::read_dir(format!("{ROOT}/examples/hooks")).unwrap() {
        let example = example.unwrap();
        let installed = fs::read(hooks.join(example.file_name())).unwrap();
        assert_eq!(installed, fs::read(example.path()).unwrap());
    }
    r.tree.chmod("item", 0o600);
    r.git(&["commit", "--allow-empty", "-qm", "next"]);
    assert_eq!(r.tree.entry("item")["perms"], "rw-------");
}
#[test]
#[cfg(target_os = "linux")] // macOS refuses such names
fn hooks_install_below_a_folder_with_any_name() {
    use std::os::unix::ffi::OsStrExt;
    let t = Tree::new();
    let dir = t.0.path().join(std::ffi::OsStr::from_bytes(b"r\xff"));
    fs::create_dir(&dir).unwrap();
    for (program, args) in [
        ("git", &["init", "-q"][..]),
        (common::EXE, &["install-hooks"]),
    ] {
        let status = t.command(program).args(args).current_dir(&dir).status();
        assert!(status.unwrap().success());
    }
    assert!(dir.join(".git/hooks/pre-commit").exists());
}
