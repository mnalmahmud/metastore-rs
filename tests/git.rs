//! What Git tracks, ignores and leaves unfinished decides which files count.
#![cfg(unix)]
mod common;
use common::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

#[test]
fn missing_tracked_file_is_retained() {
    let t = Tree::git();
    t.run(0, &["save"]);
    let old = t.snapshot();
    fs::remove_file(t.path("item")).unwrap();
    t.run(0, &["save"]);
    assert_eq!(old, t.snapshot());
    t.run(1, &["diff"]);
}
#[test]
fn a_named_path_leaves_the_snapshot_with_git() {
    let t = Tree::git();
    t.file("other", 0o600);
    t.tool("git", &["add", "other"]);
    t.run(0, &["save", "item", "other"]);
    let old = t.snapshot();
    fs::remove_file(t.path("other")).unwrap();
    t.run(0, &["save"]);
    assert_eq!(old, t.snapshot());
    t.tool("git", &["rm", "-q", "--cached", "other"]);
    t.run(0, &["save"]);
    assert!(!t.snapshot().contains("other"));
}
#[test]
fn git_exclusion_sources_and_parent_rules() {
    let t = Tree::new();
    t.tool("git", &["init", "-q"]);
    let root = t.0.path();
    for d in [
        "private",
        "scratch",
        "child/ignored",
        "child/keep",
        "child/cache/nested",
    ] {
        fs::create_dir_all(root.join(d)).unwrap()
    }
    fs::write(root.join(".git/info/exclude"), "/private/\n").unwrap();
    fs::write(root.join("global"), "scratch/\n").unwrap();
    t.tool(
        "git",
        &[
            "config",
            "core.excludesFile",
            root.join("global").to_str().unwrap(),
        ],
    );
    fs::write(root.join(".gitignore"), "/child/cache/\n").unwrap();
    fs::write(root.join("child/.gitignore"), "/ignored/\n!cache/nested/\n").unwrap();
    t.run(0, &["save"]);
    let rows = t.snapshot();
    let names = rows
        .lines()
        .skip(1)
        .map(|s| {
            serde_json::from_str::<serde_json::Value>(s).unwrap()["path"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(names, [".", "child", "child/keep"]);
    t.run(0, &["restore", "--prune"]);
    for d in ["private", "scratch", "child/ignored", "child/cache/nested"] {
        assert!(root.join(d).is_dir())
    }
}
#[test]
fn odd_ignore_lines_mean_the_same_as_in_git() {
    let t = Tree::git();
    for d in ["build", "private", "scratch"] {
        fs::create_dir(t.path(d)).unwrap();
    }
    // Git takes braces as they are, and skips what is no pattern or no text.
    let odd = b"foo{\n{build,dist}\n[z-a]\na\\\n# f\xfcr\ncaf\xe9/\n";
    fs::write(t.path(".gitignore"), [&odd[..], b"/private/\n"].concat()).unwrap();
    let exclude = [&odd[..], b"/scratch/\n"].concat();
    fs::write(t.path(".git/info/exclude"), exclude).unwrap();
    fs::write(
        t.path(".metadata"),
        "{\"metastore\":1,\"git\":true,\"ignore\":[\"foo{\",\"{build,dist}\"]}\n",
    )
    .unwrap();
    t.run(0, &["save"]);
    t.entry("build");
    assert!(!t.snapshot().contains("private"));
    assert!(!t.snapshot().contains("scratch"));
    t.run(0, &["diff"]);
}
#[test]
fn ignore_rules_follow_the_case_setting_of_git() {
    let t = Tree::git();
    fs::create_dir_all(t.path("a/build")).unwrap();
    fs::write(t.path(".gitignore"), "/A/Build/\n").unwrap();
    for (setting, saved) in [("false", true), ("true", false)] {
        let _ = fs::remove_file(t.path(".metadata"));
        t.tool("git", &["config", "core.ignorecase", setting]);
        t.run(0, &["save"]);
        assert_eq!(t.snapshot().contains("a/build"), saved, "{setting}");
    }
}
#[test]
fn an_empty_home_names_no_ignore_file() {
    let t = Tree::git();
    fs::create_dir_all(t.path(".config/git")).unwrap();
    fs::write(t.path(".config/git/ignore"), "skipped/\n").unwrap();
    fs::create_dir(t.path("skipped")).unwrap();
    let out = t.command(EXE).env("HOME", "").arg("save").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    t.entry("skipped");
}
#[test]
fn collapsed_sparse_index_drops_removed_files() {
    let t = Tree::new();
    t.tool("git", &["init", "-q"]);
    let root = t.0.path();
    fs::create_dir_all(root.join("away/nested")).unwrap();
    for n in ["keep", "remove"] {
        fs::write(root.join("away/nested").join(n), n).unwrap()
    }
    t.tool("git", &["add", "item", "away"]);
    t.commit("base");
    t.run(0, &["save"]);
    t.tool("git", &["rm", "-q", "away/nested/remove"]);
    t.commit("remove");
    t.tool(
        "git",
        &[
            "sparse-checkout",
            "set",
            "--sparse-index",
            "--cone",
            "visible",
        ],
    );
    assert!(!root.join("away").exists());
    let listed = t
        .command("git")
        .args(["ls-files", "--sparse"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8(listed.stdout)
            .unwrap()
            .lines()
            .any(|s| s == "away/")
    );
    t.run(0, &["save"]);
    let data = t.snapshot();
    assert!(data.contains("away/nested/keep"));
    assert!(!data.contains("away/nested/remove"));
    t.run(0, &["restore", "--prune"]);
    assert!(!root.join("away").exists());
}
#[test]
fn folders_of_an_ordinary_sparse_checkout_stay_recorded_and_away() {
    let t = Tree::new();
    t.tool("git", &["init", "-q"]);
    let root = t.0.path();
    for name in ["away/nested", "half"] {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("gone"), "").unwrap();
    }
    fs::write(root.join("half/here"), "").unwrap();
    t.tool("git", &["add", "item", "away", "half"]);
    t.commit("base");
    t.run(0, &["save"]);
    let old = t.snapshot();
    // What `git sparse-checkout` does without a sparse index.
    for name in ["away/nested/gone", "half/gone"] {
        t.tool("git", &["update-index", "--skip-worktree", name]);
    }
    fs::remove_dir_all(root.join("away")).unwrap();
    fs::remove_file(root.join("half/gone")).unwrap();
    t.chmod("half", 0o700);
    t.run(0, &["restore"]);
    assert!(!root.join("away").exists());
    assert_ne!(t.mode("half"), 0o700);
    t.run(0, &["save"]);
    assert_eq!(old, t.snapshot());
}
#[test]
fn a_blocked_git_folder_keeps_an_untracked_folder_in_it() {
    let t = Tree::git();
    fs::create_dir_all(t.path("blocked/empty")).unwrap();
    t.run(0, &["save"]);
    let old = t.snapshot();
    t.chmod("blocked", 0);
    let out = t.command(EXE).arg("save").output().unwrap();
    t.chmod("blocked", 0o755);
    assert!(out.status.success(), "{}", stderr(&out));
    let paths = |text: &str| text.matches("\"path\"").count();
    assert_eq!(paths(&old), paths(&t.snapshot()));
}
#[test]
fn restore_does_not_open_a_recorded_folder_that_is_ignored_now() {
    let t = Tree::git();
    fs::create_dir(t.path("private")).unwrap();
    t.run(0, &["save"]);
    fs::write(t.path(".gitignore"), "private/\n").unwrap();
    t.chmod("private", 0);
    let changed = || {
        use std::os::unix::fs::MetadataExt;
        let m = t.path("private").metadata().unwrap();
        (m.mode() & 0o7777, m.ctime(), m.ctime_nsec())
    };
    let before = changed();
    t.run(0, &["restore"]);
    let after = changed();
    t.chmod("private", 0o700);
    assert_eq!(before, after);
}
#[test]
fn git_snapshot_without_repository_limits_changes_to_present_entries() {
    let t = Tree::new();
    let root = t.0.path();
    fs::create_dir(root.join("extra")).unwrap();
    t.record(
        r#","git":true"#,
        &[
            r#"{"path":".","type":"dir"}"#,
            r#"{"path":"absent","type":"dir"}"#,
            r#"{"path":"item","type":"file","perms":"rw-r-----"}"#,
        ],
    );
    t.run(0, &["restore", "--prune"]);
    assert_eq!(t.mode("item"), 0o640);
    assert!(root.join("extra").is_dir());
    assert!(!root.join("absent").exists());
    t.run(0, &["diff"]);
    t.run(1, &["save"]);
}
#[test]
fn git_execute_warning_respects_filemode() {
    let t = Tree::new();
    t.tool("git", &["init", "-q"]);
    t.tool("git", &["config", "core.fileMode", "true"]);
    t.tool("git", &["add", "item"]);
    t.chmod("item", 0o755);
    let warning = || {
        String::from_utf8(t.run(0, &["save"]).stderr)
            .unwrap()
            .contains("executable bit")
    };
    assert!(warning());
    t.tool("git", &["config", "core.fileMode", "false"]);
    assert!(!warning());
}
#[test]
fn unreadable_git_history_honors_staged_removal_and_sparse_membership() {
    let t = Tree::new();
    t.tool("git", &["init", "-q"]);
    let root = t.0.path();
    let dir = root.join("blocked");
    fs::create_dir(&dir).unwrap();
    for name in ["tracked", "removed", "sparse"] {
        fs::write(dir.join(name), name).unwrap();
    }
    t.tool("git", &["add", "blocked"]);
    t.run(0, &["save"]);
    t.tool("git", &["rm", "-q", "--cached", "blocked/removed"]);
    t.tool(
        "git",
        &["update-index", "--skip-worktree", "blocked/sparse"],
    );
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o400)).unwrap();
    let inaccessible = dir.join("tracked").metadata().is_err();
    let result = t.run(0, &["save"]);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    if inaccessible {
        assert!(stderr(&result).contains("keeping what was saved"));
    }
    let snapshot = t.snapshot();
    assert!(snapshot.contains("blocked/tracked"));
    assert!(snapshot.contains("blocked/sparse"));
    assert!(!snapshot.contains("blocked/removed"));
}
fn conflict(t: &Tree, name: &str) {
    use std::{io::Write, process::Stdio};
    let object = t
        .command("git")
        .args(["hash-object", "-w", name])
        .output()
        .unwrap();
    assert!(object.status.success());
    let id = std::str::from_utf8(&object.stdout).unwrap().trim();
    let mut child = t
        .command("git")
        .args(["update-index", "--index-info"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "0 {}\t{name}", "0".repeat(id.len())).unwrap();
    writeln!(input, "100644 {id} 2\t{name}").unwrap();
    writeln!(input, "100644 {id} 3\t{name}").unwrap();
    drop(input);
    assert!(child.wait().unwrap().success());
}
#[test]
fn git_conflict_blocks_only_its_subtree_unless_snapshot_is_conflicted() {
    let t = Tree::new();
    let root = t.0.path();
    t.tool("git", &["init", "-q"]);
    fs::write(root.join("other"), b"other").unwrap();
    t.tool("git", &["add", "item", "other"]);
    for name in ["item", "other"] {
        t.chmod(name, 0o640);
    }
    t.run(0, &["save"]);
    let saved = t.snapshot();
    conflict(&t, "item");
    for name in ["item", "other"] {
        t.chmod(name, 0o600);
    }
    t.run(1, &["save"]);
    assert_eq!(t.snapshot(), saved);
    let diff = t.run(2, &["diff"]);
    assert!(String::from_utf8_lossy(&diff.stdout).contains("other\n"));
    t.run(1, &["restore"]);
    assert_eq!(t.mode("item"), 0o600);
    assert_eq!(t.mode("other"), 0o640);
    t.run(0, &["save", "other"]);
    conflict(&t, ".metadata");
    t.chmod("other", 0o600);
    t.run(1, &["restore"]);
    assert_eq!(t.mode("other"), 0o600);
}
#[test]
fn tree_mode_excludes_relocated_git_storage_without_filtering_untracked_files() {
    let t = Tree::new();
    t.tool("git", &["init", "-q", "--separate-git-dir=state"]);
    fs::write(t.path(".metadata"), b"{\"metastore\":1}\n").unwrap();
    t.run(0, &["save"]);
    let snapshot = t.snapshot();
    assert!(snapshot.contains("\"path\":\"item\""));
    assert!(!snapshot.contains("\"path\":\"state"));
    assert!(!snapshot.contains("\"path\":\".git"));
}
#[test]
fn git_directories_follow_live_membership_and_missing_descendants() {
    let t = Tree::new();
    let root = t.0.path();
    t.tool("git", &["init", "-q"]);
    fs::write(root.join(".gitignore"), "ignored\n").unwrap();
    for name in [
        "local",
        "ignored_child",
        "parent",
        "parent/empty",
        "tracked",
        "new_parent",
    ] {
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(root.join("tracked/item"), "").unwrap();
    t.tool("git", &["add", "tracked/item"]);
    t.run(0, &["save"]);
    fs::remove_dir(root.join("parent/empty")).unwrap();
    for name in ["local/item", "ignored_child/ignored", "parent/local"] {
        fs::write(root.join(name), "").unwrap();
    }
    fs::create_dir(root.join("new_parent/empty")).unwrap();
    for name in ["local", "ignored_child", "parent", "tracked", "new_parent"] {
        t.chmod(name, 0o755);
    }
    let diff = String::from_utf8(t.run(1, &["diff"]).stdout).unwrap();
    assert!(
        !diff.lines().any(|l| l == "local" || l == "ignored_child"),
        "{diff}"
    );
    t.run(0, &["restore"]);
    assert!(root.join("parent/empty").is_dir());
    for (name, mode) in [
        ("local", 0o755),
        ("ignored_child", 0o755),
        ("parent", 0o700),
        ("tracked", 0o700),
        ("new_parent", 0o700),
    ] {
        assert_eq!(t.mode(name), mode, "{name}");
    }
    t.run(0, &["diff"]);
}
#[test]
fn explicit_tracked_root_deletion_preserves_history_and_refreshes_sibling() {
    let t = Tree::new();
    let root = t.0.path();
    fs::write(root.join("other"), "").unwrap();
    t.tool("git", &["init", "-q"]);
    t.tool("git", &["add", "item", "other"]);
    t.run(0, &["save", "item", "other"]);
    fs::remove_file(root.join("item")).unwrap();
    t.chmod("other", 0o711);
    // Git still has it, so its line stays.
    t.run(0, &["save"]);
    let diff = String::from_utf8(t.run(1, &["diff"]).stdout).unwrap();
    assert!(
        diff.contains("item\n-file\n") && !diff.contains("other"),
        "{diff}"
    );
}
#[test]
fn tree_selection_checks_only_snapshot_conflicts() {
    for snapshot in [".metadata", "custom"] {
        let t = Tree::new();
        let root = t.0.path();
        t.run(0, &["-f", snapshot, "save"]);
        t.tool("git", &["init", "-q"]);
        conflict(&t, "item");
        t.run(0, &["-f", snapshot, "save"]);
        let original = fs::read(root.join(snapshot)).unwrap();
        conflict(&t, snapshot);
        t.chmod("item", 0o711);
        for action in ["restore", "save"] {
            let result = t.run(1, &["-f", snapshot, action]);
            assert!(stderr(&result).contains("merge conflict"));
        }
        assert_eq!(fs::read(root.join(snapshot)).unwrap(), original);
        assert_eq!(t.mode("item"), 0o711);
    }
}
#[test]
fn deferred_git_children_do_not_select_their_parents() {
    let t = Tree::new();
    t.tool("git", &["init", "-q"]);
    let root = t.0.path();
    for dir in ["sparse", "intent", "excluded"] {
        fs::create_dir(root.join(dir)).unwrap();
        t.chmod(dir, 0o700);
    }
    fs::write(
        root.join(".metadata"),
        "{\"metastore\":1,\"git\":true,\"ignore\":[\"excluded/item\"]}\n",
    )
    .unwrap();
    t.run(0, &["save"]);
    for dir in ["sparse", "intent", "excluded"] {
        fs::write(root.join(dir).join("item"), "").unwrap();
        t.chmod(dir, 0o755);
    }
    t.tool("git", &["add", "sparse/item", "excluded/item"]);
    t.tool("git", &["add", "-N", "intent/item"]);
    t.tool("git", &["update-index", "--skip-worktree", "sparse/item"]);
    t.run(0, &["diff"]);
    t.run(0, &["restore"]);
    for dir in ["sparse", "intent", "excluded"] {
        assert_eq!(t.mode(dir), 0o755);
    }
}
#[test]
fn symlinked_ignore_sources_follow_git() {
    let t = Tree::git();
    for dir in ["global", "local", "nested"] {
        fs::create_dir(t.path(dir)).unwrap();
        fs::write(t.path(&format!("rules-{dir}")), format!("/{dir}/\n")).unwrap();
    }
    fs::create_dir_all(t.path(".git/info")).unwrap();
    let _ = fs::remove_file(t.path(".git/info/exclude"));
    symlink(t.path("rules-local"), t.path(".git/info/exclude")).unwrap();
    symlink("rules-nested", t.path(".gitignore")).unwrap();
    symlink(t.path("rules-global"), t.path("link")).unwrap();
    let link = t.path("link");
    t.tool(
        "git",
        &["config", "core.excludesFile", link.to_str().unwrap()],
    );
    t.run(0, &["save"]);
    let text = t.snapshot();
    assert!(
        !text.contains(r#""global""#) && !text.contains(r#""local""#),
        "{text}"
    );
    assert!(text.contains(r#""nested""#), "{text}");
}

#[test]
fn every_merge_conflict_is_named() {
    let t = Tree::new();
    t.tool("git", &["init", "-q"]);
    for name in ["item", "other"] {
        t.file(name, 0o600);
        t.tool("git", &["add", name]);
    }
    t.run(0, &["save"]);
    conflict(&t, "item");
    conflict(&t, "other");
    let text = stderr(&t.run(1, &["restore"]));
    for name in ["item", "other"] {
        assert!(
            text.contains(&format!("{name}: merge conflict, left out")),
            "{text}"
        );
    }
}
