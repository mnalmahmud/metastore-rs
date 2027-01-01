use super::{
    native::{Object, create_file, list, met_link, open_directory, parent, remove_file, rename},
    rules::{self, Acl},
};
use crate::{
    Difference, Metastore, Property, Result,
    accounts::SystemAccounts,
    entry::Kind,
    file_id::FileId,
    native::file_id_at,
    storage::{Destination, Publication, Usage},
    time::Time,
};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
    process::Command,
    time::{Duration, UNIX_EPOCH},
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
};

fn run(program: &str, args: &[&str], path: &Path) -> Result<()> {
    let out = Command::new(program).args(args).arg(path).output()?;
    assert!(out.status.success(), "{program}: {out:?}");
    Ok(())
}
fn icacls(path: &Path, args: &[&str]) -> Result<()> {
    let out = Command::new("icacls").arg(path).args(args).output()?;
    assert!(out.status.success(), "icacls: {out:?}");
    Ok(())
}
/// Whether this user may ask for a right that ordinary accounts do not have.
fn may(right: &str) -> Result<bool> {
    let rights = Command::new("whoami").arg("/priv").output()?.stdout;
    Ok(String::from_utf8_lossy(&rights).contains(right))
}
fn publish(p: &Path, text: &str, private: bool) -> Result<Publication> {
    let mut data = tempfile::tempfile()?;
    data.write_all(text.as_bytes())?;
    Destination::open(p, Usage::Replace)?.publish(&data, private)
}

#[test]
fn names_never_leave_their_folder() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let top = temp.path();
    fs::create_dir(top.join("real"))?;
    fs::write(top.join("real/file"), b"x")?;
    fs::write(top.join("real/file:stream"), b"hidden")?;
    let junction = top.join("junction").display().to_string();
    let args = ["/c", "mklink", "/J", &junction];
    run("cmd", &args, &top.join("real"))?;
    let root = open_directory(top)?;

    assert!(parent(&root, Path::new("real/file")).is_ok());
    assert!(met_link(
        &parent(&root, Path::new("junction/file")).unwrap_err()
    ));
    let err = parent(&root, Path::new("real/file/x")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotADirectory);
    let link = file_id_at(&root, Path::new("junction"))?;
    assert_eq!(Kind::from_mode(link.kind)?, Kind::Symlink);

    let real = open_directory(&top.join("real"))?;
    for name in ["file:stream", "file::$DATA", "..\\real", "a/b", ""] {
        let err = file_id_at(&real, Path::new(name)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{name}");
    }
    // Only Win32 paths drop these endings or give this name to a device.
    for name in ["..", "file.", "file ", "NUL"] {
        assert!(file_id_at(&real, Path::new(name)).is_err(), "{name}");
    }
    let mut names = vec![];
    list(&root, |name, directory| {
        names.push((String::from_utf8(name.to_vec())?, directory));
        Ok(true)
    })?;
    names.sort();
    assert_eq!(names, [("junction".into(), false), ("real".into(), true)]);
    Ok(())
}
#[test]
fn a_name_that_is_no_text_is_left_out() -> Result<()> {
    use std::os::windows::ffi::OsStringExt;
    let t = Tree::new()?;
    let odd = std::ffi::OsString::from_wide(&[0x61, 0xd800]);
    fs::write(t.0.path().join("Sub").join(&odd), b"x")?;
    t.save()?;
    assert!(t.entry("Sub/item").is_ok());
    assert_eq!(t.diff()?, []);
    t.restore()?;
    // It keeps its folder from being pruned.
    fs::create_dir(t.path("extra"))?;
    fs::write(t.path("extra").join(&odd), b"x")?;
    t.metastore().read()?.restore(
        &[],
        &crate::RestoreOptions {
            prune: true,
            ..Default::default()
        },
    )?;
    assert!(t.path("extra").exists());
    Ok(())
}
#[test]
fn long_lists_are_complete_every_time() -> Result<()> {
    let temp = tempfile::tempdir()?;
    // More than fits into one answer of Windows.
    for n in 0..1000 {
        File::create(temp.path().join(format!("{n:0100}")))?;
    }
    let dir = open_directory(temp.path())?;
    for _ in 0..2 {
        let mut names = std::collections::HashSet::new();
        list(&dir, |name, _| Ok(names.insert(name.to_vec())))?;
        assert_eq!(names.len(), 1000);
    }
    let mut seen = 0;
    list(&dir, |_, _| {
        seen += 1;
        Ok(false)
    })?;
    assert_eq!(seen, 1);
    Ok(())
}
#[test]
fn a_file_in_use_can_be_replaced_and_removed() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = open_directory(temp.path())?;
    let (old, new) = (Path::new("old"), Path::new("new"));
    fs::write(temp.path().join(new), b"before")?;
    let reader = File::open(temp.path().join(new))?;
    let file = create_file(&dir, old)?;
    assert_eq!(
        create_file(&dir, old).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    rename(&dir, old, new)?;
    assert_eq!(file_id_at(&dir, new)?, FileId::read(&file)?);
    assert_eq!(std::io::read_to_string(reader)?, "before");
    remove_file(&dir, new)?;
    assert_eq!(
        file_id_at(&dir, new).unwrap_err().kind(),
        ErrorKind::NotFound
    );
    Ok(())
}
#[test]
fn the_snapshot_keeps_its_own_rules() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let p = temp.path().join("snapshot");
    let acl = || rules::current_acl(&File::open(&p)?);
    assert_eq!(publish(&p, "one", false)?, Publication::Published);
    assert_eq!(acl()?, Some(Acl::INHERITED));
    let lock = File::open(temp.path().join("snapshot.lock"))?;
    assert_eq!(rules::current_acl(&lock)?, Some(Acl::INHERITED));

    for args in [["/grant", "*S-1-1-0:R"], ["/inheritance:d", "/q"]] {
        icacls(&p, &args)?;
        let own = acl()?;
        assert_ne!(own, Some(Acl::INHERITED));
        assert_eq!(publish(&p, args[0], false)?, Publication::Published);
        assert_eq!(fs::read_to_string(&p)?, args[0]);
        assert_eq!(acl()?, own);
    }
    assert_eq!(publish(&p, "two", true)?, Publication::Published);
    assert_eq!(acl()?, None);
    assert_eq!(publish(&p, "two", true)?, Publication::Unchanged);
    Ok(())
}
#[test]
fn rules_stay_readable_when_the_contents_are_not() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = open_directory(temp.path())?;
    let file = create_file(&root, Path::new("item"))?;
    assert!(Object::inspect(&root, Path::new("item"))?.access().is_ok());
    // A protected list without rules lets in nobody. The owner may still
    // read and change the list.
    let path = temp.path().join("item");
    icacls(&path, &["/inheritance:r"])?;
    icacls(&path, &["/remove", "*S-1-5-18", "*S-1-5-32-544"])?;
    let me = format!("*{}", super::accounts::current()?);
    icacls(&path, &["/remove", &me])?;
    let closed = Object::inspect(&root, Path::new("item"))?;
    // Git Bash gives an administrator the right to read everything.
    if let Err(err) = closed.access() {
        assert!(crate::report::denied(err.as_ref()));
    }
    assert_ne!(rules::current_acl(closed.view()?)?, None);
    rules::clear(&file)?;
    assert!(Object::inspect(&root, Path::new("item"))?.access().is_ok());
    Ok(())
}

struct Tree(tempfile::TempDir);
impl Tree {
    fn new() -> Result<Self> {
        let t = Self(tempfile::tempdir()?);
        fs::create_dir(t.path("Sub"))?;
        fs::write(t.path("Sub/item"), b"x")?;
        Ok(t)
    }
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.path().join(name)
    }
    fn metastore(&self) -> Metastore {
        Metastore::new(self.0.path(), |warning| println!("{warning}"))
    }
    fn save(&self) -> Result<()> {
        self.metastore().save(&[])?;
        Ok(())
    }
    /// Everything that differs, and the names of the properties.
    fn diff(&self) -> Result<Vec<Difference>> {
        let mut out = vec![];
        self.metastore()
            .read()?
            .diff(&[], &Default::default(), |d| {
                println!("{d:?}");
                // Most of these snapshots only record what they test.
                if d.property != Property::Unrecorded {
                    out.push(d);
                }
                Ok(())
            })?;
        Ok(out)
    }
    fn restore(&self) -> Result<()> {
        self.metastore().read()?.restore(&[], &Default::default())?;
        Ok(())
    }
    /// The rules set on an object itself.
    fn own(&self, name: &str) -> Result<Value> {
        let mut out = vec![];
        self.metastore().scan(&[name.into()])?.write(&mut out)?;
        for line in str::from_utf8(&out)?.lines() {
            let mut row: Value = serde_json::from_str(line)?;
            if row["path"] == name {
                return Ok(row["windows_perms"].take());
            }
        }
        Err(format!("{name} is not there").into())
    }
    fn record(&self, rows: &[Value]) -> Result<()> {
        let mut text = json!({"metastore":1}).to_string();
        for row in rows {
            text += &format!("\n{row}");
        }
        Ok(fs::write(self.path(".metadata"), text + "\n")?)
    }
    fn entry(&self, name: &str) -> Result<Value> {
        for line in fs::read_to_string(self.path(".metadata"))?.lines() {
            let row: Value = serde_json::from_str(line)?;
            if row["path"] == name {
                return Ok(row);
            }
        }
        Err(format!("{name} is not recorded").into())
    }
}
#[test]
fn rules_are_recorded_and_compared() -> Result<()> {
    let t = Tree::new()?;
    t.save()?;
    // It only has the rules of its folder, so nothing is written about it.
    let ordinary = |row: Value| row.as_object().unwrap().keys().eq(["path", "type"]);
    assert!(ordinary(t.entry("Sub/item")?));
    assert!(ordinary(t.entry("Sub")?));
    assert_eq!(t.diff()?, []);

    // A rule for a deleted account, one for everyone, and one for a folder.
    let read = ["read", "read_info", "read_xattrs", "read_perms", "sync"];
    // icacls cannot write the first one.
    let gone = crate::perms_json::sample::windows(json!([
        {"user":"S-1-5-21-1-2-3-1001","allow":read}, "inherit"
    ]));
    let file = fs::OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .open(t.path("Sub/item"))?;
    Acl::compile(
        &gone.access.unwrap(),
        false, // no folder
        false, // not for the log
        &SystemAccounts::default(),
    )?
    .write(&file, false)?;
    icacls(&t.path("Sub/item"), &["/deny", "*S-1-1-0:(X)"])?;
    icacls(
        &t.path("Sub"),
        &["/grant", "*S-1-5-32-545:(OI)(CI)(IO)(GR)"],
    )?;
    let changed: Vec<_> = t.diff()?;
    let paths: Vec<_> = changed.iter().map(|d| (&d.path, d.property)).collect();
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert!(
        paths
            .iter()
            .all(|(_, property)| *property == Property::WindowsPerms)
    );
    t.save()?;
    assert_eq!(t.diff()?, []);
    let access = &t.entry("Sub/item")?["windows_perms"];
    assert_eq!(access[0]["who"], "everyone");
    assert_eq!(access[0]["deny"], json!(["exec"]));
    assert_eq!(access[1]["user"], "S-1-5-21-1-2-3-1001");
    assert_eq!(access[2], "inherit");
    let allowed = access[1]["allow"].as_array().ok_or("no list")?;
    assert_eq!(allowed.len(), read.len(), "{allowed:?}");
    assert!(read.iter().all(|right| allowed.contains(&json!(right))));
    let folder = &t.entry("Sub")?["windows_perms"][0];
    assert_eq!(folder["group"][1], "S-1-5-32-545");
    assert_eq!(folder["inherit"], json!(["file", "dir", "only"]));

    // Another name for the same account is no difference.
    let text = fs::read_to_string(t.path(".metadata"))?;
    let name = folder["group"][0].to_string();
    let renamed = text.replace(&name, r#""OLD\\name""#);
    assert_ne!(text, renamed);
    fs::write(t.path(".metadata"), &renamed)?;
    assert_eq!(t.diff()?, []);
    t.save()?;
    assert_eq!(fs::read_to_string(t.path(".metadata"))?, renamed);

    icacls(&t.path("Sub/item"), &["/inheritance:d"])?;
    let changed = t.diff()?;
    assert!(changed.iter().any(|d| d.property == Property::WindowsPerms));
    t.save()?;
    let item = t.entry("Sub/item")?;
    let rules = item["windows_perms"].as_array().ok_or("no list")?;
    assert!(!rules.contains(&json!("inherit")), "{rules:?}");
    assert_eq!(t.diff()?, []);

    let mut out = vec![];
    t.metastore().scan(&["Sub".into()])?.write(&mut out)?;
    let mut stored = vec![];
    t.metastore().read()?.write(&mut stored)?;
    assert_eq!(stored, fs::read(t.path(".metadata"))?);
    let mut dumped = str::from_utf8(&out)?
        .lines()
        .skip(1)
        .map(serde_json::from_str);
    assert!(dumped.any(|row| row.is_ok_and(|row: Value| row == item)));
    Ok(())
}
#[test]
fn what_unix_recorded_stays() -> Result<()> {
    let t = Tree::new()?;
    for perms in ["rw-r--r--", "rwxr-xr-x"] {
        let row = json!({"path":"Sub/item","type":"file","perms":perms,
            "owner":["alice",1000],"group":7});
        t.record(std::slice::from_ref(&row))?;
        assert_eq!(t.diff()?, []);
        t.save()?;
        let mut saved = t.entry("Sub/item")?;
        // The line did not say whether it has these, and Windows cannot tell.
        let unknown = saved.as_object_mut().unwrap().remove("unknown");
        assert_eq!(unknown, Some(json!(["xattrs.user", "caps"])));
        assert_eq!(saved, row);
    }
    Ok(())
}
#[test]
fn names_that_differ_only_in_case_are_refused() -> Result<()> {
    let t = Tree::new()?;
    let row = |path: &str, kind: &str| json!({"path":path,"type":kind});
    let clashes = [
        [row("SUB", "dir"), row("Sub", "dir")],
        [row("SUB/item", "file"), row("Sub/item", "file")],
        [row("Sub/ITEM", "file"), row("Sub/item", "file")],
    ];
    for rows in clashes {
        t.record(&rows)?;
        for result in [t.save(), t.diff().map(drop)] {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("spelling collision"), "{err}");
        }
    }
    // One spelling is fine, and stays as it was recorded.
    t.record(&[row("sub/ITEM", "file")])?;
    assert_eq!(t.diff()?, []);
    t.save()?;
    t.entry("sub/ITEM")?;
    assert!(t.entry("Sub/item").is_err());
    Ok(())
}
#[test]
fn names_that_only_work_elsewhere_are_kept() -> Result<()> {
    let t = Tree::new()?;
    let row = |path: &str, mode: &str| json!({"path":path,"type":"file","perms":mode});
    let mut rows = vec![
        row("Sub/Why?.md", "rw-------"),
        row("Sub/item", "rw-r--r--"),
        row("Sub/item/x:y", "rw-------"),
        row("Sub/item:x", "rw-------"),
        row("Sub/%FF", "rw-------"),
        row(r"Sub\item", "rw-------"),
        row("end.", "rw-------"),
    ];
    // A file cannot have others below it.
    t.record(&rows)?;
    let err = t.diff().unwrap_err().to_string();
    assert!(err.contains("not a dir"), "{err}");
    rows.remove(2);
    for (path, message) in [("end.", "two lines"), ("end./x", "not a dir")] {
        let more = row(path, "rw-------");
        t.record(&[&rows[..], &[more]].concat())?;
        let err = t.diff().unwrap_err().to_string();
        assert!(err.contains(message), "{err}");
    }
    t.record(&rows)?;
    let kept: Vec<_> = rows.iter().filter(|r| r["path"] != "Sub/item").collect();
    assert_eq!(t.diff()?, []);
    t.restore()?;
    for _ in 0..2 {
        t.save()?;
        for row in &kept {
            let mut saved = t.entry(row["path"].as_str().unwrap())?;
            let unknown = saved.as_object_mut().unwrap().remove("unknown");
            assert_eq!(unknown, Some(json!(["xattrs.user", "caps", "flags"])));
            assert_eq!(&&saved, row);
        }
    }
    assert_eq!(fs::read(t.path("Sub/item"))?, b"x");
    // Paths that leave the tree still make the whole snapshot invalid.
    t.record(&[row("../x", "rw-------")])?;
    assert!(t.diff().is_err());
    // Saving one folder keeps the rest.
    t.record(&rows)?;
    t.metastore().save(&["Sub".into()])?;
    t.entry("end.")?;
    t.entry(r"Sub\item")?;
    t.entry("Sub/Why?.md")?;
    // The folder is a file now.
    fs::remove_dir_all(t.path("Sub"))?;
    fs::write(t.path("Sub"), b"x")?;
    t.save()?;
    assert!(t.entry("Sub/Why?.md").is_err());
    Ok(())
}
#[test]
fn only_files_in_the_index_are_recorded() -> Result<()> {
    let t = Tree::new()?;
    fs::write(t.path("Sub/other"), b"x")?;
    for args in [["init", "-q"], ["add", "Sub/item"]] {
        let git = Command::new("git")
            .current_dir(t.0.path())
            .args(args)
            .output()?;
        assert!(git.status.success(), "{git:?}");
    }
    t.save()?;
    t.entry("Sub/item")?;
    assert!(t.entry("Sub/other").is_err());
    assert_eq!(t.diff()?, []);
    Ok(())
}
#[test]
fn files_in_a_sparse_folder_stay_recorded() -> Result<()> {
    let t = Tree::new()?;
    let git = |args: &[&str]| -> Result<String> {
        let identity = ["-c", "user.name=Test", "-c", "user.email=test@example.org"];
        let mut git = Command::new("git");
        let out = git
            .current_dir(t.0.path())
            .args(identity)
            .args(args)
            .output()?;
        assert!(out.status.success(), "{args:?}: {out:?}");
        Ok(String::from_utf8(out.stdout)?)
    };
    fs::create_dir_all(t.path("away/nested"))?;
    fs::write(t.path("away/nested/keep"), b"x")?;
    git(&["init", "-q"])?;
    git(&["add", "Sub/item", "away"])?;
    git(&["commit", "-qm", "base"])?;
    t.save()?;
    let before = t.entry("away/nested/keep")?;
    git(&["sparse-checkout", "set", "--sparse-index", "--cone", "Sub"])?;
    assert!(
        git(&["ls-files", "--sparse"])?
            .lines()
            .any(|s| s == "away/")
    );
    t.save()?;
    assert_eq!(t.entry("away/nested/keep")?, before);
    Ok(())
}

/// Every rule as icacls shows it, own and inherited.
fn shown(path: &Path) -> Result<String> {
    let out = Command::new("icacls").arg(path).output()?;
    assert!(out.status.success(), "icacls: {out:?}");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok(text.replace(&path.display().to_string(), ""))
}
#[test]
fn rules_and_attributes_are_restored() -> Result<()> {
    let t = Tree::new()?;
    icacls(&t.path("Sub/item"), &["/grant", "*S-1-5-32-546:R"])?;
    icacls(&t.path("Sub"), &["/grant", "*S-1-5-32-545:(OI)(CI)R"])?;
    fs::write(t.path("Sub/unrecorded"), b"x")?;
    t.save()?;
    let good = fs::read_to_string(t.path(".metadata"))?;
    let before = [shown(&t.path("Sub"))?, shown(&t.path("Sub/item"))?];

    // The snapshot has no rule for everyone, on the folder or below it.
    icacls(&t.path("Sub"), &["/grant", "*S-1-1-0:(OI)(CI)F"])?;
    icacls(&t.path("Sub/item"), &["/remove", "*S-1-5-32-546"])?;
    icacls(&t.path("Sub/item"), &["/inheritance:d"])?;
    fs::write(t.path("Sub/later"), b"x")?;
    run("attrib", &["+h", "+r"], &t.path("Sub/item"))?;
    assert!(shown(&t.path("Sub/later"))?.contains("Everyone"));
    t.restore()?;
    assert_eq!(t.diff()?, []);
    assert_eq!(
        [shown(&t.path("Sub"))?, shown(&t.path("Sub/item"))?],
        before
    );
    // What only inherits follows its folder, recorded or not.
    for name in ["Sub/unrecorded", "Sub/later"] {
        assert!(!shown(&t.path(name))?.contains("Everyone"), "{name}");
        assert_eq!(t.own(name)?, Value::Null, "{name}");
    }
    t.restore()?;
    t.save()?;
    let saved = fs::read_to_string(t.path(".metadata"))?;
    let old: Vec<_> = saved.lines().filter(|l| !l.contains("Sub/later")).collect();
    assert_eq!(old, good.lines().collect::<Vec<_>>());
    Ok(())
}
#[test]
fn rules_never_leave_the_tree_through_a_junction() -> Result<()> {
    let t = Tree::new()?;
    let outside = tempfile::tempdir()?;
    fs::write(outside.path().join("file"), b"x")?;
    let junction = t.path("Sub").join("junction").display().to_string();
    run("cmd", &["/c", "mklink", "/J", &junction], outside.path())?;
    let before = [shown(outside.path())?, shown(&outside.path().join("file"))?];
    icacls(&t.path("Sub"), &["/inheritance:d"])?;
    icacls(&t.path("Sub"), &["/grant", "*S-1-5-32-546:(OI)(CI)F"])?;
    t.save()?;
    icacls(&t.path("Sub"), &["/remove", "*S-1-5-32-546"])?;
    t.restore()?;
    assert!(shown(&t.path("Sub/item"))?.contains("(I)(F)"));
    assert_eq!(t.diff()?, []);
    let after = [shown(outside.path())?, shown(&outside.path().join("file"))?];
    assert_eq!(after, before);
    Ok(())
}
#[test]
fn a_locked_out_owner_gets_the_rules_back() -> Result<()> {
    let t = Tree::new()?;
    t.save()?;
    for name in ["Sub/item", "Sub"] {
        let path = t.path(name);
        icacls(&path, &["/inheritance:r", "/grant:r", "*S-1-5-32-546:R"])?;
    }
    // Only NTFS on this computer shows a file to an owner whom the folder keeps
    // out too. Elsewhere the first run opens the folder and reports the file.
    if t.restore().is_err() {
        t.restore()?;
    }
    assert_eq!(fs::read(t.path("Sub/item"))?, b"x");
    assert_eq!(t.diff()?, []);
    Ok(())
}
#[test]
fn missing_folders_get_their_rules_and_extra_ones_go() -> Result<()> {
    let t = Tree::new()?;
    fs::create_dir_all(t.path("Sub/empty/deep"))?;
    icacls(&t.path("Sub/empty"), &["/grant", "*S-1-5-32-546:(OI)(CI)R"])?;
    t.save()?;
    fs::remove_dir_all(t.path("Sub/empty"))?;
    fs::create_dir_all(t.path("Sub/extra/more"))?;
    fs::create_dir(t.path("Sub/full"))?;
    fs::write(t.path("Sub/full/file"), b"x")?;
    t.restore()?;
    assert_eq!(t.diff()?, []);
    assert!(shown(&t.path("Sub/empty/deep"))?.contains("(I)"));
    assert!(t.path("Sub/extra/more").exists());
    let prune = crate::RestoreOptions {
        prune: true,
        ..Default::default()
    };
    t.metastore().read()?.restore(&[], &prune)?;
    assert!(!t.path("Sub/extra").exists());
    assert!(t.path("Sub/full/file").exists() && t.path("Sub/empty/deep").exists());
    Ok(())
}
#[test]
fn a_folder_that_shows_nothing_does_not_stop_the_others() -> Result<()> {
    let t = Tree::new()?;
    t.save()?;
    let extra = t.path("Sub/extra");
    fs::create_dir(&extra)?;
    fs::create_dir(t.path("Sub/last"))?;
    icacls(&extra, &["/inheritance:r", "/grant:r", "*S-1-5-32-546:R"])?;
    let prune = crate::RestoreOptions {
        prune: true,
        ..Default::default()
    };
    // Git Bash gives an administrator the right to read everything.
    if let Err(err) = t.metastore().read()?.restore(&[], &prune) {
        assert_eq!(err.kind(), crate::ErrorKind::Incomplete);
    }
    assert!(!t.path("Sub/last").exists());
    Ok(())
}
#[test]
fn a_file_that_a_program_has_for_itself_still_shows_its_rules() -> Result<()> {
    let t = Tree::new()?;
    icacls(&t.path("Sub/item"), &["/grant", "*S-1-5-32-546:R"])?;
    let mut alone = fs::OpenOptions::new();
    let held = alone.read(true).share_mode(0).open(t.path("Sub/item"))?;
    t.save()?;
    drop(held);
    assert!(t.entry("Sub/item")?["windows_perms"].is_array());
    assert_eq!(t.diff()?, []);
    Ok(())
}
#[test]
fn a_backslash_in_the_header_is_no_folder() {
    let head = br#"{"metastore":1,"paths":["Sub\\item"]}"#;
    assert!(crate::snapshot::parse(&head[..]).is_err());
}
#[test]
fn one_refused_file_does_not_stop_the_others() -> Result<()> {
    let t = Tree::new()?;
    fs::write(t.path("Sub/other"), b"x")?;
    t.save()?;
    icacls(&t.path("Sub/other"), &["/grant", "*S-1-1-0:F"])?;
    fs::remove_file(t.path("Sub/item"))?;
    let err = t
        .metastore()
        .read()?
        .restore(&[], &Default::default())
        .unwrap_err();
    assert_eq!(err.kind(), crate::ErrorKind::Incomplete);
    assert_eq!(t.own("Sub/other")?, Value::Null);
    assert!(!shown(&t.path("Sub/other"))?.contains("Everyone"));
    Ok(())
}

#[test]
fn modes_of_unix_become_rules() -> Result<()> {
    let t = Tree::new()?;
    fs::write(t.path("Sub/open"), b"x")?;
    let me = super::accounts::name(&super::accounts::current()?)?;
    let me = me.ok_or("no name")?.0;
    let row = |path: &str, mode: &str| {
        let kind = if path == "Sub" { "dir" } else { "file" };
        json!({"path":path,"type":kind,"perms":mode})
    };
    let record = |folder: &str, item: Value| -> Result<()> {
        let mut text = json!({"metastore":1,"aliases":{"users":[["alice",me]]}}).to_string();
        for row in [row("Sub", folder), item, row("Sub/open", "rw-r--r--")] {
            text += &format!("\n{row}");
        }
        Ok(fs::write(t.path(".metadata"), text + "\n")?)
    };
    record("rwx------", row("Sub/item", "rw-------"))?;
    let mut changed: Vec<_> = t.diff()?.into_iter().map(|d| d.path).collect();
    changed.dedup();
    assert_eq!(changed, [Path::new("Sub"), Path::new("Sub/item")]);
    icacls(t.0.path(), &["/grant", "*S-1-1-0:(OI)(CI)F"])?;
    t.restore()?;
    assert_eq!(t.diff()?, []);
    // The open file takes the rules of its closed folder.
    for name in ["Sub", "Sub/item", "Sub/open"] {
        assert!(!shown(&t.path(name))?.contains("Everyone"), "{name}");
        assert!(shown(&t.path(name))?.contains("OWNER RIGHTS"), "{name}");
    }
    let user = Object::inspect(&open_directory(t.0.path())?, Path::new("Sub/item"))?;
    assert!(user.view().is_ok());
    let text = fs::read_to_string(t.path(".metadata"))?;
    t.save()?;
    for name in ["Sub", "Sub/item", "Sub/open"] {
        assert_eq!(t.entry(name)?.get("windows_perms"), None, "{name}");
    }
    let header = |text: &str| serde_json::from_str::<Value>(text.lines().next().unwrap());
    let saved = fs::read_to_string(t.path(".metadata"))?;
    assert_eq!(header(&saved)?["aliases"], header(&text)?["aliases"]);

    // An ordinary mode takes that back, but no rules that someone else set.
    let mut item = row("Sub/item", "");
    item["perms"] = json!([{"user":["alice",1000],"allow":"rw-"}, "rw-r--r--"]);
    record("rwxr-xr-x", item)?;
    t.restore()?;
    assert_eq!(t.diff()?, []);
    assert_eq!(t.own("Sub")?, Value::Null);
    assert!(shown(&t.path("Sub/item"))?.contains("Everyone"));
    assert_eq!(t.own("Sub/item")?[0]["user"][0], json!(me));
    icacls(&t.path("Sub"), &["/inheritance:d"])?;
    let own = t.own("Sub")?;
    t.restore()?;
    assert_eq!(t.own("Sub")?, own);
    t.save()?;
    assert_eq!(t.entry("Sub")?["windows_perms"], own);
    assert_eq!(t.entry("Sub")?["perms"], "rwxr-xr-x");

    // The list names an account that is not there.
    let text = fs::read_to_string(t.path(".metadata"))?;
    let name = json!(me).to_string();
    fs::write(
        t.path(".metadata"),
        text.replacen(&name, "\"no-such-user\"", 1),
    )?;
    // Then the account gets no access, and the file is an ordinary one.
    t.restore()?;
    assert_eq!(t.own("Sub/item")?, Value::Null);
    Ok(())
}

#[test]
fn owners_are_restored_if_the_header_names_them() -> Result<()> {
    let t = Tree::new()?;
    t.save()?;
    assert_eq!(t.entry("Sub/item")?.get("windows_owner"), None);
    let header = json!({"metastore":1,"fields":["perms","windows_owner"],"paths":["Sub"]});
    fs::write(t.path(".metadata"), format!("{header}\n"))?;
    t.save()?;
    let me = t.entry("Sub/item")?["windows_owner"].clone();
    assert!(me[0].is_string(), "{me}");
    assert_eq!(t.diff()?, []);
    let owner = || -> Result<_> { rules::owner(&File::open(t.path("Sub/item"))?) };
    let before = owner()?;

    // Only an administrator may give a file to this group from the start.
    let other = json!("S-1-5-32-546");
    let text = fs::read_to_string(t.path(".metadata"))?;
    let changed: Vec<_> = text
        .lines()
        .map(|line| {
            let mut row: Value = serde_json::from_str(line).unwrap();
            if row["path"] == "Sub/item" {
                row["windows_owner"] = other.clone();
            }
            row.to_string()
        })
        .collect();
    fs::write(t.path(".metadata"), changed.join("\n") + "\n")?;
    let found = t.diff()?;
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].property, &found[0].now),
        (Property::WindowsOwner, &Some(me))
    );
    if may("SeRestorePrivilege")? {
        t.restore()?;
        assert_eq!(owner()?.as_str(), "S-1-5-32-546");
        assert_eq!(t.diff()?, []);
        // And back, though the file is not ours now.
        fs::write(t.path(".metadata"), &text)?;
        t.restore()?;
    } else {
        let err = t
            .metastore()
            .read()?
            .restore(&[], &Default::default())
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::Incomplete);
    }
    assert_eq!(owner()?, before);
    Ok(())
}

#[test]
fn a_file_that_stands_for_a_link_stays_a_link() -> Result<()> {
    let t = Tree::new()?;
    // Git writes the target into a file if it may not make links.
    fs::create_dir(t.path("links"))?;
    fs::write(t.path("links/link"), b"../Sub/item")?;
    let git = |args: &[&str]| -> Result<String> {
        let out = Command::new("git")
            .current_dir(t.0.path())
            .args(args)
            .output()?;
        assert!(out.status.success(), "{out:?}");
        Ok(String::from_utf8(out.stdout)?.trim().into())
    };
    git(&["init", "-q"])?;
    git(&["add", "Sub/item"])?;
    let id = git(&["hash-object", "-w", "links/link"])?;
    let link = format!("120000,{id},links/link");
    git(&["update-index", "--add", "--cacheinfo", &link])?;
    t.save()?;
    t.entry("links")?;
    assert!(t.entry("links/link").is_err());

    let text = fs::read_to_string(t.path(".metadata"))?;
    let row = json!({"path":"links/link","type":"link"});
    fs::write(t.path(".metadata"), format!("{text}{row}\n"))?;
    assert_eq!(t.diff()?, []);
    t.restore()?;
    t.save()?;
    assert_eq!(t.entry("links/link")?, row);
    Ok(())
}

#[test]
fn audit_rules_that_nobody_may_see_stay_recorded() -> Result<()> {
    if may("SeSecurityPrivilege")? {
        return Ok(());
    }
    let t = Tree::new()?;
    let rule = json!({"who":"everyone","log":["delete"],"on":["failure"]});
    t.record(&[
        json!({"path":"Sub","type":"dir"}),
        json!({"path":"Sub/item","type":"file","windows_perms":[rule, "inherit"]}),
    ])?;
    let recorded = |when: &str| -> Result<()> {
        let item = t.entry("Sub/item")?;
        let rules = item["windows_perms"].as_array().ok_or("no list")?;
        assert!(rules.contains(&rule), "{when}: {rules:?}");
        Ok(())
    };
    t.save()?;
    recorded("after save")?;
    // `diff` says that it could not compare them.
    let read = t.metastore().read()?;
    let err = read.diff(&[], &Default::default(), |_| Ok(())).unwrap_err();
    assert_eq!(err.kind(), crate::ErrorKind::Incomplete);

    // The access rules of the same file are still restored.
    icacls(&t.path("Sub/item"), &["/grant", "*S-1-1-0:F"])?;
    let read = t.metastore().read()?;
    let err = read.restore(&[], &Default::default()).unwrap_err();
    assert_eq!(err.kind(), crate::ErrorKind::Incomplete);
    assert!(!shown(&t.path("Sub/item"))?.contains("Everyone"));
    t.save()?;
    recorded("after restore")
}

#[test]
fn audit_rules_are_restored_and_integrity_labels_stay() -> Result<()> {
    if !may("SeSecurityPrivilege")? {
        return Ok(());
    }
    let t = Tree::new()?;
    // Set and shown by Windows itself, for one path at a time.
    let acl = |path: &Path, change: &str| -> Result<String> {
        let script = format!(
            "$ErrorActionPreference = 'Stop'
            $p = '{}'
            $a = Get-Acl -Audit $p
            $who = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
            {change}
            (Get-Acl -Audit $p).GetSecurityDescriptorSddlForm('Audit')",
            path.display()
        );
        let args = ["-NoProfile", "-NonInteractive", "-Command", &script];
        let mut shell = Command::new("powershell");
        // PowerShell 7 passes on its own modules, which this one cannot load.
        let out = shell.args(args).env_remove("PSModulePath").output()?;
        assert!(out.status.success(), "{out:?}");
        // Only the rules, as marks before them say who wrote the list.
        let text = String::from_utf8(out.stdout)?;
        Ok(text.find('(').map_or("", |n| text[n..].trim()).into())
    };
    let add = |rule: &str| {
        format!(
            "$a.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($who, {rule})))
            Set-Acl $p $a"
        )
    };
    let clear = "$a.PurgeAuditRules($who); Set-Acl $p $a";
    let (folder, item) = (t.path("Sub"), t.path("Sub/item"));
    icacls(&item, &["/setintegritylevel", "L"])?;
    let label = shown(&item)?;
    let delete = add("'Delete', 'ContainerInherit, ObjectInherit', 'None', 'Success'");
    let write = add("'WriteData', 'Failure'");
    let before = [acl(&folder, &delete)?, acl(&item, &write)?];
    assert!(
        before[0].contains("AU;OICISA") && before[1].contains("AU;FA"),
        "{before:?}"
    );
    t.save()?;
    let events = |name: &str| -> Result<Vec<Value>> {
        let row = t.entry(name)?;
        let rules = row["windows_perms"].as_array().into_iter().flatten();
        Ok(rules.filter(|r| r.get("log").is_some()).cloned().collect())
    };
    let rules = events("Sub/item")?;
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(
        (&rules[0]["who"], &rules[0]["on"]),
        (&json!("everyone"), &json!(["failure"]))
    );
    assert_eq!(events("Sub")?[0]["on"], json!(["success"]));
    assert_eq!(t.diff()?, []);

    // `diff` shows the live ones too.
    acl(&item, &add("'Delete', 'Success'"))?;
    let found = t.diff()?;
    let live = found[0].now.as_ref().unwrap().to_string();
    assert!(live.contains(r#""on":["success"]"#), "{live}");

    acl(&item, clear)?;
    acl(&folder, clear)?;
    fs::create_dir(t.path("Sub/new"))?;
    fs::write(t.path("Sub/new/deep"), b"x")?;
    // Nor does a folder in between stop them that shows its owner nothing.
    fs::create_dir(t.path("Sub/new/closed"))?;
    let deep = t.path("Sub/new/closed/deep");
    fs::write(&deep, b"x")?;
    // PowerShell has to read its rules below.
    icacls(&deep, &["/grant", "*S-1-1-0:F"])?;
    let only = ["/inheritance:r", "/grant:r", "*S-1-5-32-546:R"];
    icacls(&t.path("Sub/new/closed"), &only)?;
    let found = t.diff()?;
    let found: Vec<_> = found.iter().map(|d| (&d.path, d.property)).collect();
    let perms = Property::WindowsPerms;
    assert_eq!(found, [(&"Sub".into(), perms), (&"Sub/item".into(), perms)]);
    t.restore()?;
    assert_eq!([acl(&folder, "")?, acl(&item, "")?], before);
    assert_eq!(shown(&item)?, label);
    for name in ["Sub/new/deep", "Sub/new/closed/deep"] {
        assert_eq!(acl(&t.path(name), "")?, "(AU;IDSA;SD;;;WD)", "{name}");
    }
    icacls(&t.path("Sub/new/closed"), &["/reset"])?;
    assert_eq!(t.diff()?, []);
    // Taken away on purpose.
    acl(&item, clear)?;
    t.save()?;
    assert!(events("Sub/item")?.is_empty());
    assert_eq!(t.diff()?, []);
    Ok(())
}

#[test]
fn file_times_are_restored_if_asked() -> Result<()> {
    let t = Tree::new()?;
    let header = json!({"metastore":1,"fields":["flags.readonly","time"]});
    fs::write(t.path(".metadata"), format!("{header}\n"))?;
    let old = UNIX_EPOCH + Duration::new(1_000_000_000, 123_456_700);
    let set = |name: &str, time| -> Result<()> {
        let file = fs::OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(t.path(name))?;
        Ok(file.set_modified(time)?)
    };
    let time = |name: &str| fs::metadata(t.path(name))?.modified();
    set("Sub/item", old)?;
    set("Sub", old)?;
    t.save()?;
    let saved = "2001-09-09T01:46:40.1234567Z";
    assert_eq!(t.entry("Sub/item")?["time"], saved);
    assert_eq!(t.entry("Sub")?["time"], saved);

    // Another system can be more exact.
    let text = fs::read_to_string(t.path(".metadata"))?;
    let text = text.replace(".1234567Z", ".123456789Z");
    fs::write(t.path(".metadata"), &text)?;
    assert_eq!(t.diff()?, []);
    let new = old + Duration::from_secs(9);
    set("Sub/item", new)?;
    set("Sub", new)?;
    run("attrib", &["+r"], &t.path("Sub/item"))?;
    t.restore()?;
    assert_eq!((time("Sub/item")?, time("Sub")?), (old, old));
    assert_eq!(t.diff()?, []);
    t.save()?;
    assert_eq!(fs::read_to_string(t.path(".metadata"))?, text);
    Ok(())
}

#[test]
fn a_time_leaves_everything_else_as_it_was() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("a");
    fs::write(&path, b"x")?;
    run("attrib", &["+r"], &path)?;
    let before = fs::metadata(&path)?;
    let obj = Object::inspect(&open_directory(dir.path())?, "a".as_ref())?;
    for (seconds, nanoseconds) in [(1_000_000_000, 123_456_700), (-1, 500_000_000)] {
        let time = Time::new((seconds, nanoseconds));
        obj.set_modified(time)?;
        assert_eq!(Time::new(obj.now()?.modified), time);
    }
    let after = fs::metadata(&path)?;
    assert_eq!(after.created()?, before.created()?);
    assert!(after.permissions().readonly());
    let year_1600 = Time::new((-11_644_473_601, 0));
    assert!(obj.set_modified(year_1600).is_err());
    Ok(())
}
