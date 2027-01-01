use super::*;
use std::{fs, io::Write};
/// Which file it is, its mode and how many names it has.
fn stat(p: &Path) -> Result<(Id, u32, u64)> {
    let (found, seen) = observe(&File::open(p)?)?;
    Ok((found.node, seen.mode & 0o7777, seen.links))
}
#[cfg(unix)]
fn chmod(p: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}
#[test]
fn external_edit_blocks_publish_and_replay_stays_pinned() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("snapshot");
    fs::write(&p, b"old")?;
    let dest = Destination::open(&p, Usage::Replace)?;
    fs::write(&p, b"new")?;
    let mut intended = tempfile::tempfile()?;
    intended.write_all(b"replacement")?;
    assert!(dest.publish(&intended, false).is_err());
    assert_eq!(fs::read(&p)?, b"new");
    let mut pinned = dest.original.unwrap();
    pinned.rewind()?;
    let mut data = vec![];
    pinned.read_to_end(&mut data)?;
    assert_eq!(data, b"old");
    Ok(())
}
#[test]
fn only_a_regular_file_with_one_link_is_accepted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("snapshot");
    fs::create_dir(&p)?;
    assert!(Destination::open(&p, Usage::Read).is_err());
    fs::remove_dir(&p)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("elsewhere", &p)?;
        assert!(Destination::open(&p, Usage::Read).is_err());
        fs::remove_file(&p)?;
        // A blocking open of a FIFO without a writer would hang here.
        let made = std::process::Command::new("mkfifo").arg(&p).status()?;
        assert!(made.success());
        assert!(Destination::open(&p, Usage::Read).is_err());
        fs::remove_file(&p)?;
    }
    fs::write(&p, b"old")?;
    fs::hard_link(&p, dir.path().join("other"))?;
    assert!(Destination::open(&p, Usage::Read).is_ok());
    assert!(Destination::open(&p, Usage::Replace).is_err());
    Ok(())
}
#[test]
fn absence_must_still_hold_at_publication() -> Result<()> {
    let d = tempfile::tempdir()?;
    let p = d.path().join("snapshot");
    let dest = Destination::open(&p, Usage::Replace)?;
    fs::write(&p, b"external")?;
    assert!(dest.publish(&tempfile::tempfile()?, false).is_err());
    assert_eq!(fs::read(&p)?, b"external");
    Ok(())
}

#[test]
fn publication_recovery_matrix() -> Result<()> {
    for stage in ["before", "after", "sync", "foreign"] {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("snapshot");
        fs::write(&p, b"original")?;
        let dest = Destination::open(&p, Usage::Replace)?;
        let mut bytes = tempfile::tempfile()?;
        bytes.write_all(b"updated")?;
        let mut synced = false;
        let outcome = dest.publish_with(
            &bytes,
            false,
            |from, to| {
                let from = dir.path().join(from);
                let to = dir.path().join(to);
                if stage == "foreign" {
                    fs::write(to, b"updated")?
                } else if stage != "before" {
                    fs::rename(from, to)?
                }
                if stage == "sync" {
                    Ok(())
                } else {
                    Err(io::Error::other("injected rename error"))
                }
            },
            |parent| {
                synced = true;
                if stage == "sync" {
                    Err(io::Error::other("injected sync error"))
                } else {
                    native::sync_directory(parent)
                }
            },
        );
        assert_eq!(synced, matches!(stage, "after" | "sync"));
        assert_eq!(
            fs::read(&p)?,
            if stage == "before" {
                &b"original"[..]
            } else {
                &b"updated"[..]
            }
        );
        if stage == "after" {
            assert_eq!(outcome?, Publication::Published)
        } else {
            let expected = match stage {
                "before" => "destination unchanged",
                "foreign" => "publication uncertain",
                _ => "durability uncertain",
            };
            assert!(outcome.unwrap_err().to_string().contains(expected))
        }
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    }
    Ok(())
}
#[test]
fn private_publication_tightens_identical_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("snapshot");
    fs::write(&p, b"same")?;
    #[cfg(unix)]
    chmod(&p, 0o644)?;
    let old = stat(&p)?.0;
    let mut data = tempfile::tempfile()?;
    data.write_all(b"same")?;
    let dest = Destination::open(&p, Usage::Replace)?;
    assert_eq!(dest.publish(&data, true)?, Publication::Published);
    assert_eq!(stat(&p)?.1, 0o600);
    assert!(OwnAcl::read(&File::open(&p)?)?.is_none());
    assert_ne!(old, stat(&p)?.0);
    drop(dest);
    let dest = Destination::open(&p, Usage::Replace)?;
    assert_eq!(dest.publish(&data, true)?, Publication::Unchanged);
    Ok(())
}
#[test]
fn replaced_lock_blocks_publication() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("snapshot");
    let dest = Destination::open(&p, Usage::Replace)?;
    let lock = dir.path().join("snapshot.lock");
    fs::rename(&lock, dir.path().join("moved"))?;
    fs::write(&lock, b"unrelated")?;
    assert!(dest.publish(&tempfile::tempfile()?, false).is_err());
    assert!(!p.exists());
    Ok(())
}
#[test]
fn cleanup_preserves_replacement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let handle = crate::native::open_directory(dir.path())?;
    let candidate = Candidate::new(&handle)?;
    let path = dir.path().join(&candidate.name);
    fs::rename(&path, dir.path().join("moved"))?;
    fs::write(&path, b"unrelated")?;
    drop(candidate);
    assert_eq!(fs::read(path)?, b"unrelated");
    Ok(())
}

#[test]
fn changes_to_identity_mode_or_bytes_block_publication() -> Result<()> {
    for edit in ["identity", "mode", "contents", "link"] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("snapshot");
        fs::write(&path, b"old")?;
        #[cfg(unix)]
        chmod(&path, 0o600)?;
        let original = fs::metadata(&path)?;
        let dest = Destination::open(&path, Usage::Replace)?;
        let other = dir.path().join("other");
        match edit {
            "identity" => {
                fs::write(&other, b"old")?;
                fs::rename(&other, &path)?;
            }
            #[cfg(unix)]
            "mode" => chmod(&path, 0o640)?,
            #[cfg(windows)]
            "mode" => fs::set_permissions(&path, {
                let mut p = original.permissions();
                p.set_readonly(true);
                p
            })?,
            "contents" => {
                fs::write(&path, b"new")?;
                File::options()
                    .write(true)
                    .open(&path)?
                    .set_modified(original.modified()?)?;
            }
            _ => fs::hard_link(&path, &other)?,
        }
        let prior = stat(&path)?;
        let mut replacement = tempfile::tempfile()?;
        replacement.write_all(b"replacement")?;
        assert!(dest.publish(&replacement, false).is_err(), "{edit}");
        assert_eq!(stat(&path)?, prior);
        assert_eq!(
            fs::read(&path)?,
            if edit == "contents" { b"new" } else { b"old" }
        );
    }
    Ok(())
}

#[test]
fn denied_replacement_reports_the_cause_and_keeps_the_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("snapshot");
    fs::write(&path, b"original")?;
    let dest = Destination::open(&path, Usage::Replace)?;
    let mut data = tempfile::tempfile()?;
    data.write_all(b"replacement")?;
    let result = dest.publish_with(
        &data,
        false,
        |_, _| Err(io::ErrorKind::PermissionDenied.into()),
        |_| panic!("sync after failed rename"),
    );
    let message = result.unwrap_err().to_string();
    assert_eq!(message, "destination unchanged: permission denied");
    assert_eq!(fs::read(path)?, b"original");
    Ok(())
}
#[test]
fn an_unknown_umask_gives_a_private_snapshot_and_a_message() -> Result<()> {
    use std::sync::{Arc, Mutex};
    let heard = Arc::new(Mutex::new(vec![]));
    let listener = heard.clone();
    let _listening = crate::report::listen(Arc::new(move |m| listener.lock().unwrap().push(m)));
    assert_eq!(mask_or_private(Ok(0o022), "name".as_ref()), 0o022);
    assert!(heard.lock().unwrap().is_empty());
    let mask = mask_or_private(Err("no answer".into()), "name".as_ref());
    let text = heard.lock().unwrap()[0].to_string();
    assert!(text.starts_with("name: only you can read it"), "{text}");
    let home = tempfile::tempdir()?;
    let dir = native::open_directory(home.path())?;
    assert_eq!(ordinary_mode(&dir, 0o600, mask)?, 0o600);
    Ok(())
}
#[cfg(unix)]
#[test]
fn a_shell_knows_the_umask_too() -> Result<()> {
    assert_eq!(native::umask_of_shell()?, native::probe_umask()?);
    Ok(())
}
