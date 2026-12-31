//! Put the example hooks into the repository around the current folder.
#![forbid(unsafe_code)]
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    process::Command,
};

const HOOKS: [(&str, &str); 4] = [
    (
        "post-checkout",
        include_str!("../examples/hooks/post-checkout"),
    ),
    ("post-merge", include_str!("../examples/hooks/post-merge")),
    (
        "post-rewrite",
        include_str!("../examples/hooks/post-rewrite"),
    ),
    ("pre-commit", include_str!("../examples/hooks/pre-commit")),
];

fn git(what: &[&str]) -> Result<PathBuf, String> {
    let out = Command::new("git")
        .args(["rev-parse", "--path-format=absolute"])
        .args(what)
        .output()
        .map_err(|err| format!("cannot run git: {err}"))?;
    if !out.status.success() {
        let message = String::from_utf8_lossy(&out.stderr);
        let message = message.trim_end();
        return Err(message.strip_prefix("fatal: ").unwrap_or(message).into());
    }
    let mut path = out.stdout;
    while path.pop_if(|b| matches!(b, b'\r' | b'\n')).is_some() {}
    // On Unix, a folder name can be any bytes.
    #[cfg(unix)]
    return Ok(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(path).into());
    #[cfg(not(unix))]
    String::from_utf8(path)
        .map(Into::into)
        .map_err(|err| err.to_string())
}
/// Install all of them or, if one is in the way, none.
pub fn install() -> Result<(), String> {
    let dir = git(&["--git-path", "hooks"])?;
    // Several repositories can share one folder, and not all want these.
    if dir != git(&["--git-common-dir"])?.join("hooks") {
        let dir = dir.display();
        return Err(format!(
            "core.hooksPath puts the hooks in {dir}, copy them there yourself"
        ));
    }
    let failed = |err: io::Error| format!("{}: {err}", dir.display());
    let mut missing = vec![];
    for (name, text) in HOOKS {
        // Git on Windows also runs hooks with its own line ends.
        let text = text.replace("\r\n", "\n");
        let path = dir.join(name);
        // Reading a pipe would wait forever.
        let found = match fs::metadata(&path) {
            Ok(meta) if !meta.is_file() => Ok(vec![]),
            _ => fs::read(&path),
        };
        match found {
            Ok(found) if found == text.as_bytes() => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => missing.push((name, text)),
            Err(err) => return Err(failed(err)),
            Ok(_) => {
                return Err(format!(
                    "{}: another hook, or one of another version, is already there",
                    path.display()
                ));
            }
        }
    }
    fs::create_dir_all(&dir).map_err(failed)?;
    let mut made = vec![];
    let result = missing.iter().try_for_each(|(name, text)| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o777);
        let path = dir.join(name);
        let mut file = options.open(&path)?;
        made.push(path);
        file.write_all(text.as_bytes())
    });
    // Git ignores a hook that nobody may run, such as one copied from an archive.
    #[cfg(unix)]
    let result = result.and_then(|()| {
        HOOKS.iter().try_for_each(|(name, _)| {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.join(name);
            let meta = fs::symlink_metadata(&path)?;
            let mode = meta.permissions().mode();
            // What a link leads to belongs to somebody else.
            if meta.is_file() && mode & 0o111 == 0 {
                let mode = fs::Permissions::from_mode(mode | (mode & 0o444) >> 2);
                fs::set_permissions(path, mode)?;
            }
            Ok(())
        })
    });
    if result.is_err() {
        for path in made {
            let _ = fs::remove_file(path);
        }
    }
    result.map_err(failed)
}
