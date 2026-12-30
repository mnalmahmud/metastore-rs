//! A disposable working tree for tests that run the program.
#![allow(dead_code)]
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
};
use tempfile::TempDir;

pub const EXE: &str = env!("CARGO_BIN_EXE_metastore");
/// Settings for a snapshot of the files in Git, and for one that saves all that
/// a line can say.
pub const GIT: &str = r#","git":true"#;
pub const ALL: &str = r#","fields":["perms","owner","group","xattrs.user","xattrs.trusted","caps","project","flags.nodump"]"#;
/// An account that no system has, with a number that every system uses.
pub const ABSENT: &str = r#"["metastore-absent-account",0]"#;
/// A working tree with one file, `item`, that only its owner can use.
pub struct Tree(pub TempDir);
impl Tree {
    pub fn new() -> Self {
        let t = Self(tempfile::tempdir().unwrap());
        t.file("item", 0o600);
        t
    }
    pub fn git() -> Self {
        let t = Self::new();
        t.tool("git", &["init", "-q"]);
        t.tool("git", &["add", "item"]);
        t
    }
    pub fn commit(&self, message: &str) {
        let identity = ["-c", "user.name=Test", "-c", "user.email=test@example.org"];
        let args = [&identity[..], &["commit", "-qm", message]].concat();
        self.tool("git", &args);
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    pub fn file(&self, name: &str, mode: u32) {
        fs::write(self.path(name), "data").unwrap();
        // Btrfs may add the nocompress flag when it writes the data to disk.
        let file = fs::File::open(self.path(name)).unwrap();
        file.sync_all().unwrap();
        self.chmod(name, mode);
    }
    pub fn chmod(&self, name: &str, mode: u32) {
        fs::set_permissions(self.path(name), fs::Permissions::from_mode(mode)).unwrap();
    }
    pub fn mode(&self, name: &str) -> u32 {
        self.path(name).metadata().unwrap().mode() & 0o7777
    }
    pub fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(self.0.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CEILING_DIRECTORIES", self.0.path().parent().unwrap());
        c
    }
    pub fn run(&self, code: i32, args: &[&str]) -> Output {
        let out = self.command(EXE).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?} {}", stderr(&out));
        out
    }
    pub fn tool(&self, name: &str, args: &[&str]) {
        let out = self.command(name).args(args).output().unwrap();
        assert!(out.status.success(), "{name} {args:?} {}", stderr(&out));
    }
    #[cfg(target_os = "linux")]
    pub fn set(&self, name: &str, key: &str, value: &[u8]) {
        rustix::fs::setxattr(self.path(name), key, value, rustix::fs::XattrFlags::empty()).unwrap();
    }
    #[cfg(target_os = "linux")]
    pub fn get(&self, name: &str, key: &str) -> Option<Vec<u8>> {
        let mut value = vec![0; 256];
        let n = rustix::fs::getxattr(self.path(name), key, &mut value[..]).ok()?;
        value.truncate(n);
        Some(value)
    }
    /// Write a snapshot with these settings and lines.
    pub fn record(&self, settings: &str, rows: &[&str]) {
        let header = format!("{{\"metastore\":1{settings}}}\n");
        fs::write(self.path(".metadata"), header + &rows.join("\n") + "\n").unwrap();
    }
    pub fn snapshot(&self) -> String {
        fs::read_to_string(self.path(".metadata")).unwrap()
    }
    pub fn entry(&self, name: &str) -> serde_json::Value {
        self.snapshot()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|v| v["path"] == name)
            .unwrap()
    }
}
pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}
/// Refusals need an ordinary user and a mapped, foreign root account.
pub fn can_be_refused(t: &Tree) -> bool {
    t.file("probe", 0o600);
    let refused = |uid, gid| {
        std::os::unix::fs::chown(t.path("probe"), uid, gid)
            .is_err_and(|e| e.raw_os_error() == Some(libc::EPERM))
    };
    refused(Some(0), None) && refused(None, Some(0))
}
