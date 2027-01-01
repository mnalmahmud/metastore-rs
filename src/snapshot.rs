//! The JSON Lines snapshot: one header, then one entry per path.
#![forbid(unsafe_code)]
use crate::{
    Result,
    aliases::Aliases,
    bytes::{Name, RawBytes, os_str},
    entry::{Entry, Kind},
    fields::Fields,
    line::Line,
    relpath::misread,
    wire::{empty, filled},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use std::{
    io::{BufRead, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

pub use crate::entries::Entries;
pub fn encode(b: &[u8]) -> String {
    RawBytes::from(b).encode()
}
pub fn display(p: &Path) -> String {
    encode(p.as_os_str().as_encoded_bytes())
}
pub fn covers(root: &Path, p: &Path) -> bool {
    root == Path::new(".") || p.starts_with(root)
}
pub fn in_scope(roots: &[PathBuf], p: &Path) -> bool {
    if let [root] = roots {
        return covers(root, p);
    }
    p.ancestors().any(|q| {
        roots
            .binary_search_by(|r| r.as_os_str().cmp(q.as_os_str()))
            .is_ok()
    })
}
/// The same for a path that this system misreads, so only its bytes count.
pub fn below(roots: &[PathBuf], p: &[u8]) -> bool {
    roots.iter().any(|root| {
        let rest = p.strip_prefix(root.as_os_str().as_encoded_bytes());
        root == Path::new(".") || rest.is_some_and(|rest| matches!(rest, [] | [b'/', ..]))
    })
}
/// The first line.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Header {
    metastore: u64,
    #[serde(default, skip_serializing_if = "empty")]
    pub git: bool,
    /// What is saved. The first save fills it in, and until then a line only says
    /// what it has.
    #[serde(default, skip_serializing_if = "empty")]
    pub fields: Fields,
    #[serde(default = "everything", with = "roots", skip_serializing_if = "all")]
    pub paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<Name>,
    /// Leave out what other filesystems hold below the paths.
    #[serde(default, skip_serializing_if = "empty")]
    pub skip_mounts: bool,
    /// Who is who on other systems.
    #[serde(default, deserialize_with = "filled", skip_serializing_if = "empty")]
    pub aliases: Aliases,
}
crate::wire::strict!(Header, write);
const VERSION: u64 = 1;
fn everything() -> Vec<PathBuf> {
    vec![".".into()]
}
fn all(paths: &[PathBuf]) -> bool {
    paths == everything()
}
mod roots {
    use super::*;
    pub fn serialize<S: Serializer>(
        paths: &[PathBuf],
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        s.collect_seq(paths.iter().map(|p| display(p)))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Vec<PathBuf>, D::Error> {
        let raw = Vec::<RawBytes>::deserialize(d)?;
        // Windows would take a `\` in a name for a folder.
        let path = |raw: &RawBytes| {
            let text = os_str(raw.as_bytes()).ok()?;
            let split = cfg!(windows) && raw.as_bytes().contains(&b'\\');
            (!split).then(|| text.into())
        };
        let paths: Option<Vec<PathBuf>> = raw.iter().map(path).collect();
        let wrong = || D::Error::custom("paths needs names that work here");
        let mut paths = paths.filter(|p| !p.is_empty()).ok_or_else(wrong)?;
        paths = crate::relpath::command_roots(&paths).map_err(D::Error::custom)?;
        if paths
            .iter()
            .any(|p| misread(p.as_os_str().as_encoded_bytes()))
        {
            return Err(wrong());
        }
        Ok(paths)
    }
}
impl Header {
    pub fn new(git: bool) -> Self {
        Self {
            metastore: VERSION,
            git,
            fields: Fields::default(),
            paths: everything(),
            ignore: vec![],
            skip_mounts: false,
            aliases: Aliases::default(),
        }
    }
    /// What to save. Until the first save, all that is possible.
    pub fn fields(&self) -> Fields {
        if self.fields.is_empty() {
            Fields::wanted(self.git)
        } else {
            self.fields
        }
    }
    pub fn read(line: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct Version {
            metastore: u64,
        }
        // A list such as [2] would count as a version too.
        let object = line.trim_ascii_start().starts_with(b"{");
        let Some(Version { metastore }) = serde_json::from_slice(line).ok().filter(|_| object)
        else {
            return Err(FOREIGN.into());
        };
        if metastore != VERSION {
            let message = format!("format {metastore} needs a newer version of this program");
            return Err(message.into());
        }
        let header: Self = serde_json::from_slice(line)?;
        let whole = Fields::new(&[Fields::FLAGS, Fields::WINDOWS_PERMS]);
        if let Some(name) = header.fields.and(whole).names().next() {
            let what = if name == "flags" {
                "name each flag in fields, such as flags.immutable"
            } else {
                "windows_perms is part of perms and not a field"
            };
            return Err(what.into());
        }
        Ok(header)
    }
}
const FOREIGN: &str = "not a snapshot, choose another file with -f";

const MAX_LINE: usize = 64 << 20;
/// Read the next line. Return whether there was one.
fn next_line(input: &mut impl BufRead, line: &mut Vec<u8>) -> Result<bool> {
    line.clear();
    if input.take(MAX_LINE as u64 + 2).read_until(10, line)? == 0 {
        return Ok(false);
    }
    if line.last() == Some(&10) {
        line.pop();
        if line.last() == Some(&13) {
            line.pop();
        }
    }
    if line.len() > MAX_LINE {
        return Err("record too long".into());
    }
    if line.contains(&13) {
        return Err("bare carriage return".into());
    }
    let conflict = [b"<<<<<<<", b"|||||||", b"=======", b">>>>>>>"];
    if conflict.iter().any(|mark| line.starts_with(*mark)) {
        return Err("a merge conflict, choose the lines to keep".into());
    }
    Ok(true)
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidRecord {
    #[error("line {0}: {1}")]
    Line(u64, String),
    #[error("{0}: {1}")]
    Path(String, &'static str),
}

/// Read and check a whole snapshot.
pub fn parse(mut input: impl BufRead) -> Result<(Header, Entries)> {
    let mut line = Vec::new();
    let mut number = 1u64;
    let mut read = || -> Result<(Header, Entries)> {
        if !next_line(&mut input, &mut line)? {
            return Err("empty snapshot".into());
        }
        let header = Header::read(&line)?;
        let excludes = crate::selection::patterns(&header.ignore);
        let mut entries = Entries::new();
        loop {
            crate::signals::Interrupts::check()?;
            number += 1;
            if !next_line(&mut input, &mut line)? {
                return Ok((header, entries));
            }
            let row: Line = serde_json::from_slice(&line)?;
            let e = row.entry(header.fields)?;
            let (p, raw) = (e.path.path(), e.path.bytes());
            // Patterns cannot be used on a misread name, and it is only kept.
            if misread(raw) {
                if below(&header.paths, raw) {
                    entries.keep_misread(e);
                } else {
                    entries.left_out += 1;
                }
                continue;
            }
            // Somebody can change the first line without removing the others.
            if !in_scope(&header.paths, p)
                || crate::selection::ignored(&excludes, p, e.kind == Kind::Dir)
            {
                entries.left_out += 1;
                continue;
            }
            if entries.contains_key(p) {
                return Err(format!("{} has a line already", display(p)).into());
            }
            entries.insert(p.to_owned(), &e)?;
        }
    };
    let result = read();
    let (header, entries) = result.map_err(|err| {
        let json = err.downcast_ref::<serde_json::Error>();
        if err.is::<std::io::Error>() || json.is_some_and(serde_json::Error::is_io) {
            return err;
        }
        // Serde counts lines from the start of this one.
        let text = err.to_string();
        let mut reason = match (json, text.rsplit_once(" at line 1 ")) {
            (Some(json), Some((reason, _))) if json.is_data() => reason.into(),
            (Some(_), Some((reason, column))) => format!("{reason} at {column}"),
            _ => text,
        };
        if reason.contains("unknown field `") || reason.contains("unknown word \"") {
            reason.push_str(". Or a newer version of this program wrote it");
        }
        Box::new(InvalidRecord::Line(number, reason))
    })?;
    if let Some(p) = entries.misplaced() {
        return Err(InvalidRecord::Path(display(p), NO_DIR).into());
    }
    let misread = sorted_misread(&entries);
    if let Some(e) = misread.iter().find(|e| !entries.fits(e)) {
        let text = "is in something that is not a dir";
        return Err(InvalidRecord::Path(encode(e.path.bytes()), text).into());
    }
    for pair in misread.windows(2) {
        let (p, q) = (pair[0].path.bytes(), pair[1].path.bytes());
        let wrong = match q.strip_prefix(p) {
            Some([]) => "has two lines",
            Some([b'/', ..]) if pair[0].kind != Kind::Dir => NO_DIR,
            _ => continue,
        };
        return Err(InvalidRecord::Path(encode(p), wrong).into());
    }
    Ok((header, entries))
}
const NO_DIR: &str = "has files in it but is not a dir";
// Charge escaped JSON bytes as they are emitted. The newline is outside
// the record limit. The new snapshot stays private until all of it was read
// back.
struct RecordSink<W> {
    output: W,
    remaining: usize,
}
impl<W: Write> Write for RecordSink<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "record too long",
            ));
        }
        let n = self.output.write(bytes)?;
        self.remaining -= n;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}
fn emit(mut sink: impl Write, record: &impl Serialize) -> Result<()> {
    serde_json::to_writer(
        RecordSink {
            output: &mut sink,
            remaining: MAX_LINE,
        },
        record,
    )?;
    sink.write_all(b"\n")?;
    Ok(())
}
/// How the index orders paths, for those that it cannot hold.
pub fn order(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let top = |raw: &[u8]| raw != b".";
    let parts = a.split(|c| *c == b'/').cmp(b.split(|c| *c == b'/'));
    top(a).cmp(&top(b)).then(parts)
}
fn sorted_misread(entries: &Entries) -> Vec<&Entry> {
    let mut misread = Vec::from_iter(entries.misread());
    misread.sort_by(|a, b| order(a.path.bytes(), b.path.bytes()));
    misread
}
/// `save` keeps only its fields. All others show whatever a line has.
pub fn write(h: &Header, keep: Fields, entries: &Entries, sink: impl Write) -> Result<()> {
    let mut sink = BufWriter::new(sink);
    emit(&mut sink, h)?;
    let mut line = |mut entry: Entry| {
        keep.trim(&mut entry);
        emit(&mut sink, &Line::new(entry, h.fields))
    };
    // A folder comes right before everything in it, as in the index.
    let mut misread = sorted_misread(entries).into_iter().peekable();
    for p in entries.keys() {
        let raw = p.as_os_str().as_encoded_bytes();
        while let Some(e) = misread.next_if(|e| order(e.path.bytes(), raw).is_lt()) {
            line(e.clone())?;
        }
        line(entries.load(p)?)?;
    }
    misread.try_for_each(|e| line(e.clone()))?;
    sink.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn writer_counts_escapes() {
        for (remaining, fits) in [(3, false), (4, true)] {
            let mut output = vec![];
            let sink = RecordSink {
                output: &mut output,
                remaining,
            };
            assert_eq!(serde_json::to_writer(sink, "\n").is_ok(), fits);
        }
    }
    #[test]
    fn any_order_is_read_and_one_is_written() -> Result<()> {
        let data = br#"{"aliases":{"users":[["www","http"]]},"skip_mounts":true,"ignore":[],"paths":["x","a/b","a","./y"],"git":false,"fields":["caps","perms","xattrs.user"],"metastore":1}
{"xattrs":{"user.z":"two","user.%FF":"one"},"caps":{"effective":false,"permitted":[]},"perms":["rw-r--r--"],"type":"file","path":"x"}
{"path":"a/b","type":"file","perms":"rw-------"}
{"path":"a-b","type":"dir","perms":"rwxr-xr-x"}
{"path":"a","type":"dir","perms":"rwxr-xr-x"}
"#;
        let data = String::from_utf8(data.to_vec())?.replace("a-b", "y");
        let (head, entries) = parse(data.as_bytes())?;
        let mut out = Vec::new();
        write(&head, Fields::ALL, &entries, &mut out)?;
        let expected = r#"{"metastore":1,"fields":["perms","xattrs.user","caps"],"paths":["a","x","y"],"skip_mounts":true,"aliases":{"users":[["www","http"]]}}
{"path":"a","type":"dir","perms":"rwxr-xr-x"}
{"path":"a/b","type":"file","perms":"rw-------"}
{"path":"x","type":"file","perms":"rw-r--r--","xattrs":{"user.z":"two","user.%FF":"one"},"caps":{}}
{"path":"y","type":"dir","perms":"rwxr-xr-x"}
"#;
        assert_eq!(String::from_utf8(out.clone())?, expected);
        let (_, again) = parse(&out[..])?;
        for p in entries.keys() {
            assert_eq!(again.load(p)?, entries.load(p)?);
        }
        Ok(())
    }
    #[test]
    fn a_folder_is_followed_by_what_is_in_it() -> Result<()> {
        let mut entries = Entries::new();
        for path in ["a-b", "a/b", "!", "a", "a!/b", "."] {
            let kind = if path == "a" || path == "." {
                Kind::Dir
            } else {
                Kind::File
            };
            entries.insert(path.into(), &Entry::new(path.as_ref(), kind)?)?;
        }
        let mut out = Vec::new();
        write(&Header::new(false), Fields::ALL, &entries, &mut out)?;
        let text = String::from_utf8(out)?;
        let paths = text
            .lines()
            .skip(1)
            .map(|line| line.split('"').nth(3).unwrap());
        assert_eq!(Vec::from_iter(paths), [".", "!", "a", "a/b", "a!/b", "a-b"]);
        Ok(())
    }
    #[test]
    fn only_whole_names_count_below_a_root() {
        let roots = ["a", "b/c"].map(PathBuf::from);
        for (path, inside) in [
            (&b"a"[..], true),
            (b"a/x:\xff", true),
            (b"b/c/d", true),
            (b"a\\x", false),
            (b"b", false),
        ] {
            assert_eq!(below(&roots, path), inside);
            assert!(below(&[".".into()], path));
        }
    }
    #[test]
    fn mistakes_name_their_line() {
        let head = r#"{"metastore":1,"paths":["a","b"],"ignore":["*.o"]}"#;
        let file = |path: &str| format!(r#"{{"path":"{path}","type":"file"}}"#);
        for (lines, message) in [
            (
                vec![file("a/b"), file("a/b")],
                "line 3: a/b has a line already",
            ),
            (
                vec![file("a/b"), file("a")],
                "a: has files in it but is not a dir",
            ),
            (
                vec![file("c"), file("a/x.o"), "{}".into()],
                "line 4: missing field `path`",
            ),
            (
                vec![file("a"), "<<<<<<< HEAD".into()],
                "line 3: a merge conflict, choose the lines to keep",
            ),
            (vec!["{\r}".into()], "line 2: bare carriage return"),
            (
                vec![r#"{"path":"a""type":"file"}"#.into()],
                "line 2: expected `,` or `}` at column 12",
            ),
            (
                vec![r#"{"path":"a"}"#.into()],
                "line 2: missing field `type`",
            ),
        ] {
            let text = format!("{head}\r\n{}\n", lines.join("\n"));
            let err = parse(text.as_bytes()).err().unwrap();
            assert_eq!(err.to_string(), message);
            assert!(err.is::<InvalidRecord>());
        }
        for (head, message) in [
            ("", "empty"),
            (
                "# This file tracks properties of this Flutter project.",
                "-f",
            ),
            ("{}", "-f"),
            (r#"{"metastore":2,"new":true}"#, "newer version"),
            (r#"{"metastore":1,"new":true}"#, "unknown field `new`"),
            (r#"{"metastore":1,"new":true}"#, "a newer version"),
            (r#"{"metastore":1,"fields":["new"]}"#, "a newer version"),
            (r#"{"metastore":1,"fields":["mode"]}"#, "use perms, log"),
            (r#"{"metastore":1,"fields":["flags"]}"#, "flags.immutable"),
            (
                r#"{"metastore":1,"fields":["windows_perms"]}"#,
                "part of perms",
            ),
            (r#"{"metastore":1,"paths":[]}"#, "paths"),
            (r#"{"metastore":1,"paths":["../a"]}"#, "line 1"),
        ] {
            let err = parse(head.as_bytes()).err().unwrap().to_string();
            assert!(err.contains(message), "{head}: {err}");
        }
    }
}
