//! Differences as a person reads them, in the style of `git diff`.
#![forbid(unsafe_code)]
use crate::{Difference, Property, snapshot::display};
use anstyle::{AnsiColor, Style};
use serde_json::Value;
use std::{
    fmt,
    io::{self, Write},
};

const OLD: Style = AnsiColor::Red.on_default();
const NEW: Style = AnsiColor::Green.on_default();
const PATH: Style = Style::new().bold();
/// Where the values start, unless a name is longer.
const NAMES: usize = 11;
/// How much of a value is shown.
const LONGEST: usize = 60;

/// Writes differences the way the program does: the path, then `-` for what was
/// saved and `+` for what is there now.
///
/// Paths that follow each other and have the same changes share them. The text
/// has colours, so write it through something like `anstream` if it is not only
/// for a terminal.
///
/// # Examples
///
/// ```no_run
/// use metastore::{Metastore, Report, Restore};
///
/// let etc = Metastore::new("/etc", |message| eprintln!("{message}"));
/// let mut report = Report::new(std::io::stdout());
/// etc.diff(&[], Restore::default(), |difference| report.add(difference))?;
/// report.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Report<W> {
    /// Show long values in full.
    pub verbose: bool,
    /// Show what restoring does: `-` is what is there now, `+` what it becomes.
    pub reverse: bool,
    out: W,
    /// The path that is being collected. Its differences arrive in a row.
    current: Vec<Difference>,
    /// What changed for the paths written last.
    changes: String,
}
impl<W> fmt::Debug for Report<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Report")
            .field("verbose", &self.verbose)
            .field("reverse", &self.reverse)
            .finish_non_exhaustive()
    }
}
impl<W: Write> Report<W> {
    /// A report that is written while differences are added.
    pub fn new(out: W) -> Self {
        Self {
            verbose: false,
            reverse: false,
            out,
            current: vec![],
            changes: String::new(),
        }
    }
    /// Differences of one path must follow each other, as
    /// [`crate::Metastore::diff`] passes them on.
    ///
    /// # Errors
    ///
    /// Those of the writer.
    pub fn add(&mut self, difference: Difference) -> io::Result<()> {
        if self
            .current
            .first()
            .is_some_and(|d| d.path != difference.path)
        {
            self.path()?;
        }
        self.current.push(difference);
        Ok(())
    }
    /// Write what is left. Call it at the end, or the last differences are missing.
    ///
    /// # Errors
    ///
    /// Those of the writer.
    pub fn finish(mut self) -> io::Result<()> {
        self.path()?;
        self.out.write_all(self.changes.as_bytes())?;
        self.out.flush()
    }
    fn path(&mut self) -> io::Result<()> {
        let rows = std::mem::take(&mut self.current);
        let Some(first) = rows.first() else {
            return Ok(());
        };
        let mut changes = String::new();
        for row in &rows {
            self.change(row, &mut changes);
        }
        if changes != self.changes {
            self.out.write_all(self.changes.as_bytes())?;
            self.changes = changes;
        }
        let is = |v: &Option<Value>, kind: Value| v.as_ref() == Some(&kind);
        let gone = is(&first.saved, "dir".into()) && is(&first.now, Value::Null);
        let new = is(&first.saved, Value::Null) && is(&first.now, "dir".into());
        let end = if first.is_kind() && (gone || new) {
            "/"
        } else {
            ""
        };
        writeln!(self.out, "{PATH}{}{end}{PATH:#}", display(&first.path))
    }
    fn change(&self, row: &Difference, text: &mut String) {
        let mut line = |sign, name: &str, value: &str| {
            let style = if sign == '-' { OLD } else { NEW };
            let line = format!("{sign}{name:NAMES$}  {value}");
            *text += &format!("{style}{}{style:#}\n", line.trim_end());
        };
        let (Some(saved), Some(now)) = (&row.saved, &row.now) else {
            return line('+', row.property.as_str(), "unknown");
        };
        let (old, new) = if self.reverse {
            (now, saved)
        } else {
            (saved, now)
        };
        if row.is_kind() {
            for (sign, kind) in [('-', old), ('+', new)] {
                if let Some(kind) = kind.as_str() {
                    line(sign, kind, "");
                }
            }
            return;
        }
        let name = row.name.as_deref().unwrap_or_default();
        if let (Value::Bool(was), Value::Bool(_)) = (old, new) {
            let sign = if *was { '-' } else { '+' };
            return line(sign, row.property.as_str(), name);
        }
        // Attributes have names of their own, which say what they are.
        let shown = if name.is_empty() {
            row.property.as_str()
        } else {
            name
        };
        let (old, new) = if matches!(
            row.property,
            Property::Perms | Property::Default | Property::WindowsPerms
        ) {
            changed(rules(old), rules(new))
        } else {
            let one = |v: &Value| Vec::from_iter((!v.is_null()).then(|| v.clone()));
            (one(old), one(new))
        };
        let text = |full| {
            let text = |v: &Value| self.value(row.property, v, full);
            (
                Vec::from_iter(old.iter().map(text)),
                Vec::from_iter(new.iter().map(text)),
            )
        };
        // Two values that look the same when shortened are shown in full.
        let (mut before, mut after) = text(self.verbose);
        if before == after {
            (before, after) = text(true);
        }
        for value in before {
            line('-', shown, &value);
        }
        for value in after {
            line('+', shown, &value);
        }
    }
    fn value(&self, property: Property, value: &Value, full: bool) -> String {
        let text = match value {
            // Only here can a value hold anything, so show where it ends.
            Value::String(_) if property == Property::Xattrs => value.to_string(),
            Value::Array(_) => account(value, full),
            Value::Object(_) => rule(value, full),
            _ => word(value),
        };
        match text.char_indices().nth(LONGEST) {
            Some((end, _)) if !full => format!("{}…", &text[..end]),
            _ => text,
        }
    }
}
/// The rules of an access list. Basic permissions alone are the last of them.
fn rules(value: &Value) -> Vec<Value> {
    match value {
        Value::Null => vec![],
        Value::Array(rules) => rules.clone(),
        _ => vec![value.clone()],
    }
}
/// Leave out the rules that stay. If only their order differs, nothing can be
/// left out.
fn changed(old: Vec<Value>, new: Vec<Value>) -> (Vec<Value>, Vec<Value>) {
    // The same rule can be there twice.
    let split = |these: &[Value], mut others: Vec<Value>| {
        these.iter().cloned().partition::<Vec<_>, _>(|rule| {
            let found = others.iter().position(|other| other == rule);
            found.map(|i| others.swap_remove(i)).is_some()
        })
    };
    let (stay, gone) = split(&old, new.clone());
    let (wanted, added) = split(&new, old.clone());
    if stay == wanted {
        (gone, added)
    } else {
        (old, new)
    }
}
fn word(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        _ => value.to_string(),
    }
}
/// A name comes before its number.
fn account(value: &Value, full: bool) -> String {
    match value {
        Value::Array(id) if full && id.len() == 2 => format!("{} ({})", word(&id[0]), id[1]),
        Value::Array(id) => id.first().map_or_default(word),
        _ => word(value),
    }
}
/// One rule or set of capabilities: who, then what, then anything unusual.
fn rule(value: &Value, full: bool) -> String {
    let mut parts = vec![];
    let fields = value.as_object().into_iter().flatten();
    let (who, what): (Vec<_>, Vec<_>) =
        fields.partition(|(key, _)| matches!(key.as_str(), "who" | "user" | "group"));
    for (key, id) in who {
        parts.extend((key != "who").then(|| key.clone()));
        parts.push(account(id, full));
    }
    for (key, value) in what {
        match value {
            // Rights such as rw- explain themselves.
            Value::String(rights) if key == "allow" => parts.push(rights.clone()),
            Value::Bool(true) => parts.push(key.clone()),
            Value::Array(words) => {
                let words: Vec<_> = words.iter().map(word).collect();
                parts.extend([key.clone(), words.join(",")]);
            }
            _ => parts.extend([key.clone(), word(value)]),
        }
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn row(path: &str, property: Property, name: &str, saved: Value, now: Value) -> Difference {
        Difference {
            path: path.into(),
            property,
            name: (!name.is_empty()).then(|| name.into()),
            saved: Some(saved),
            now: Some(now),
        }
    }
    fn shown(rows: Vec<Difference>, set: impl FnOnce(&mut Report<&mut Vec<u8>>)) -> String {
        let mut out = vec![];
        let mut report = Report::new(&mut out);
        set(&mut report);
        for row in rows {
            report.add(row).unwrap();
        }
        report.finish().unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("\u{1b}[").count() % 2, 0, "{text:?}");
        let mut parts = text.split('\u{1b}');
        let first = parts.next().unwrap().to_owned();
        parts.fold(first, |text, part| text + part.split_once('m').unwrap().1)
    }
    #[test]
    fn accounts_in_a_list_show_their_numbers_if_needed() {
        let list = |id| json!([{"user":["bob",id],"allow":"r--"}, "rw-------"]);
        let rows = |now| vec![row("a", Property::Perms, "", list(1000), now)];
        // Both are bob, so only the number says what changed.
        let text = shown(rows(list(1001)), |_| ());
        assert!(text.contains("+perms        user bob (1001) r--"), "{text}");
        let text = shown(rows(json!("rw-------")), |_| ());
        assert!(text.contains("-perms        user bob r--"), "{text}");
        let text = shown(rows(json!("rw-------")), |r| r.verbose = true);
        assert!(text.contains("-perms        user bob (1000) r--"), "{text}");
    }
    #[test]
    fn neighbours_share_equal_changes() {
        let mode = |path, now| row(path, Property::Perms, "", json!("rw-r--r--"), json!(now));
        let rows = [
            mode("a", "rw-rw-r--"),
            mode("b\n", "rw-rw-r--"),
            mode("c", "rw-------"),
            mode("d", "rw-rw-r--"),
        ];
        let expected = "\
a
b%0A
-perms        rw-r--r--
+perms        rw-rw-r--
c
-perms        rw-r--r--
+perms        rw-------
d
-perms        rw-r--r--
+perms        rw-rw-r--
";
        assert_eq!(shown(rows.to_vec(), |_| ()), expected);
        assert_eq!(shown(vec![], |_| ()), "");
        let reversed = "a\n-perms        rw-rw-r--\n+perms        rw-r--r--\n";
        assert_eq!(shown(rows[..1].to_vec(), |r| r.reverse = true), reversed);
    }
    #[test]
    fn only_rules_that_differ_are_shown_unless_they_moved() {
        let list = |users: &str| {
            let rule = |c: char| json!({"user":c.to_string(),"allow":"r--"});
            Value::Array(users.chars().map(rule).collect())
        };
        for (saved, now, expected) in [
            ("a", "aa", &["+a"][..]),
            ("abc", "adc", &["-b", "+d"]),
            ("ba", "ab", &["-b", "-a", "+a", "+b"]),
        ] {
            let rows = vec![row("f", Property::Perms, "", list(saved), list(now))];
            let text = shown(rows, |_| ());
            let line = |s: &&str| format!("{}perms        user {} r--", &s[..1], &s[1..]);
            let expected: Vec<_> = expected.iter().map(line).collect();
            assert_eq!(text.lines().skip(1).collect::<Vec<_>>(), expected);
        }
    }
    #[test]
    fn every_kind_of_change_is_readable() {
        let user = |name, allow| json!({"user":[name, 5],"allow":allow});
        let rows = vec![
            row("a", Property::Owner, "", json!(7), json!(["bob", 5])),
            // The same name can stand for two numbers.
            row("a", Property::Group, "", json!(["x", 6]), json!(["x", 5])),
            row(
                "a",
                Property::Perms,
                "",
                json!([
                    {"who":"owner","deny":["read","exec"],"inherit":["file"],"inherited":true},
                    user("eve", "rw-"),
                    "rw-r-----"
                ]),
                json!([user("bob", "r--"), "rw-r-----"]),
            ),
            row(
                "a",
                Property::Default,
                "",
                json!([user("bob", "r--"), {"limit":"r--"}, "rwxr-xr-x"]),
                json!("rwxr-xr-x"),
            ),
            row(
                "a",
                Property::Xattrs,
                "user.x",
                json!("é".repeat(99)),
                json!(null),
            ),
            row("a", Property::Xattrs, "user.y", json!(null), json!("1")),
            row("a", Property::Flags, "nodump", json!(false), json!(true)),
            row("a", Property::Flags, "append", json!(true), json!(false)),
            row(
                "a",
                Property::Caps,
                "",
                json!({"permitted":["kill"]}),
                json!(null),
            ),
            row(
                "a",
                Property::Time,
                "",
                json!("1970-01-01T00:00:00.5Z"),
                json!("2000-02-29T00:00:00Z"),
            ),
            row("b", Property::Missing, "", json!("dir"), json!(null)),
            row("c", Property::Missing, "", json!("file"), json!(null)),
            row("d", Property::Type, "", json!("dir"), json!("file")),
            row("e", Property::Unrecorded, "", json!(null), json!("dir")),
            Difference {
                saved: None,
                now: None,
                ..row("f", Property::Perms, "", json!(null), json!(null))
            },
        ];
        let long = "é".repeat(59);
        let expected = format!(
            r#"a
-owner        7
+owner        bob
-group        x (6)
+group        x (5)
-perms        owner deny read,exec inherit file inherited
-perms        user eve rw-
+perms        user bob r--
-default      user bob r--
-default      limit r--
-user.x       "{long}…
+user.y       "1"
+flags        nodump
-flags        append
-caps         permitted kill
-time         1970-01-01T00:00:00.5Z
+time         2000-02-29T00:00:00Z
b/
-dir
c
-file
d
-dir
+file
e/
+dir
f
+perms        unknown
"#
        );
        assert_eq!(shown(rows.clone(), |_| ()), expected);
        let full = format!("-user.x       \"{}\"\n", "é".repeat(99));
        assert!(shown(rows, |r| r.verbose = true).contains(&full));
    }
}
