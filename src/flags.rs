//! Change only the recorded flags and keep all others. Flags that protect a
//! file are taken away while something else about it changes.
#![forbid(unsafe_code)]
use crate::{
    Result,
    effect::Effect,
    entry::Flags,
    flag_bits::{self as bits, APPEND, FLAGS, IMMUTABLE},
    native::Object,
    report::{Level, ROOT, Unsupported, denied, notice, unsupported},
};
pub use bits::{PROJECT_INHERIT, projects};
use std::{fs::File, io};

const PROTECTION: u32 = IMMUTABLE | APPEND;
pub fn supported(name: &str, dir: bool) -> bool {
    FLAGS
        .iter()
        .any(|(key, _, directory)| name == *key && (!directory || dir))
}
pub fn capture(obj: &Object) -> Result<Flags> {
    let mut out = Flags::default();
    if let Some((live, fits)) = bits::observe(obj)? {
        for &(name, bit, directory) in FLAGS {
            if (!directory || obj.meta.is_dir()) && fits(name) {
                out.insert(name, live & bit != 0);
            }
        }
    }
    Ok(out)
}
#[derive(Clone, Copy, Debug)]
pub struct Changes {
    managed: u32,
    enabled: u32,
}
impl Changes {
    pub fn read(value: Flags, dir: bool) -> Result<Self> {
        let (mut managed, mut enabled) = (0, 0);
        for (key, on) in value.iter() {
            let (_, bit, _) = FLAGS
                .iter()
                .find(|(name, _, directory)| key == *name && (!directory || dir))
                .ok_or_else(|| format!("unsupported flag {key}"))?;
            managed |= bit;
            if on {
                enabled |= bit;
            }
        }
        Ok(Self { managed, enabled })
    }
    /// What a directory needs before something is created in it.
    pub fn inheritance(self) -> Option<Self> {
        let managed = self.managed & (bits::LAYOUT | PROTECTION & !self.enabled);
        (managed != 0).then_some(Self {
            managed,
            enabled: self.enabled & managed,
        })
    }
    // Name each flag this filesystem lacks, unless it is meant to be clear.
    fn apply(self, before: u32, fits: impl Fn(&str) -> bool) -> (u32, Vec<&'static str>) {
        let mut result = self;
        let mut missing = vec![];
        for &(name, bit, _) in FLAGS {
            if self.managed & bit != 0 && !fits(name) {
                if self.enabled & bit != 0 {
                    missing.push(name);
                }
                result.managed &= !bit;
                result.enabled &= !bit;
            }
        }
        ((before & !result.managed) | result.enabled, missing)
    }
}
/// One change for every flag that can be set together, then an error for
/// each part that cannot be.
pub fn plan(obj: &Object, changes: Changes) -> Result<Vec<Result<Vec<Effect>>>> {
    let Some((before, fits)) = bits::observe(obj)? else {
        // Without flag support every flag is already clear.
        return if changes.enabled == 0 {
            Ok(vec![])
        } else {
            Err(Unsupported("file flags".into()).into())
        };
    };
    const INHERIT: &str = "project_inherit";
    let projects =
        changed(0, changes.enabled).all(|(name, _)| name != INHERIT) || projects(obj.view()?)?;
    let (wanted, missing) =
        changes.apply(before, |name| fits(name) && (name != INHERIT || projects));
    let (after, impossible) = bits::possible(obj, before, wanted)?;
    let mut out = vec![Ok(Vec::from_iter(
        (after != before).then_some(Effect::Flags(before, after)),
    ))];
    out.extend(
        missing
            .into_iter()
            .map(|name| Err(Unsupported(format!("flag {name}")).into())),
    );
    out.extend(impossible.into_iter().map(|reason| Err(reason.into())));
    Ok(out)
}
/// Each flag that differs and whether it ends up set.
pub fn changed(before: u32, after: u32) -> impl Iterator<Item = (&'static str, bool)> {
    let differs = move |(_, bit, _): &&(_, u32, _)| (before ^ after) & bit != 0;
    let set = move |&(name, bit, _)| (name, after & bit != 0);
    FLAGS.iter().filter(differs).map(set)
}
pub fn names(set: u32) -> String {
    let names: Vec<_> = changed(0, set).map(|(name, _)| name).collect();
    names.join(", ")
}

/// Write all flags at once. If that is refused, write them one by one so
/// that a flag needing root does not hold back the others.
pub fn set(f: &File, before: u32, after: u32) -> Result<()> {
    unchanged(f, before)?;
    write(f, before, after)
}
fn unchanged(f: &File, before: u32) -> Result<()> {
    if bits::read(f)? != Some(before) {
        return Err("file flags changed".into());
    }
    Ok(())
}
fn write(f: &File, before: u32, after: u32) -> Result<()> {
    // `casefold` needs an empty folder.
    let full = |err: &io::Error| err.kind() == io::ErrorKind::DirectoryNotEmpty;
    let mut now = after;
    let (mut refused, mut missing, mut late) = (0, 0, 0);
    match bits::write(f, after) {
        Ok(()) => (),
        Err(err) if denied(&err) || unsupported(&err) || full(&err) => {
            now = before;
            let (clear, enable) = (before & !after, after & !before);
            // Protection goes first when cleared and last when set.
            for group in [
                clear & PROTECTION,
                clear & !PROTECTION,
                enable & !PROTECTION,
                enable & PROTECTION,
            ] {
                for bit in (0..u32::BITS)
                    .map(|n| 1 << n)
                    .filter(|bit| group & bit != 0)
                {
                    crate::signals::Interrupts::check()?;
                    match bits::write(f, now ^ bit) {
                        Ok(()) => now ^= bit,
                        Err(err) if denied(&err) => refused |= bit,
                        Err(err) if unsupported(&err) => missing |= bit,
                        Err(err) if full(&err) => late |= bit,
                        Err(err) => return Err(err.into()),
                    }
                }
            }
        }
        Err(err) => return Err(err.into()),
    }
    if bits::read(f)? != Some(now) {
        return Err("file flag verification failed".into());
    }
    if refused | late != 0 {
        let because = |set, why| (set != 0).then(|| format!("{} not changed, {why}", names(set)));
        let needs = format!("needs {ROOT}");
        let reasons = [
            because(refused, &*needs),
            because(late, "the folder is not empty"),
        ];
        let mut text = Vec::from_iter(reasons.into_iter().flatten()).join(", and ");
        if missing != 0 {
            text += &format!(", and {} not supported here", names(missing));
        }
        return Err(text.into());
    }
    if missing != 0 {
        return Err(Unsupported(format!("flags {}", names(missing))).into());
    }
    Ok(())
}

/// Split only permanent, explicitly requested protection removals. Leave
/// every other bit alone until metadata work on this object is complete.
fn order_writes(ops: &mut Vec<Effect>) {
    let Some(&Effect::Flags(before, after)) = ops.last() else {
        return;
    };
    let cleared = before & !after & PROTECTION;
    if cleared == 0 || ops.len() == 1 {
        return;
    }
    let intermediate = before & !cleared;
    ops.pop();
    ops.insert(0, Effect::Flags(before, intermediate));
    if intermediate != after {
        ops.push(Effect::Flags(intermediate, after));
    }
}

// A retained restriction may block a dependent write. Keep a descriptor
// until cleanup, even if the name disappears or cancellation is pending.
struct Restore {
    file: File,
    retained: u32,
}
impl Restore {
    fn finish(&mut self) -> Result<()> {
        if self.retained == 0 {
            return Ok(());
        }
        let current = bits::read(&self.file)?.ok_or("file flags disappeared")?;
        let desired = current | self.retained;
        if desired != current {
            bits::write(&self.file, desired)?;
        }
        if bits::read(&self.file)? != Some(desired) {
            return Err("protection restoration verification failed".into());
        }
        self.retained = 0;
        Ok(())
    }
}
impl Drop for Restore {
    fn drop(&mut self) {
        if let Err(err) = self.finish() {
            let text = format_args!("cannot set the protecting flags again: {err}");
            notice(Level::Error, None, text);
        }
    }
}

pub fn with_access<T>(
    obj: &Object,
    mut ops: Vec<Effect>,
    creating: bool,
    execute: impl FnOnce(Vec<Effect>) -> Result<T>,
) -> Result<T> {
    if !(obj.meta.is_dir() || obj.meta.is_file())
        || !creating && matches!(ops.as_slice(), [] | [Effect::Flags(..)])
    {
        return execute(ops);
    }
    // Only the owner on Windows comes later, and no flag protects anything there.
    let flags = ops.iter().position(|op| matches!(op, Effect::Flags(..)));
    debug_assert!(cfg!(windows) || flags.is_none_or(|n| n + 1 == ops.len()));
    let file = obj.access()?;
    let Some(before) = bits::read(file)? else {
        return execute(ops);
    };
    let after = match ops.last() {
        Some(Effect::Flags(expected, after)) => {
            if before != *expected {
                return Err("file flags changed".into());
            }
            *after
        }
        _ => before,
    };
    let mut retained = before & after & PROTECTION;
    if creating && ops.is_empty() {
        // Append-only directories permit adding a new name.
        retained &= !APPEND;
    }
    if retained == 0 {
        order_writes(&mut ops);
        return execute(ops);
    }
    if let Some(Effect::Flags(start, end)) = ops.last_mut() {
        *start &= !retained;
        *end &= !retained;
    }
    order_writes(&mut ops);
    // Somebody may have taken the protection away on purpose just now. Once it is
    // this run that does so, it is always put back.
    unchanged(file, before)?;
    let mut restore = Restore {
        file: file.try_clone()?,
        retained,
    };
    let result = write(file, before, before & !retained).and_then(|()| execute(ops));
    crate::execution::finish(result, restore.finish())
}

// Windows has no flags that protect other metadata.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    const OTHER: u32 = 1 << 30;
    #[test]
    fn partial_flags_preserve_unknown_and_inapplicable_bits() -> Result<()> {
        let mut flags = Flags::default();
        flags.insert("nodump", false);
        flags.insert("immutable", true);
        let changes = Changes::read(flags, false)?;
        let bit = |name: &str| FLAGS.iter().find(|row| row.0 == name).unwrap().1;
        let before = bit("nodump") | OTHER;
        let after = changes.apply(before, |_| true);
        assert_eq!(after, (OTHER | bit("immutable"), vec![]));
        let after = changes.apply(before, |name| name != "immutable");
        assert_eq!(after, (OTHER, vec!["immutable"]));
        let (directory, ..) = FLAGS.iter().find(|row| row.2).unwrap();
        flags.insert(directory, true);
        assert!(Changes::read(flags, true).is_ok() && Changes::read(flags, false).is_err());
        Ok(())
    }
    #[test]
    fn protection_switch_preserves_unmanaged_bits_across_other_writes() {
        let (before, after) = (OTHER | IMMUTABLE, OTHER | APPEND);
        let mut ops = vec![Effect::Mode(0o640), Effect::Flags(before, after)];
        order_writes(&mut ops);
        assert!(
            ops == [
                Effect::Flags(before, OTHER),
                Effect::Mode(0o640),
                Effect::Flags(OTHER, after)
            ]
        );
    }
    #[test]
    fn permanent_clear_preserves_other_protection() {
        let before = APPEND | IMMUTABLE;
        let mut ops = vec![Effect::Mode(0o600), Effect::Flags(before, APPEND)];
        order_writes(&mut ops);
        assert!(ops == [Effect::Flags(before, APPEND), Effect::Mode(0o600)]);
    }
}
