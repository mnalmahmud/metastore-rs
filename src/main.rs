#![forbid(unsafe_code)]
mod hooks;
mod show;
use clap::{Args as Options, CommandFactory, Parser, Subcommand};
use metastore::{ErrorKind, Interrupts, Message, Metastore, Property};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, Mutex},
};
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Where the snapshot is, for the hooks too.
const FILE: &str = ".metadata";
/// Save and restore the metadata of files
#[derive(Parser)]
#[command(
    version,
    propagate_version = true,
    disable_help_subcommand = true,
    after_help = "\
Examples:
  metastore save             Save this folder and everything in it
  metastore diff             Show what has changed since
  metastore restore etc/ssh  Restore only etc/ssh and everything in it

Manual: https://github.com/mnalmahmud/metastore-rs/blob/main/docs/manual.md"
)]
struct Args {
    /// The snapshot
    #[arg(short, long, global = true, default_value = FILE)]
    file: PathBuf,
    /// Take accounts from passwd, group and projid in DIR
    #[arg(long, global = true, value_name = "DIR")]
    accounts: Option<PathBuf>,
    /// Name every file, show long values in full and say what this system lacks
    #[arg(short, long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Save the metadata as it is now
    ///
    /// The first time, this creates the snapshot. Later it updates it, and with
    /// paths only their part of it. Your files are not changed.
    Save {
        /// Update or add only these and everything in them
        paths: Vec<PathBuf>,
    },
    /// Show what is different from the saved metadata
    ///
    /// `-` is what was saved and `+` what is there now. Exits with 0 if there is
    /// nothing to restore, 1 if there is, and 2 if something could not be
    /// compared. Files that are not in the snapshot yet do not count.
    Diff {
        /// Compare only these and everything in them
        paths: Vec<PathBuf>,
        /// Print nothing, only set the exit code
        #[arg(short, long, conflicts_with = "json")]
        quiet: bool,
        /// Print one JSON object for each difference, for scripts
        #[arg(long)]
        json: bool,
    },
    /// Put the saved metadata back
    ///
    /// Anyone who can write the snapshot decides who may use your files, so only
    /// restore one that you trust.
    Restore {
        /// Restore only these and everything in them
        paths: Vec<PathBuf>,
        /// Only show what would change, with the exit codes of `diff`
        #[arg(short = 'n', long)]
        dry_run: bool,
        #[command(flatten)]
        options: RestoreArgs,
    },
    /// Print the snapshot, or the metadata of files
    Dump {
        /// Look at these files, not at the snapshot
        paths: Vec<PathBuf>,
    },
    /// Let Git save and restore by itself
    ///
    /// It saves before each commit and restores after a checkout, merge or rebase.
    /// Adds four hooks to this repository. If it already has another one of the
    /// same name, nothing is installed.
    InstallHooks,
    /// Print a script that completes commands with the Tab key
    #[command(hide = true)]
    Completions { shell: clap_complete::Shell },
}
#[derive(Options)]
struct RestoreArgs {
    /// Also remove empty folders that are not in the snapshot
    #[arg(long)]
    prune: bool,
    /// If this system cannot store the exact permissions, allow less [default]
    #[arg(long, overrides_with = "permissive")]
    restrictive: bool,
    /// If this system cannot store the exact permissions, allow more
    #[arg(long, overrides_with = "restrictive")]
    permissive: bool,
}
impl From<RestoreArgs> for metastore::RestoreOptions {
    fn from(options: RestoreArgs) -> Self {
        // The last of the two wins, so only one of them is ever on.
        let mut restore = Self::default();
        restore.prune = options.prune;
        restore.permissive = options.permissive;
        restore
    }
}
const ERROR: Label = ("error", anstyle::AnsiColor::Red);
const WARNING: Label = ("warning", anstyle::AnsiColor::Yellow);
type Label = (&'static str, anstyle::AnsiColor);
fn notice((label, colour): Label, text: impl std::fmt::Display) {
    let style = colour.on_default().bold();
    // A closed diagnostic stream must never panic or replace the original error.
    let _ = writeln!(anstream::stderr().lock(), "{style}{label}:{style:#} {text}");
}
/// Many files can have the same problem, so print each text once. A single file is
/// named, and with `--verbose` all of them.
struct Messages {
    label: Label,
    verbose: bool,
    /// For each text, how many files there are and the last one.
    groups: Mutex<BTreeMap<String, (usize, Message)>>,
}
impl Messages {
    fn new(label: Label, verbose: bool) -> Self {
        Self {
            label,
            verbose,
            groups: Default::default(),
        }
    }
    fn add(&self, message: Message) {
        // Each conflict has to be solved by hand, so always say where.
        let conflict = message.text.starts_with("merge conflict");
        if self.verbose || conflict || message.path.is_none() {
            return notice(self.label, message);
        }
        let mut groups = self.groups.lock().unwrap_or_else(|err| err.into_inner());
        match groups.get_mut(&message.text) {
            // The same file can have the same problem in more than one place.
            Some((_, last)) if *last == message => (),
            Some((count, last)) => (*count, *last) = (*count + 1, message),
            None => {
                groups.insert(message.text.clone(), (1, message));
            }
        }
    }
    fn finish(&self) {
        let mut groups = self.groups.lock().unwrap_or_else(|err| err.into_inner());
        for (text, (count, last)) in std::mem::take(&mut *groups) {
            if count == 1 {
                notice(self.label, last);
            } else {
                notice(self.label, format_args!("{count} files: {text}"));
            }
        }
    }
}
fn main() -> ExitCode {
    let args = Args::parse();
    let failure = match args.action {
        Action::Diff { .. } | Action::Restore { dry_run: true, .. } => 2,
        _ => 1,
    };
    match run(args) {
        Ok(differs) => u8::from(differs).into(),
        Err((message, invalid)) => {
            // What could not be done was already said, path by path.
            if let Some(message) = message {
                notice(ERROR, message);
            }
            if invalid { 2 } else { failure }.into()
        }
    }
}
/// Ends the program quietly when nobody reads its output any more, such as in
/// `metastore dump | head`. Only for commands that change nothing.
struct Output<W>(W, i32);
impl<W> Output<W> {
    fn check<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if matches!(&result, Err(err) if err.kind() == io::ErrorKind::BrokenPipe) {
            std::process::exit(self.1);
        }
        result
    }
}
impl<W: Write> Write for Output<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let written = self.0.write(data);
        self.check(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        let flushed = self.0.flush();
        self.check(flushed)
    }
}
/// Whether a diff found something. An error says whether the input was invalid.
fn run(args: Args) -> Result<bool, (Option<String>, bool)> {
    let verbose = args.verbose;
    let warnings = Arc::new(Messages::new(WARNING, verbose));
    let heard = warnings.clone();
    let metastore = Metastore::new(".", move |warning| heard.add(warning));
    let result = act(args, metastore);
    let result = result.map_err(|problem| match problem {
        Problem::Other(text, invalid) => (Some(text), invalid),
        Problem::Refused(err) => {
            let failures = Messages::new(ERROR, verbose);
            err.failures().iter().cloned().for_each(|f| failures.add(f));
            failures.finish();
            // What could not be done was just said, path by path.
            let text = (err.kind() != ErrorKind::Incomplete).then(|| err.to_string());
            (text, err.kind() == ErrorKind::Invalid)
        }
    });
    warnings.finish();
    result
}
enum Problem {
    Refused(metastore::Error),
    /// And whether the input was invalid.
    Other(String, bool),
}
impl From<metastore::Error> for Problem {
    fn from(err: metastore::Error) -> Self {
        Self::Refused(err)
    }
}
impl From<io::Error> for Problem {
    fn from(err: io::Error) -> Self {
        Self::Other(err.to_string(), false)
    }
}
fn act(args: Args, mut metastore: Metastore) -> Result<bool, Problem> {
    let _handlers = Interrupts::install()?;
    metastore.file = args.file;
    metastore.accounts = args.accounts;
    metastore.verbose = args.verbose;
    match args.action {
        Action::Save { paths } => {
            metastore.save(&paths)?;
        }
        Action::Diff { paths, quiet, json } => {
            let options = metastore::RestoreOptions::default();
            let mut differs = false;
            let mut report = report(args.verbose);
            let result = metastore.read()?.diff(&paths, &options, |found| {
                differs |= found.property != Property::Unrecorded;
                if quiet {
                    return Ok(());
                }
                if !json {
                    return report.add(found);
                }
                let mut out = Output(io::stdout().lock(), 2);
                serde_json::to_writer(&mut out, &found)?;
                writeln!(out)
            });
            // What was found before a failure still helps.
            report.finish()?;
            result?;
            return Ok(differs);
        }
        Action::Restore {
            paths,
            dry_run: true,
            options,
        } => {
            let mut differs = false;
            let mut report = report(args.verbose);
            report.reverse = true;
            let result = metastore.read()?.diff(&paths, &options.into(), |found| {
                // Restoring leaves files alone that are not in the snapshot.
                if found.property == Property::Unrecorded {
                    return Ok(());
                }
                differs = true;
                match found.problem() {
                    Some(problem) => notice(ERROR, problem),
                    None => report.add(found)?,
                }
                Ok(())
            });
            report.finish()?;
            result?;
            return Ok(differs);
        }
        Action::Restore { paths, options, .. } => {
            metastore.read()?.restore(&paths, &options.into())?;
        }
        Action::Dump { paths } => {
            let out = Output(io::stdout().lock(), 1);
            // Without paths, print what was saved.
            let snapshot = if paths.is_empty() {
                metastore.read()?
            } else {
                metastore.scan(&paths)?
            };
            snapshot.write(out)?;
        }
        Action::InstallHooks => {
            let file = &metastore.file;
            let usual = file.strip_prefix(".").unwrap_or(file) == Path::new(FILE);
            if !usual || metastore.accounts.is_some() {
                let text = format!(
                    "the hooks run without options on {FILE}, so -f and --accounts cannot be used"
                );
                return Err(Problem::Other(text, true));
            }
            hooks::install().map_err(|err| Problem::Other(err, false))?;
        }
        Action::Completions { shell } => {
            let mut out = vec![];
            clap_complete::generate(shell, &mut Args::command(), "metastore", &mut out);
            Output(io::stdout(), 1).write_all(&out)?;
        }
    }
    Ok(false)
}
fn report(verbose: bool) -> show::Report<impl Write> {
    let out = Output(anstream::stdout().lock(), 2);
    let mut report = show::Report::new(io::BufWriter::new(out));
    report.verbose = verbose;
    report
}
