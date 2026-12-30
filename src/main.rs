#![forbid(unsafe_code)]
mod hooks;
use clap::{Args as Options, CommandFactory, Parser, Subcommand};
use metastore::{ErrorKind, Interrupts, Metastore, Report};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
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
        options: Changes,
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
struct Changes {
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
impl From<Changes> for metastore::Restore {
    fn from(options: Changes) -> Self {
        // The last of the two wins, so only one of them is ever on.
        Self {
            prune: options.prune,
            permissive: options.permissive,
        }
    }
}
/// Every message starts with `error:` or `warning:`, which gets a colour.
fn notice(message: &str) {
    let (level, text) = message.split_once(' ').unwrap_or((message, ""));
    let colour = match level {
        "error:" => anstyle::AnsiColor::Red,
        _ => anstyle::AnsiColor::Yellow,
    };
    let style = colour.on_default().bold();
    // A closed diagnostic stream must never panic or replace the original error.
    let _ = writeln!(anstream::stderr().lock(), "{style}{level}{style:#} {text}");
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
                notice(&format!("error: {message}"));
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
    let failed = |err: io::Error| (Some(err.to_string()), false);
    let refused = |err: metastore::Error| match err.kind() {
        ErrorKind::Incomplete => (None, false),
        kind => (Some(err.to_string()), kind == ErrorKind::Invalid),
    };
    let _handlers = Interrupts::install().map_err(failed)?;
    let mut metastore = Metastore::new(".", notice);
    metastore.file = args.file;
    metastore.accounts = args.accounts;
    metastore.verbose = args.verbose;
    match args.action {
        Action::Save { paths } => {
            metastore.save(&paths).map_err(refused)?;
        }
        Action::Diff { paths, quiet, json } => {
            let options = metastore::Restore::default();
            let mut differs = false;
            let mut report = report(args.verbose);
            let result = metastore.diff(&paths, options, |found| {
                differs |= found.property != "unrecorded";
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
            report.finish().map_err(failed)?;
            result.map_err(refused)?;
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
            let result = metastore.diff(&paths, options.into(), |found| {
                // Restoring leaves files alone that are not in the snapshot.
                if found.property == "unrecorded" {
                    return Ok(());
                }
                differs = true;
                match found.problem() {
                    Some(reason) => notice(&format!("error: {reason}")),
                    None => report.add(found)?,
                }
                Ok(())
            });
            report.finish().map_err(failed)?;
            result.map_err(refused)?;
            return Ok(differs);
        }
        Action::Restore { paths, options, .. } => {
            metastore.restore(&paths, options.into()).map_err(refused)?;
        }
        Action::Dump { paths } => {
            let out = Output(io::stdout().lock(), 1);
            metastore.dump(&paths, out).map_err(refused)?;
        }
        Action::InstallHooks => {
            let file = &metastore.file;
            let usual = file.strip_prefix(".").unwrap_or(file) == Path::new(FILE);
            if !usual || metastore.accounts.is_some() {
                let text = format!(
                    "the hooks run without options on {FILE}, so -f and --accounts cannot be used"
                );
                return Err((Some(text), true));
            }
            hooks::install().map_err(|err| (Some(err), false))?;
        }
        Action::Completions { shell } => {
            let mut out = vec![];
            clap_complete::generate(shell, &mut Args::command(), "metastore", &mut out);
            Output(io::stdout(), 1).write_all(&out).map_err(failed)?;
        }
    }
    Ok(false)
}
fn report(verbose: bool) -> Report<impl Write> {
    let out = Output(anstream::stdout().lock(), 2);
    let mut report = Report::new(io::BufWriter::new(out));
    report.verbose = verbose;
    report
}
