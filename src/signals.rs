//! Cooperative cancellation during commands. Handlers only set an atomic.
//! Cleanup runs through ordinary Rust destructors.
#![forbid(unsafe_code)]
use crate::native::Handlers;
use std::{
    fmt, io,
    sync::{
        Mutex, MutexGuard, TryLockError,
        atomic::{AtomicI32, Ordering},
    },
};

static HANDLER_LOCK: Mutex<()> = Mutex::new(());
static INTERRUPTED: AtomicI32 = AtomicI32::new(0);

pub(crate) extern "C" fn interrupted(signal: i32) {
    INTERRUPTED.store(signal, Ordering::Relaxed);
}

/// Lets a signal end the running command cleanly while this value exists.
///
/// The signals are SIGINT, SIGTERM and SIGHUP, and on Windows Ctrl+C and the end of
/// the console. It changes the handlers of the whole process, so it is meant for
/// programs. There can only be one at a time.
///
/// # Examples
///
/// ```no_run
/// use metastore::{ErrorKind, Interrupts, Metastore, RestoreOptions};
///
/// let etc = Metastore::new("/etc", |warning| eprintln!("{warning}"));
/// let _signals = Interrupts::install()?;
/// match etc.read()?.restore(&[], &RestoreOptions::default()) {
///     Err(err) if err.kind() == ErrorKind::Interrupted => println!("stopped, run it again"),
///     result => println!("{} files changed", result?.changed),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Interrupts {
    // Dropped in this order.
    _handlers: Handlers,
    _reset: Reset,
    _lock: MutexGuard<'static, ()>,
}
impl fmt::Debug for Interrupts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Interrupts").finish_non_exhaustive()
    }
}
/// A signal ends one command, not every later one of the same program.
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        INTERRUPTED.store(0, Ordering::Relaxed);
    }
}
impl Interrupts {
    /// Take over the signals that the parent process did not ignore.
    ///
    /// # Errors
    ///
    /// The kind is [`io::ErrorKind::ResourceBusy`] if there is one already. Otherwise
    /// the system does not allow it.
    pub fn install() -> io::Result<Self> {
        let lock = match HANDLER_LOCK.try_lock() {
            Ok(lock) => lock,
            Err(TryLockError::Poisoned(err)) => err.into_inner(),
            Err(TryLockError::WouldBlock) => {
                let text = "another part of this program handles the signals already";
                return Err(io::Error::new(io::ErrorKind::ResourceBusy, text));
            }
        };
        INTERRUPTED.store(0, Ordering::Relaxed);
        Ok(Self {
            _handlers: Handlers::install()?,
            _reset: Reset,
            _lock: lock,
        })
    }
    pub(crate) fn check() -> io::Result<()> {
        match INTERRUPTED.load(Ordering::Relaxed) {
            0 => Ok(()),
            signal => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                format!("operation interrupted by signal {signal}"),
            )),
        }
    }
}
