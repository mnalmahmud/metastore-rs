//! Cooperative cancellation during commands. Handlers only set an atomic.
//! Cleanup runs through ordinary Rust destructors.
#![forbid(unsafe_code)]
use crate::native::Handlers;
use std::{
    io,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicI32, Ordering},
    },
};

static HANDLER_LOCK: Mutex<()> = Mutex::new(());
static INTERRUPTED: AtomicI32 = AtomicI32::new(0);

pub(crate) extern "C" fn interrupted(signal: i32) {
    INTERRUPTED.store(signal, Ordering::Relaxed);
}

/// Ends the running command cleanly on SIGINT, SIGTERM and SIGHUP while this
/// value exists, on Windows on Ctrl+C and when the console closes. It changes
/// the handlers of the whole process, so it is meant for programs. A second one
/// waits for the first to be dropped.
pub struct Interrupts {
    // Dropped in this order.
    _handlers: Handlers,
    _reset: Reset,
    _lock: MutexGuard<'static, ()>,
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
    pub fn install() -> io::Result<Self> {
        let lock = HANDLER_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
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
