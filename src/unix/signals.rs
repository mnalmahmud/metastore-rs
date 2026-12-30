//! The signals that end a command.
use std::io;

/// The handlers that were installed before. Dropping this restores them.
pub struct Handlers(Vec<(libc::c_int, libc::sigaction)>);
impl Handlers {
    /// Take over the signals that the parent process did not ignore.
    pub fn install() -> io::Result<Self> {
        // SAFETY: sigaction is initialized below before use; zero initializes
        // its platform-specific fields, and sigemptyset initializes its mask.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = crate::signals::interrupted as *const () as usize;
        // Do not restart blocking syscalls: an interruption unwinds the save.
        action.sa_flags = 0;
        // SAFETY: action.sa_mask is a writable sigset_t.
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Dropping this on an error restores the handlers installed so far.
        let mut installed = Self(vec![]);
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: zero initializes the output slot, written by sigaction.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: a null action only reads the current disposition.
            if unsafe { libc::sigaction(signal, std::ptr::null(), &mut old) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // Keep a signal ignored by the parent ignored, as nohup expects.
            if old.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            // SAFETY: action is initialized and no output is requested.
            if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            installed.0.push((signal, old));
        }
        Ok(installed)
    }
}
impl Drop for Handlers {
    fn drop(&mut self) {
        for (signal, action) in &self.0 {
            // SAFETY: restoring previously returned dispositions while
            // `Interrupts` holds the lock on this process-global state.
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
    }
}
