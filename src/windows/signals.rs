//! Ctrl+C, Ctrl+Break and the end of the console.
use super::checked;
use std::{io, time::Duration};
use windows_sys::{
    Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler},
    core::BOOL,
};

// Windows calls this on a thread of its own. The numbers are SIGINT and
// SIGTERM, as elsewhere.
unsafe extern "system" fn handle(event: u32) -> BOOL {
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        crate::signals::interrupted(2);
    } else {
        crate::signals::interrupted(15);
        // The process ends when this returns, or after five seconds. Give the
        // command that time to clean up.
        std::thread::sleep(Duration::from_secs(10));
    }
    1
}
pub struct Handlers(());
impl Handlers {
    pub fn install() -> io::Result<Self> {
        // SAFETY: the handler is a function that lives as long as the program.
        checked(unsafe { SetConsoleCtrlHandler(Some(handle), 1) })?;
        Ok(Self(()))
    }
}
impl Drop for Handlers {
    fn drop(&mut self) {
        // SAFETY: this removes what `install` added.
        unsafe { SetConsoleCtrlHandler(Some(handle), 0) };
    }
}
