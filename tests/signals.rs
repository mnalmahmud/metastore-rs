//! A signal reaches the whole process, so this test needs one of its own.
#![cfg(unix)]
mod common;
use common::Tree;
use metastore::{ErrorKind, Interrupts, Metastore};
use std::time::{Duration, Instant};

#[test]
fn a_signal_ends_the_running_command_but_not_those_after_it() {
    let t = Tree::new();
    let m = Metastore::new(t.0.path(), |_| ());
    let signals = Interrupts::install().unwrap();
    // A second one is refused. Waiting for the first could take forever.
    let second = Interrupts::install().unwrap_err();
    assert_eq!(second.kind(), std::io::ErrorKind::ResourceBusy);
    let me = std::process::id().to_string();
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &me])
        .status();
    assert!(sent.unwrap().success());
    // Another thread may be the one that gets it.
    let end = Instant::now() + Duration::from_secs(10);
    let err = loop {
        match m.save(&[]) {
            Err(err) => break err,
            Ok(_) => assert!(Instant::now() < end),
        }
    };
    assert_eq!(err.kind(), ErrorKind::Interrupted);
    drop(signals);
    m.save(&[]).unwrap();
    Interrupts::install().unwrap();
}
