// SPDX-License-Identifier: Apache-2.0
//! TASK-464: the panic line keeps where and when, never the payload.

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use super::panic_line::{on_panic, panic_text};
use super::Diag;

const SECRET: [u8; 32] = [9; 32];

/// A payload a Display of the hook info would carry into the line.
const PAYLOAD: &str = "payload-must-not-leak";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn the_location_keeps_the_crate_tail_only() {
    let text = panic_text(
        Some((
            "/home/someone/.cargo/registry/src/tokio-1.40.0/src/runtime/park.rs",
            7,
        )),
        Some("tokio-runtime-worker"),
        4,
    );
    assert_eq!(
        text,
        "panic at src/runtime/park.rs:7 thread=tokio-runtime-worker run=4"
    );
    assert_eq!(
        panic_text(None, None, 1),
        "panic at unknown thread=unnamed run=1"
    );
}

/// Five real panics through the hook leave three lines (runs 1, 2, 4), each
/// with this file as the place, none with the payload or the home path.
#[test]
fn panics_reach_the_journal_thinned_and_without_the_payload() {
    let dir = Dir(std::env::temp_dir().join(format!(
        "min-diag-panic-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    )));
    let diag: &'static Diag = Box::leak(Box::new(Diag::new()));
    diag.start(&dir.0, SECRET, super::now_ms()).unwrap();
    let count: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));

    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| on_panic(diag, count, info)));
    let caught = (0..5)
        .filter(|_| std::panic::catch_unwind(|| panic!("{PAYLOAD}")).is_err())
        .count();
    std::panic::set_hook(previous);
    assert_eq!(caught, 5, "every arm panicked");

    let text = diag.export(&dir.0).unwrap();
    let lines: Vec<&str> = text.lines().filter(|l| l.contains(" panic: ")).collect();
    assert_eq!(lines.len(), 3, "{text}");
    for (line, run) in lines.iter().zip([1, 2, 4]) {
        assert!(
            line.contains(" E panic: panic at src/diag/panic_line_tests.rs:"),
            "{line}"
        );
        assert!(line.ends_with(&format!(" run={run}")), "{line}");
    }
    assert!(!text.contains(PAYLOAD), "{text}");
    assert!(!text.contains("/home/"), "{text}");
}
