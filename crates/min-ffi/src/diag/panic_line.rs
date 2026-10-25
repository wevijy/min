// SPDX-License-Identifier: Apache-2.0
//! TASK-464: a panic leaves a line in the journal.
//!
//! The UniFFI barrier turns a panic into an exception the app may swallow,
//! and logcat is not in the report: without this line a panicked node loop
//! reads as a silent stop. The line names where and on which thread; the
//! payload stays out, since it is free text that may quote a value.
//!
//! A panic in a loop would fill the journal, so the lines thin to powers of
//! two of the panics so far, each carrying the count (`run=`).

use std::panic::{self, PanicHookInfo};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;

use super::Diag;

/// Path components of the panic location the line keeps: the crate's own
/// tail (`src/node/ticks.rs`), never the build machine's home directory.
const LOCATION_PARTS: usize = 3;

/// Target of the panic lines.
const TARGET: &str = "panic";

static INSTALL: Once = Once::new();

static PANICS: AtomicU64 = AtomicU64::new(0);

/// Chain the journal's hook in front of the one in place, once a process.
pub(super) fn install(diag: &'static Diag) {
    INSTALL.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            on_panic(diag, &PANICS, info);
            previous(info);
        }));
    });
}

/// Count a panic and, on a power of two, note it in `diag`.
pub(super) fn on_panic(diag: &Diag, count: &AtomicU64, info: &PanicHookInfo<'_>) {
    let run = count.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if !run.is_power_of_two() {
        return;
    }
    let thread = std::thread::current();
    let location = info.location().map(|l| (l.file(), l.line()));
    diag.note('E', TARGET, &panic_text(location, thread.name(), run));
}

/// The text of a panic line.
pub(super) fn panic_text(location: Option<(&str, u32)>, thread: Option<&str>, run: u64) -> String {
    let at = location.map_or_else(
        || "unknown".to_owned(),
        |(file, line)| format!("{}:{line}", tail(file)),
    );
    let thread = thread.unwrap_or("unnamed");
    format!("panic at {at} thread={thread} run={run}")
}

/// The last [`LOCATION_PARTS`] components of `file`.
fn tail(file: &str) -> String {
    let parts: Vec<&str> = file.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
    parts[parts.len().saturating_sub(LOCATION_PARTS)..].join("/")
}
