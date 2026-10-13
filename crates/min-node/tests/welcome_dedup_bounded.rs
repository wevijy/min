// SPDX-License-Identifier: Apache-2.0
//! `WELCOME-DEDUP-GC-NEVER-CALLED`: the Welcome dedup window grew for the
//! whole life of the process.
//!
//! The only collector from production was never called (a grep over all
//! `*.rs` gave the definition and two calls inside its own unit test),
//! the map had no ceiling, and the whole map goes into the sealed blob
//! `group_prejoin` on every write-through, so its size is also the price of
//! each snapshot write. Measured in a neighbouring arm: 500 001 entries, RSS +42 MB.
//!
//! Two halves of the fix, two arms: the cap is checked by behaviour, and the
//! wiring of the cleaner into `node_loop` by the text of `node_loop`'s sources,
//! `node.rs` and `node/ticks.rs` (the compiler does not require the call, so
//! removing it would otherwise go unnoticed again).

use min_node::group::session::{GroupRegistry, MAX_WELCOME_DEDUP_ENTRIES, WELCOME_DEDUP_TTL_MS};

/// We feed deliberately more distinct Welcomes than the ceiling, so that the trimming
/// fires more than once. All within TTL: trimming by expiry is unreachable
/// on this scene, and it is the ceiling that works.
const FLOOD: usize = MAX_WELCOME_DEDUP_ENTRIES * 5;

#[test]
fn distinct_welcomes_do_not_grow_the_dedup_window_without_bound() {
    let mut reg = GroupRegistry::new();
    let now_ms = 1_000_000;

    let mut seen_as_duplicate = 0usize;
    for i in 0..FLOOD {
        // Raw bytes, not a valid Welcome: the hash is computed before any
        // check, and the attacker does not need validity.
        let bytes = format!("welcome-{i}").into_bytes();
        if reg.is_welcome_duplicate(&bytes, now_ms) {
            seen_as_duplicate += 1;
        }
    }

    // Execution proof: all FLOOD items really went through the insert path.
    assert_eq!(
        seen_as_duplicate, 0,
        "all {FLOOD} payloads are distinct ⇒ none of them may be read as a duplicate"
    );
    assert!(
        reg.welcome_dedup_count() <= MAX_WELCOME_DEDUP_ENTRIES,
        "dedup window of {} entries with the ceiling {MAX_WELCOME_DEDUP_ENTRIES} — the map is not bounded",
        reg.welcome_dedup_count()
    );
}

/// Positive control: trimming does not break deduplication itself. A fresh
/// entry, written last, reads as a duplicate, so the green result above is not
/// explained by the window having stopped remembering anything at all.
#[test]
fn dedup_still_recognises_a_repeat_within_the_window() {
    let mut reg = GroupRegistry::new();
    let now_ms = 1_000_000;
    let bytes = b"the-same-welcome".to_vec();

    assert!(!reg.is_welcome_duplicate(&bytes, now_ms), "first time");
    assert!(
        reg.is_welcome_duplicate(&bytes, now_ms + 1),
        "a repeat within the TTL window must be read as a duplicate"
    );
    assert!(
        !reg.is_welcome_duplicate(&bytes, now_ms + WELCOME_DEDUP_TTL_MS),
        "past the window boundary — first time again"
    );
}

/// Wiring of the collector in `node_loop`. The compiler does not require it:
/// the function is `pub`, and for three years its only callers were its own tests.
/// The discriminator is the text of `node_loop`'s sources, not behaviour: the
/// tick runs on a 60-second interval, and running a full `node_loop` for it
/// costs more than reading a line. It pairs with the behavioural arm above and
/// does not replace it.
///
/// `NODE-LOOP-IS-THE-ONLY-HUB` moves the bodies of `node_loop`'s timer arms
/// out of `node.rs` into `node/ticks.rs`, one function per arm, and the
/// `group_pending` arm calls both cleaners. So the count runs over both files.
#[test]
fn node_loop_calls_the_dedup_gc() {
    const NODE_LOOP_SOURCES: [&str; 2] = [
        include_str!("../src/node.rs"),
        include_str!("../src/node/ticks.rs"),
    ];
    let count = |needle: &str| -> usize {
        NODE_LOOP_SOURCES
            .iter()
            .map(|source| source.matches(needle).count())
            .sum()
    };
    // The neighbouring cleaner is the control of the instrument itself, checked
    // first: if its count is zero, what changed is where to look, not the GC.
    assert!(
        count("gc_expired_buffered(") >= 1,
        "the instrument reads the wrong files: the neighbouring \
         gc_expired_buffered is not found in node.rs or node/ticks.rs either"
    );
    assert!(
        count("gc_expired_welcome_dedup(") >= 1,
        "no call to gc_expired_welcome_dedup in node.rs or node/ticks.rs: \
         the dedup window is again trimmed only by its cap"
    );
}
