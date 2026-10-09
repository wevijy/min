// SPDX-License-Identifier: Apache-2.0
//! `SIM-PATHTABLE-REAL-CLOCK`: the `last_seen` mark in the path table must
//! sit on the same scale as `PathTable::gc`.
//!
//! **What was there.** `handle_incoming_announce` called `PathTable::record`, which
//! internally takes `std::time::Instant::now()` — the system clock. The garbage collector of
//! the same table (`node.rs`, branch `path_gc_tick`) compares the mark with
//! `clock.now()`. Under [`Clock::real`] these are the same thing, but under
//! [`Clock::virtual_paused`] they are two different axes: the virtual clock runs ahead by
//! the whole duration of the scene in a fraction of a real second. The invariant written in
//! the doc block of `Clock` itself ("under Virtual ALL node mono values must
//! come from `clock.now()`") was violated exactly here.
//!
//! **Why this is caught by this arm and not by the scene.** The scale mismatch in the scene
//! is almost invisible: `DEFAULT_PATH_TTL` is a week, and against that background even a
//! completely wrong entry age does not lead to eviction. It becomes observable either on a
//! long scene with a shortened TTL, or on `MAX_KNOWN_DESTINATIONS` eviction (there the LRU
//! order is set precisely by `last_seen`). So the guard stands on the scale, not on its
//! consequence: it asks the mark
//! which clock it was taken from.
//!
//! Both halves of the arm are required. The first ("the mark is close to `clock.now()`")
//! would stay green even on a clock that does not run at all; the second asserts that
//! virtual time in the run really advanced by an hour, i.e. that the
//! discriminator of the first half was present.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::handlers::handle_incoming_announce;
use min_node::Clock;
use min_path::PathTable;

/// How far we move the virtual clock before the write. An hour is surely longer than any
/// plausible run latency, so the scale mismatch cannot be
/// confused with anything.
const VIRTUAL_SKEW: Duration = Duration::from_secs(3600);

/// Tolerance for "the same scale". The virtual clock under `start_paused` moves in
/// whole milliseconds, and the announce handler waits for nothing between `clock.now()` and
/// the check.
const SAME_SCALE_TOLERANCE: Duration = Duration::from_millis(50);

#[tokio::test(start_paused = true)]
async fn announce_record_lands_on_the_node_clock_not_the_wall_clock() {
    let clock = Clock::virtual_paused(1_700_000_000_000);
    let started_at = clock.now();

    // Move the VIRTUAL time forward without spending real time: exactly the situation
    // in which any simulator scene lives.
    tokio::time::sleep(VIRTUAL_SKEW).await;
    let now = clock.now();
    assert!(
        now.duration_since(started_at) >= VIRTUAL_SKEW,
        "the virtual clock did not move — the watchdog below would watch an empty void"
    );

    let peer = PrivateIdentity::generate();
    let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
        .expect("destination is built");
    let announce =
        // Zero high stamp byte: an emission stamp in the past (TASK-205).
        min_packet::AnnouncePacket::build(&peer, &dest, [7, 7, 7, 7, 7, 0, 7, 7, 7, 7], b"");

    let mut table = PathTable::new();
    let outcome = handle_incoming_announce(clock, &announce, &mut table, None)
        .expect("the card is accepted: own signature, own address");
    assert_eq!(outcome.destination_hash, dest.hash);

    let entry = table
        .get(&dest.hash)
        .expect("the path is recorded — otherwise there is nothing to measure");
    // Execution proof: the mark is comparable with the node's clock. With the raw
    // `Instant::now()` the gap here would equal VIRTUAL_SKEW.
    let age = clock.now().saturating_duration_since(entry.last_seen);
    assert!(
        age <= SAME_SCALE_TOLERANCE,
        "last_seen lags clock.now() by {age:?} — the mark was NOT taken by the node's \
         clock. Under the virtual clock this means the path's age in \
         PathTable::gc is computed on two different axes"
    );
    assert!(
        entry.last_seen >= started_at,
        "last_seen is earlier than the node clock's start: {:?}",
        started_at.saturating_duration_since(entry.last_seen)
    );
}
