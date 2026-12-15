// SPDX-License-Identifier: Apache-2.0
//! TASK-789: two crossing restore-Links (TASK-753) whose upgrades land late.
//!
//! Both ends of a session raise a restore-Link to each other at the same
//! moment; the session resumes on one of them first, and the other one's
//! upgrade lands later. Measured with a probe in `crossed_restore_winner`
//! (`restore_crossing_sim`, seed 2, BLE): the two Links came up 36 ms apart,
//! and the second one's upgrade landed 34.3 s (another order: 50.1 s) after
//! them. The crossing has to be seen whichever Link resumed first and
//! however long the second upgrade took; `link_id`s are built here, not
//! drawn, so both orders run in every process.

use super::ratchet_link::crossed_restore_winner;
use super::tests::queue_rebuild_refuses_multi_file::minimal_state;
use super::*;
use crate::link::state::{LinkRole, LinkSession, LinkState, LinkTargetKind};
use crate::ratchet_session::tests::registry_established_on;
use std::time::{Duration, Instant};

const LOW: [u8; 16] = [0x11; 16];
const HIGH: [u8; 16] = [0xEE; 16];

/// How far apart the two crossing restore-Links came up (measured: 36 ms).
const BIRTH_GAP: Duration = Duration::from_millis(40);

/// When the second Link's upgrade landed after the first came up
/// (measured: 34.3 s and 50.1 s) — past `RESTORE_CROSSING_WINDOW`.
const LATE_UPGRADE: Duration = Duration::from_millis(34_300);

/// An upgrade that lands well inside the window: the case TASK-753 measured.
const QUICK_UPGRADE: Duration = Duration::from_secs(1);

fn link(link_id: [u8; 16], role: LinkRole, at: Instant) -> LinkSession {
    LinkSession {
        established_hops: None,
        link_id,
        derived_key: Zeroizing::new([0x2B; 64]),
        role,
        target_kind: LinkTargetKind::Delivery,
        state: LinkState::Active,
        activated_at: at,
        last_inbound: at,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    }
}

/// The winner one node picks when `second`'s upgrade lands `upgrade_at`
/// after `first` came up, the session already resumed on `first`.
/// `second_is_ours`: this node raised `second` (and answered the peer's
/// `first`); otherwise it raised `first` and answers `second`.
fn winner(
    first: [u8; 16],
    second: [u8; 16],
    second_is_ours: bool,
    second_born: Duration,
    upgrade_at: Duration,
) -> Option<[u8; 16]> {
    winner_born(
        first,
        second,
        second_is_ours,
        Duration::ZERO,
        second_born,
        upgrade_at,
    )
}

/// [`winner`] with `first` coming up `first_born` after the scene's start
/// too, so `second` can be the older of the two.
fn winner_born(
    first: [u8; 16],
    second: [u8; 16],
    second_is_ours: bool,
    first_born: Duration,
    second_born: Duration,
    upgrade_at: Duration,
) -> Option<[u8; 16]> {
    let (registry, peer) = registry_established_on(first);
    let mut state = minimal_state([0x01; ADDRESS_LEN]);
    state.ratchet_registry = registry;
    let (first_role, second_role) = if second_is_ours {
        (LinkRole::Responder, LinkRole::Initiator)
    } else {
        (LinkRole::Initiator, LinkRole::Responder)
    };
    let t0 = Instant::now();
    let _ = state
        .link_registry
        .insert(link(first, first_role, t0 + first_born));
    let _ = state
        .link_registry
        .insert(link(second, second_role, t0 + second_born));
    crossed_restore_winner(&state, &peer, second, second_is_ours, t0 + upgrade_at)
}

/// One case: (first, second, second is ours, expected winner).
type Case = ([u8; 16], [u8; 16], bool, Option<[u8; 16]>);

/// Every end and every order. The session stays on the lower Link: the
/// higher one, coming second, is refused for it; the lower one, coming
/// second, takes it over.
const CASES: [Case; 4] = [
    (LOW, HIGH, false, Some(LOW)),
    (LOW, HIGH, true, Some(LOW)),
    (HIGH, LOW, false, None),
    (HIGH, LOW, true, None),
];

fn misses(upgrade_at: Duration) -> Vec<String> {
    let mut wrong = Vec::new();
    for (first, second, ours, want) in CASES {
        let got = winner(first, second, ours, BIRTH_GAP, upgrade_at);
        if got != want {
            wrong.push(format!(
                "first {:02x}, second {:02x} (ours: {ours}): got {:?}, want {:?}",
                first[0],
                second[0],
                got.map(|l| l[0]),
                want.map(|l| l[0])
            ));
        }
    }
    wrong
}

#[test]
fn crossed_restore_links_keep_the_lower_when_the_second_upgrade_lands_late() {
    let wrong = misses(LATE_UPGRADE);
    assert!(
        wrong.is_empty(),
        "{} of {} cases wrong: {wrong:#?}",
        wrong.len(),
        CASES.len()
    );
}

/// Live control: the same scene with a quick upgrade, the case the TASK-753
/// rule was measured on.
#[test]
fn crossed_restore_links_keep_the_lower_when_the_second_upgrade_is_quick() {
    let wrong = misses(QUICK_UPGRADE);
    assert!(
        wrong.is_empty(),
        "{} of {} cases wrong: {wrong:#?}",
        wrong.len(),
        CASES.len()
    );
}

/// TASK-712 stays: a restore the peer raises well after the live Link came
/// up is a replacement, not a crossing, and takes the session even when
/// its `link_id` is the higher one.
#[test]
fn a_restore_raised_after_the_window_still_replaces_the_live_link() {
    for ours in [false, true] {
        let born = Duration::from_secs(40);
        assert_eq!(
            winner(LOW, HIGH, ours, born, born + QUICK_UPGRADE),
            None,
            "ours: {ours}"
        );
    }
}

/// maintainer acceptance of TASK-789: the session already runs on a Link that came
/// up more than the window AFTER `offered` (a peer that heard the loss late
/// raised it, while `offered` was still upgrading), and `offered`'s upgrade
/// lands only now. `offered` is no later restore (TASK-712 replaces a live
/// Link only with a younger one), so this is a crossing: both ends see the
/// upgrades in the same order and keep the lower Link, whichever it is.
/// Counted from the two births both ways, the older Link would take the
/// session from the younger one just for landing last.
#[test]
fn an_older_restore_landing_late_crosses_the_younger_one() {
    let bound_born = Duration::from_secs(40);
    let lands = bound_born + Duration::from_secs(5);
    let mut wrong = Vec::new();
    for ours in [false, true] {
        for (bound, offered, want) in [(LOW, HIGH, Some(LOW)), (HIGH, LOW, None)] {
            let got = winner_born(bound, offered, ours, bound_born, Duration::ZERO, lands);
            if got != want {
                wrong.push(format!(
                    "bound {:02x}, offered {:02x} (ours: {ours}): got {:?}, want {:?}",
                    bound[0],
                    offered[0],
                    got.map(|l| l[0]),
                    want.map(|l| l[0])
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of 4 cases wrong: {wrong:#?}",
        wrong.len()
    );
}
