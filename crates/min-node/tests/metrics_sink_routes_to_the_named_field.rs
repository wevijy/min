// SPDX-License-Identifier: Apache-2.0
//! A hand-written routing table must land on the field it names.
//!
//! `EventSink::note_link_pq_n` maps every `LinkPqCounter` arm onto an atomic
//! by hand, and `note_resource_rx_footprint` takes two byte counts of the same
//! type in a fixed order. Neither is visible to the compiler: an arm copied
//! from its neighbour and left pointing at the neighbour's counter still
//! builds, and a swapped argument pair still produces plausible numbers. The
//! only reader that would notice is one that drives each case and asks WHICH
//! field moved.
//!
//! Two instruments, because neither covers the other:
//! - the runtime arm drives every listed counter and asserts that the named
//!   field, and only it, moved;
//! - the text arm parses the production match out of `event_sink.rs` and
//!   compares its arms with the table here, so an arm added in production
//!   without a case here reddens instead of going unwatched.
//!
//! `include_str!` is deliberate: the path is resolved by the compiler, so a
//! module move breaks the build instead of quietly disarming this file. That
//! is the same failure `scripts/check-metrics-asserted.py` lived through with
//! a runtime path (`METRICS-GUARD-READS-THE-WRONG-FILE`).
//!
//! The field names are spelled out as literals on purpose: they are what
//! `scripts/check-metrics-asserted.py` looks for, and a name derived at
//! runtime would leave every counter here unread by that guard.

use std::collections::BTreeSet;
use std::sync::Arc;

use min_node::link::pq::{LinkPqCounter as C, LinkPqFailure as F};
use min_node::{EventSink, Metrics, MetricsSnapshot, NodeEvent};
use tokio::sync::mpsc;

const EVENT_SINK_RS: &str = include_str!("../src/node/event_sink.rs");

/// Every arm of the production match, paired with the field it must reach.
const ROUTES: &[(C, &str)] = &[
    (C::UpgradeStarted, "link_pq_upgrade_started"),
    (C::UpgradeOk, "link_pq_upgrade_ok"),
    (C::AnnounceNotAdmitted, "link_pq_announce_not_admitted"),
    (C::AnnounceResent, "link_pq_announce_resent"),
    (
        C::Failed(F::AnnounceUnacked),
        "link_pq_failed_announce_unacked",
    ),
    (C::Failed(F::AckMismatch), "link_pq_failed_ack_mismatch"),
    (C::Failed(F::Timeout), "link_pq_failed_timeout"),
    (C::Failed(F::ResourceRx), "link_pq_failed_resource_rx"),
    (C::Failed(F::ResourceTx), "link_pq_failed_resource_tx"),
    (C::Failed(F::Codec), "link_pq_failed_codec"),
    (
        C::Failed(F::NoCommonVersion),
        "link_pq_failed_no_common_version",
    ),
    (C::Failed(F::ClaimMismatch), "link_pq_failed_claim_mismatch"),
    (
        C::Failed(F::BadResponderSig),
        "link_pq_failed_bad_responder_sig",
    ),
    (
        C::Failed(F::ResponderAddrMismatch),
        "link_pq_failed_responder_addr_mismatch",
    ),
    (
        C::Failed(F::BadInitiatorSig),
        "link_pq_failed_bad_initiator_sig",
    ),
    (C::Failed(F::Aead), "link_pq_failed_aead"),
    (
        C::Failed(F::DegenerateX25519),
        "link_pq_failed_degenerate_x25519",
    ),
    (C::Failed(F::BudgetAnon), "link_pq_failed_budget_anon"),
    (C::Failed(F::BudgetPeer), "link_pq_failed_budget_peer"),
    (C::Failed(F::BudgetKnown), "link_pq_failed_budget_known"),
    (
        C::Failed(F::BudgetAnonGlobal),
        "link_pq_failed_budget_anon_global",
    ),
    (
        C::Failed(F::BudgetKnownGlobal),
        "link_pq_failed_budget_known_global",
    ),
    (C::Failed(F::LinkClosed), "link_pq_failed_link_closed"),
    (C::Failed(F::PeerUnknown), "link_pq_peer_unknown"),
    (C::ResponderKeyInline, "link_pq_responder_key_inline"),
    (C::ClaimUnverifiable, "link_pq_claim_unverifiable"),
    (C::TicketUnknown, "link_pq_ticket_unknown"),
    (C::TicketKnown, "link_pq_ticket_known"),
    (C::ClaimBad, "link_pq_claim_bad"),
    (C::QuarantineDrop, "link_pq_quarantine_drops"),
    (C::UnopenedAfterSwitch, "link_pq_unopened_after_switch"),
    (
        C::IdentifyPeerCoreClassic,
        "link_identify_peer_core_classic",
    ),
    (C::StaleDuplicate, "link_pq_stale_duplicate"),
    (C::M1LenConflict, "link_pq_m1_len_conflict"),
    (C::ClassicRatchetDrop, "link_pq_classic_ratchet_drop"),
    (C::ClassicLxmfDrop, "link_pq_classic_lxmf_drop"),
    (C::RestorePeerMismatch, "link_pq_restore_peer_mismatch"),
    (C::PairPeerMismatch, "link_pq_pair_peer_mismatch"),
];

/// A sink of its own counters. The receiver is handed back so the events band
/// stays open for the lifetime of the assertions.
fn fresh_sink() -> (EventSink, Arc<Metrics>, mpsc::Receiver<NodeEvent>) {
    let metrics = Arc::new(Metrics::default());
    let (tx, rx) = mpsc::channel(4);
    (
        EventSink::test(tx).with_metrics(Arc::clone(&metrics)),
        metrics,
        rx,
    )
}

/// The snapshot as `field -> value`. Serde names the fields, so a renamed
/// counter arrives here renamed rather than silently missing.
fn as_map(snapshot: &MetricsSnapshot) -> serde_json::Map<String, serde_json::Value> {
    match serde_json::to_value(snapshot).expect("MetricsSnapshot serialises") {
        serde_json::Value::Object(map) => map,
        other => panic!("MetricsSnapshot is not a JSON object: {other:?}"),
    }
}

/// Fields whose value differs from a zeroed snapshot, with the new value.
fn moved_from_zero(snapshot: &MetricsSnapshot) -> Vec<(String, u64)> {
    let map = as_map(snapshot);
    // Proof of execution: the instrument parsed a snapshot, not an empty
    // object. An empty map would report "nothing moved" for every arm below.
    assert!(
        map.len() > 50,
        "parsed only {} fields out of MetricsSnapshot — the shape moved",
        map.len()
    );
    map.iter()
        .filter_map(|(name, value)| {
            // TASK-387: `tx_by_ctx` serialises as a map of the mechanisms
            // that sent anything, so an empty map is its zero.
            let n = match value {
                serde_json::Value::Object(sent) => sent.len() as u64,
                _ => value
                    .as_u64()
                    .unwrap_or_else(|| panic!("field `{name}` is not a u64: {value}")),
            };
            (n != 0).then(|| (name.clone(), n))
        })
        .collect()
}

#[test]
fn every_link_pq_counter_moves_the_field_it_names_and_no_other() {
    let mut named: BTreeSet<&str> = BTreeSet::new();
    for (counter, field) in ROUTES {
        let (sink, metrics, _rx) = fresh_sink();
        sink.note_link_pq(*counter);
        let moved = moved_from_zero(&metrics.snapshot());
        assert_eq!(
            moved.len(),
            1,
            "{counter:?} moved {moved:?} instead of exactly one field"
        );
        assert_eq!(
            moved[0].0, *field,
            "{counter:?} landed on `{}`, not on `{field}`",
            moved[0].0
        );
        assert_eq!(
            moved[0].1, 1,
            "{counter:?} moved `{field}` by {}",
            moved[0].1
        );
        assert!(
            named.insert(*field),
            "`{field}` is claimed by two counters — one of them has no field of its own"
        );
    }
    assert_eq!(
        named.len(),
        ROUTES.len(),
        "{} counters share {} fields",
        ROUTES.len(),
        named.len()
    );
}

#[test]
fn a_count_of_zero_moves_nothing() {
    // The early return guards every arm at once, so its loss would be a
    // silent `+0` everywhere rather than a failure at one call site.
    let (sink, metrics, _rx) = fresh_sink();
    for (counter, _) in ROUTES {
        sink.note_link_pq_n(*counter, 0);
    }
    assert_eq!(
        moved_from_zero(&metrics.snapshot()),
        Vec::new(),
        "a zero count incremented a counter"
    );
}

#[test]
fn every_production_arm_has_a_case_in_this_file() {
    // The anchor is the function, not `match counter {`: `event_sink.rs`
    // holds more than one match on a value of that name, and the first of
    // them belongs to another counter family. An anchor that resolves to two
    // places is how a guard ends up watching the wrong pair, so its
    // uniqueness is asserted rather than assumed.
    const ANCHOR: &str = "fn note_link_pq_n";
    assert_eq!(
        EVENT_SINK_RS.matches(ANCHOR).count(),
        1,
        "`{ANCHOR}` no longer names exactly one place in event_sink.rs"
    );
    let after = EVENT_SINK_RS
        .split_once(ANCHOR)
        .expect("`note_link_pq_n` was not found — this arm parses nothing")
        .1
        .split_once("match counter {")
        .expect("the match of `note_link_pq_n` was not found — this arm parses nothing")
        .1;
    let body = after
        .split_once("};")
        .expect("the end of the match was not found")
        .0;
    // Whitespace is stripped whole: rustfmt breaks a long arm across lines,
    // and a line-by-line parse would understate the count.
    let dense: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let produced: BTreeSet<String> = dense
        .split(',')
        .filter_map(|arm| arm.split_once("=>&m."))
        .map(|(_, field)| field.to_string())
        .collect();
    assert!(
        produced.len() > 20,
        "parsed only {} arms out of the production match — its shape moved",
        produced.len()
    );

    let listed: BTreeSet<String> = ROUTES.iter().map(|(_, f)| (*f).to_string()).collect();
    let unwatched: Vec<_> = produced.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&produced).collect();
    assert!(
        unwatched.is_empty(),
        "production counts these fields, and no case here reads them: {unwatched:?}"
    );
    assert!(
        stale.is_empty(),
        "this file names fields production no longer counts: {stale:?}"
    );
}

#[test]
fn resource_and_pq_sink_methods_land_on_the_fields_they_name() {
    let (sink, metrics, _rx) = fresh_sink();
    sink.note_pq_respond_budget_exhausted();
    sink.note_resource_rx_accepted(3);
    // Distinct values on purpose: a swapped pair of same-typed byte counts is
    // invisible both to the compiler and to an assert that reuses one number.
    sink.note_resource_rx_footprint(7, 9_000);

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.pq_respond_budget_exhausted, 1);
    assert_eq!(snapshot.resource_rx_accepted, 3);
    assert_eq!(snapshot.resource_rx_markup_bytes_max, 7);
    assert_eq!(snapshot.resource_rx_declared_bytes_max, 9_000);

    // `fetch_max`, not `store`: a smaller later footprint must not erase the
    // peak, or the snapshot at the end of a run would read as the last
    // session rather than the worst one.
    sink.note_resource_rx_footprint(1, 5);
    // The zero guard is a no-op, not a reset.
    sink.note_resource_rx_accepted(0);

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.resource_rx_markup_bytes_max, 7);
    assert_eq!(snapshot.resource_rx_declared_bytes_max, 9_000);
    assert_eq!(snapshot.resource_rx_accepted, 3);
}
