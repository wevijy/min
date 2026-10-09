// SPDX-License-Identifier: Apache-2.0
//! `RELAY-DOES-NOT-CHECK-MTU`: the composition of [`Transport::mtu`] across the arms.
//!
//! The method was introduced as a seam for the drop decision on the relay (today it measures
//! with the global RNS constant 499 B, and on 2026-09-01 it already took down group
//! delivery. The consumer of the seam lives in `min-node` and is switched over in a separate
//! step; here the RULE is pinned, because it is non-obvious and easy to
//! "fix" back.
//!
//! The rule: in `MultiTransport` an unknown cap **zeroes** the answer, rather than
//! dropping out of the minimum — unlike the neighbouring `capacity_bps`. The relay
//! fan-out goes to all arms at once, so an arm that does not know its
//! cap makes the shared one unknown.

use min_transport::ble::fragment::MAX_REASSEMBLY_BYTES;
use min_transport::{serve, start_ble_transport, Iface, MultiTransport, Transport};

/// 64 KiB, written out by hand: the test must not go to the same constant
/// that the code computes with.
const BLE_CEILING_BY_HAND: usize = 64 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_leg_makes_the_whole_answer_unknown() {
    assert_eq!(MAX_REASSEMBLY_BYTES, BLE_CEILING_BY_HAND);

    // Arm 1: one arm whose cap is known.
    let (ble_a, _port_a) = start_ble_transport();
    assert_eq!(
        ble_a.mtu(),
        Some(BLE_CEILING_BY_HAND),
        "BLE knows its ceiling: our own reassembler sets it, not the GATT MTU"
    );
    let only_known = MultiTransport::new(vec![Iface::Ble(ble_a)]);
    assert_eq!(only_known.mtu(), Some(BLE_CEILING_BY_HAND));

    // Arm 2: two known arms — the minimum, and it is really COMPUTED.
    // Both BLE arms give the same number, so the minimum here would not distinguish
    // "min" from "the first one found"; arm 3 distinguishes it.
    let (ble_b, _port_b) = start_ble_transport();
    let (ble_c, _port_c) = start_ble_transport();
    let both_known = MultiTransport::new(vec![Iface::Ble(ble_b), Iface::Ble(ble_c)]);
    assert_eq!(both_known.mtu(), Some(BLE_CEILING_BY_HAND));

    // Arm 3 — the rule itself: an arm that does not know the cap zeroes the answer.
    // TCP answers `None` on purpose: at the other end there may be a foreign
    // RNS node with a 500 B cap, and this does not follow from the arm's type.
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    assert_eq!(
        server.mtu(),
        None,
        "TCP has no right to name someone else's ceiling"
    );
    let (ble_d, _port_d) = start_ble_transport();
    let mixed = MultiTransport::new(vec![Iface::Ble(ble_d), Iface::Server(server)]);
    assert_eq!(
        mixed.mtu(),
        None,
        "a known leg has no right to answer for an unknown one: the fan-out would go to both"
    );

    // Execution proof: the rule is checked on BOTH outcomes — with all
    // known there is an answer, with one unknown there is none. A degenerate
    // implementation ("always None" or "always min of the known") does not satisfy
    // both arms at once.
}
