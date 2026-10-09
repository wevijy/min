// SPDX-License-Identifier: Apache-2.0
//! `BLE-OUTBOUND-QUEUE-SHARED-PEER-CONTROLLED-MTU`: the "core → radio" queue is one
//! for all peers, and how many slots ONE packet will occupy is set by the GATT-MTU
//! declared by the neighbour.
//!
//! A correction to the record's premise: `BleRadioManager` has no queue. Its `startOutboundPump`
//! (`BleRadioManager.kt:211-247`) pulls one chunk at a time via long-poll
//! `recvBleOutbound` and writes it fire-and-forget (`writeCharacteristic` /
//! `notifyCharacteristicChanged`, `:250-284`) — a grep of the file finds neither
//! `ArrayDeque`, nor `Channel`, nor any other accumulator. The queue is exactly one and lives
//! in Rust: `mpsc::channel::<BleOutbound>(BLE_OUTBOUND_QUEUE_DEPTH)`
//! (`ble/transport_handle.rs`). The mechanism does not go away, but it is fixed on the
//! Rust side.
//!
//! **The cure — a reserve per peer** (the decision of 2026-09-01, after the measurement
//! below named the cost of inaction as a number). Behind each neighbour stands
//! a share of the shared queue, computed from the NUMBER OF ACTIVE PEERS; a neighbour that declared
//! a small MTU can no longer take others' slots. The price was accepted knowingly and
//! was also measured — `the_reserve_costs_the_ceiling_and_the_number_is_named`.
//!
//! What the reserve does NOT cure: the `fanout` walk order is still from the `HashMap`, i.e.
//! on refusal it is undefined who refuses first. After the reserve this is no longer
//! about fairness (each has its own share regardless of order), only about the
//! order of diagnostics.

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::{
    BLE_OUTBOUND_QUEUE_DEPTH, PER_PEER_RESERVE, WORST_CHUNKS_PER_PACKET,
};
use min_transport::ble::HEADER_SIZE;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, Transport, TransportAddr, DEFAULT_BLE_MTU,
    MAX_BLE_MTU, MAX_BLE_PEERS, MIN_BLE_MTU,
};
use std::time::Duration;

const PEER: [u8; ADDRESS_LEN] = [0x91; ADDRESS_LEN];
/// The Reticulum packet ceiling.
const PACKET_LEN: usize = 500;
/// Today's numbers, written out BY HAND, not taken from the constants
/// the code computes with: a test following a constant does not fail when it changes.
/// They are checked against it in [`the_budget_numbers_are_what_we_think`].
const WORST_CHUNKS_BY_HAND: usize = 28;
const QUEUE_DEPTH_BY_HAND: usize = 896;

/// A literal tripwire for the whole file. A separate test, not a preamble in each:
/// the thing checked is the same, but it must fail with a single clear diagnosis.
#[test]
fn the_budget_numbers_are_what_we_think() {
    assert_eq!(MIN_BLE_MTU, 23);
    assert_eq!(DEFAULT_BLE_MTU, 185);
    assert_eq!(MAX_BLE_MTU, 517);
    assert_eq!(MAX_BLE_PEERS, 32);
    // 500 B at payload 23−5=18 ⇒ 28 fragments.
    assert_eq!(PACKET_LEN.div_ceil(MIN_BLE_MTU as usize - HEADER_SIZE), 28);
    assert_eq!(WORST_CHUNKS_PER_PACKET, WORST_CHUNKS_BY_HAND);
    // The reserve — one worst packet for each of 32 peers ⇒ 32×28 = 896.
    assert_eq!(PER_PEER_RESERVE, WORST_CHUNKS_BY_HAND);
    assert_eq!(BLE_OUTBOUND_QUEUE_DEPTH, QUEUE_DEPTH_BY_HAND);
    assert_eq!(MAX_BLE_PEERS * WORST_CHUNKS_BY_HAND, QUEUE_DEPTH_BY_HAND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_packet_at_the_worst_legal_mtu_claims_a_named_share_of_the_shared_queue() {
    let (handle, port) = start_ble_transport();
    let BleRadioPort {
        inbound_tx,
        mut outbound_rx,
    } = port;
    inbound_tx
        .send(BleInbound::PeerConnected {
            peer: PEER,
            mtu: MIN_BLE_MTU,
        })
        .await
        .unwrap();
    for _ in 0..200 {
        if handle.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(handle.peer_count().await, 1, "peer did not register");

    handle
        .send_to(TransportAddr::Ble(PEER), vec![0xAB; PACKET_LEN])
        .await
        .expect("the empty queue must accept the packet");

    // Execution evidence: we count the chunks that actually went out, not "did not crash".
    let mut queued = 0usize;
    while let Ok(Some(out)) =
        tokio::time::timeout(Duration::from_millis(200), outbound_rx.recv()).await
    {
        assert_eq!(out.to, PEER);
        queued += 1;
    }
    assert_eq!(queued, WORST_CHUNKS_BY_HAND);

    // The actual bound: the worst legal packet must fit into the share of
    // ONE peer with the full set of neighbours. If it did not fit, the reserve would become
    // a ban on sending rather than a guarantee of room.
    assert!(
        queued <= PER_PEER_RESERVE,
        "worst packet of {queued} chunks does not fit in the peer share {PER_PEER_RESERVE}"
    );
}

/// The reserve: **no neighbour loses a frame because of another's MTU**.
///
/// Instrument: three peers, one broadcast, no one drains the queue (the radio is silent —
/// this is precisely the worst legal case). It counts to how many peers the frame really
/// went out, not "did not crash".
///
/// Before the reserve, the same instrument on this same scene gave **2 of 3** (56 of 64 slots
/// were taken by the first two, the third needed 28 more) — measurement of 2026-09-01; it was
/// the red arm of this fix.
///
/// A counterfactual arm is mandatory and stands next to it: the same trio at the default
/// MTU. It separates "the reserve works" from "there are simply more slots": the
/// chunk counts in the queue differ between the arms (84 vs 9): the scene tells MTUs apart, while a
/// degenerate "always yes to everyone" would satisfy both equally.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_connected_peer_keeps_its_reserved_share_of_the_queue() {
    /// At the default MTU 185 the same packet is 3 chunks.
    const DEFAULT_CHUNKS_PER_PACKET: usize = 3;
    assert_eq!(
        PACKET_LEN.div_ceil(DEFAULT_BLE_MTU as usize - HEADER_SIZE),
        DEFAULT_CHUNKS_PER_PACKET
    );

    // Arm 1: the worst legal MTU — exactly the case on which it broke.
    let (sent_worst, queued_worst, dropped_worst) = broadcast_to_three(MIN_BLE_MTU).await;
    assert_eq!(
        sent_worst, 3,
        "the frame must go to ALL three: each has its own reserve"
    );
    assert_eq!(
        queued_worst,
        3 * WORST_CHUNKS_BY_HAND,
        "execution reference: this many chunks actually landed in the queue"
    );
    assert_eq!(dropped_worst, 0, "there must be no short-changed ones");

    // Arm 2 (counterfactual): the same packet, the same three peers, default MTU.
    let (sent_default, queued_default, dropped_default) = broadcast_to_three(DEFAULT_BLE_MTU).await;
    assert_eq!(
        sent_default, 3,
        "with default MTU there must be no short-changed ones"
    );
    assert_eq!(queued_default, 3 * DEFAULT_CHUNKS_PER_PACKET);
    assert_eq!(dropped_default, 0);
}

/// Raise a transport with three peers of one `mtu`, broadcast one packet, and
/// return `(to whom it went, how many chunks are in the queue, how many drops)`.
///
/// The queue is drained **after** the broadcast: during it the radio must
/// stay silent, otherwise what would be measured is the drain pace, not the queue share.
async fn broadcast_to_three(mtu: u16) -> (usize, usize, u64) {
    let (handle, port) = start_ble_transport();
    let BleRadioPort {
        inbound_tx,
        mut outbound_rx,
    } = port;

    let peers: [[u8; ADDRESS_LEN]; 3] = [
        [0xA1; ADDRESS_LEN],
        [0xB2; ADDRESS_LEN],
        [0xC3; ADDRESS_LEN],
    ];
    for peer in peers {
        inbound_tx
            .send(BleInbound::PeerConnected { peer, mtu })
            .await
            .unwrap();
    }
    for _ in 0..200 {
        if handle.peer_count().await == peers.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        handle.peer_count().await,
        peers.len(),
        "not all peers registered — nothing to measure"
    );

    let sent = handle.broadcast(vec![0xCD; PACKET_LEN]).await;

    let mut queued = 0usize;
    while let Ok(Some(_)) =
        tokio::time::timeout(Duration::from_millis(200), outbound_rx.recv()).await
    {
        queued += 1;
    }
    (sent, queued, handle.dropped_frames())
}

/// **The price of the reserve, named as a number.** The reserve must cost the ceiling of total
/// deliveries — otherwise it is not a reserve, but just an enlarged queue.
///
/// The scene is chosen so that the price is visible in ONE run, without a second
/// build: two neighbours with DIFFERENT appetites. `slow` at minimum MTU takes 28
/// slots per frame, `fast` at maximum MTU — 1. The share is the same for both
/// (`BLE_OUTBOUND_QUEUE_DEPTH / 2` = 448), so `slow` fills its own in
/// 16 frames, while `fast` spends 16 slots over the same 16 frames.
///
/// Further on lies the price: at frame 17 `slow` gets a refusal, **although the queue has
/// more free than it needs**. Without the reserve this frame would have gone out — the ceiling
/// of `slow` would be 896/28 = 32 frames instead of 16. That is what was paid for, and
/// it was paid knowingly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reserve_costs_the_ceiling_and_the_number_is_named() {
    const SLOW: [u8; ADDRESS_LEN] = [0xD4; ADDRESS_LEN];
    const FAST: [u8; ADDRESS_LEN] = [0xE5; ADDRESS_LEN];
    /// The share with two connected neighbours.
    const SHARE_OF_TWO: usize = QUEUE_DEPTH_BY_HAND / 2;
    /// How many worst-case frames fit into the share: 448 / 28.
    const SLOW_CEILING_UNDER_RESERVE: usize = SHARE_OF_TWO / WORST_CHUNKS_BY_HAND;
    /// How many of them would have gone out, had the whole queue been the ceiling: 896 / 28.
    const SLOW_CEILING_WITHOUT_RESERVE: usize = QUEUE_DEPTH_BY_HAND / WORST_CHUNKS_BY_HAND;

    assert_eq!(SHARE_OF_TWO, 448);
    assert_eq!(SLOW_CEILING_UNDER_RESERVE, 16);
    assert_eq!(SLOW_CEILING_WITHOUT_RESERVE, 32);
    // At maximum MTU a packet is one chunk; without this, "the appetites differ" would be
    // a word, not a property of the scene.
    assert_eq!(PACKET_LEN.div_ceil(MAX_BLE_MTU as usize - HEADER_SIZE), 1);

    let (handle, port) = start_ble_transport();
    let BleRadioPort {
        inbound_tx,
        mut outbound_rx,
    } = port;
    for (peer, mtu) in [(SLOW, MIN_BLE_MTU), (FAST, MAX_BLE_MTU)] {
        inbound_tx
            .send(BleInbound::PeerConnected { peer, mtu })
            .await
            .unwrap();
    }
    for _ in 0..200 {
        if handle.peer_count().await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(handle.peer_count().await, 2, "the scene did not assemble");

    // The radio is silent the whole cycle: the queue does not empty between frames, and this
    // is precisely what makes the reserve observable.
    let mut rounds_with_both = 0usize;
    let mut first_partial_round = None;
    for round in 1..=SLOW_CEILING_UNDER_RESERVE + 1 {
        let sent = handle.broadcast(vec![0x5A; PACKET_LEN]).await;
        if sent == 2 {
            rounds_with_both += 1;
        } else if first_partial_round.is_none() {
            first_partial_round = Some((round, sent));
        }
    }

    // Execution evidence: the cycle really ran as many frames as it promised, and the refusal
    // happened NOT on the first one.
    assert_eq!(
        rounds_with_both, SLOW_CEILING_UNDER_RESERVE,
        "both peers received frames exactly as long as slow's share allowed"
    );
    assert_eq!(
        first_partial_round,
        Some((SLOW_CEILING_UNDER_RESERVE + 1, 1)),
        "on the 17th frame exactly one peer must refuse — slow, which took the share"
    );

    // And here is the price: how many slots stood free at the moment of refusal.
    let mut queued_slow = 0usize;
    let mut queued_fast = 0usize;
    while let Ok(Some(out)) =
        tokio::time::timeout(Duration::from_millis(200), outbound_rx.recv()).await
    {
        match out.to {
            SLOW => queued_slow += 1,
            FAST => queued_fast += 1,
            _ => panic!("chunk to unknown peer"),
        }
    }
    assert_eq!(
        queued_slow,
        SLOW_CEILING_UNDER_RESERVE * WORST_CHUNKS_BY_HAND,
        "slow took exactly its share, no more"
    );
    assert_eq!(
        queued_fast,
        SLOW_CEILING_UNDER_RESERVE + 1,
        "fast was not harmed: all its frames went out, including the 17th"
    );

    let free_at_refusal = QUEUE_DEPTH_BY_HAND - queued_slow - queued_fast;
    assert!(
        free_at_refusal >= WORST_CHUNKS_BY_HAND,
        "the cost is not reproduced: at the moment of refusal there were {free_at_refusal} free slots, \
         the frame needs {WORST_CHUNKS_BY_HAND} — if space was short, the old code would refuse as well, and \
         the reserve would have nothing to do with it"
    );
    // slow's ceiling is halved — and that is what was paid.
    assert_eq!(SLOW_CEILING_WITHOUT_RESERVE / SLOW_CEILING_UNDER_RESERVE, 2);
}
