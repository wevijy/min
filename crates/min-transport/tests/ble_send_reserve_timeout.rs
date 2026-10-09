// SPDX-License-Identifier: Apache-2.0
//! `BLE-SEND-RESERVE-TIMEOUT-MULTIPLIES-PER-FRAGMENT`: the `send_packet_to` doc block
//! promised "it cannot hang — each wait is bounded by `SEND_ENQUEUE_TIMEOUT`".
//! It was EACH wait that was bounded, not the call: the `timeout` sat inside the reserve
//! loop, one permit per fragment, so the upper bound of one
//! `send_to` was `chunks.len() × SEND_ENQUEUE_TIMEOUT`.
//!
//! Both handles are held by the neighbour: the fragment count is set by the GATT-MTU it declares
//! (at a minimum of 23 B the payload is 18 B, and a 500-byte packet is cut
//! into 28 chunks), and the drain pace is set by its connection interval, which per the spec
//! reaches up to 4 s. At such a pace **each individual `reserve` fits within
//! 5 s, i.e. the guard never fires**, and the sum hangs `node_loop`, which
//! waits for `send_to` directly in its loop.
//!
//! The scene is deterministic: virtual clock (`start_paused`) — the stall magnitude
//! does not depend on machine load.

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::BLE_OUTBOUND_QUEUE_DEPTH;
use min_transport::ble::HEADER_SIZE;
use min_transport::transport::SEND_ENQUEUE_TIMEOUT;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, Transport, TransportAddr, MIN_BLE_MTU,
};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The upper end of the BLE connection-interval range (`capacity_bps` doc block: 7.5 ms…4 s).
/// Less than [`SEND_ENQUEUE_TIMEOUT`] ⇒ the per-iteration timeout never fires.
const SLOW_DRAIN_PERIOD: Duration = Duration::from_secs(4);

const PEER: [u8; ADDRESS_LEN] = [0x77; ADDRESS_LEN];
/// The real ceiling of a Reticulum packet.
const PACKET_LEN: usize = 500;

#[tokio::test(start_paused = true)]
async fn one_send_to_is_bounded_by_one_timeout_not_by_the_fragment_count() {
    assert!(
        SLOW_DRAIN_PERIOD < SEND_ENQUEUE_TIMEOUT,
        "the scene is pointless if every single reserve already hits the timeout"
    );

    let (handle, port) = start_ble_transport();
    let BleRadioPort {
        inbound_tx,
        mut outbound_rx,
    } = port;

    // The neighbour declares the minimum spec GATT-MTU — the maximum number of fragments.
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

    let chunks_per_packet = PACKET_LEN.div_ceil(MIN_BLE_MTU as usize - HEADER_SIZE);
    assert_eq!(
        chunks_per_packet, 28,
        "the scene arithmetic diverged from the file"
    );

    // Fill the queue without draining anything: this many packets go out whole.
    let packet = vec![0xAB; PACKET_LEN];
    let addr = TransportAddr::Ble(PEER);
    let prefill = BLE_OUTBOUND_QUEUE_DEPTH / chunks_per_packet;
    assert_eq!(
        prefill, 32,
        "the queue holds not that many packets — the scene shifted"
    );
    for _ in 0..prefill {
        handle
            .send_to(addr, packet.clone())
            .await
            .expect("the empty queue must accept the packet");
    }

    // The radio drains one slot every SLOW_DRAIN_PERIOD.
    let drained = Arc::new(AtomicUsize::new(0));
    let drained_task = Arc::clone(&drained);
    let drain = tokio::spawn(async move {
        loop {
            tokio::time::sleep(SLOW_DRAIN_PERIOD).await;
            match outbound_rx.recv().await {
                Some(_) => {
                    drained_task.fetch_add(1, Ordering::Relaxed);
                }
                None => return,
            }
        }
    });

    // The third packet lacks free slots: it waits for the drain.
    let started = tokio::time::Instant::now();
    let err = handle
        .send_to(addr, packet.clone())
        .await
        .expect_err("the queue does not drain — the send must refuse, not go");
    let elapsed = started.elapsed();
    drain.abort();

    assert_eq!(
        err.kind(),
        ErrorKind::TimedOut,
        "a temporary jam ⇒ discriminator «retry later»"
    );
    // Execution evidence: the path DID wait (rather than refusing at once on
    // capacity), and the radio drained at least one slot in that time — so the individual
    // `reserve`s did fit within their timeout, and the old code would not have refused at all.
    assert!(
        elapsed >= SEND_ENQUEUE_TIMEOUT,
        "the wait did not run: {elapsed:?}"
    );
    assert!(
        drained.load(Ordering::Relaxed) >= 1,
        "the scene drained no slot — the individual reserve hit the timeout"
    );
    // The actual bound: ONE timeout per call, not 28.
    assert!(
        elapsed < SEND_ENQUEUE_TIMEOUT * 2,
        "the send_to upper bound multiplied by the fragment count: {elapsed:?}"
    );
}
