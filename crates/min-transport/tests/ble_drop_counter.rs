// SPDX-License-Identifier: Apache-2.0
//! `QUEUE-2`: BLE answered [`Transport::dropped_frames`] with the default zero.
//!
//! The cost of this was not abstract. The Android production config is
//! `MultiTransport[Iface::Ble, Iface::Auto]`, and neither of the two implemented the method,
//! so `dropped_frames_per_iface()` returned `[0, 0]`
//! ALWAYS. This very number (which link is choking) was the reason the breakdown
//! was introduced: the sum answers "how many" but not "where", and the cure
//! for an overloaded TCP and for an overloaded BLE is different.
//!
//! The drops, meanwhile, were real and went to `trace!`, i.e. were not visible even
//! under `RUST_LOG=debug`. Zero without a discriminator reads as "there were no losses".

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::BLE_OUTBOUND_QUEUE_DEPTH;
use min_transport::ble::{BleFragmenter, BleReassembler, HEADER_SIZE};
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, BleTransportHandle, Iface, MultiTransport,
    Transport, TransportAddr,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Connect a peer and do NOT drain the outbound: the queue will fill up and start
/// dropping. We return `port` so that `inbound_tx` does not close —
/// otherwise the converter task would exit and the peer would "disconnect" by itself.
async fn handle_with_stalled_radio(peer: [u8; ADDRESS_LEN]) -> (BleTransportHandle, BleRadioPort) {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected { peer, mtu: 185 })
        .await
        .unwrap();
    for _ in 0..200 {
        if h.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.peer_count().await, 1, "peer не зарегистрировался");
    (h, port)
}

/// How many chunks the radio has already taken from the outbound — the sender's rendezvous
/// with the drain task.
type DrainedCount = Arc<AtomicU64>;

/// The same peer, but the radio drains the queue reliably — the control arm.
///
/// The drained counter is returned not for beauty. `broadcast` inside has not
/// a single yield point (`peers.read()` without a competitor returns
/// immediately, `try_send_packet_to` is synchronous), so a loop of a hundred sends
/// in a row outran the drain task everywhere it did not get a SEPARATE core.
/// The queue honestly overflowed, and the best-effort `broadcast` rightly refused —
/// the test failed, not the product. It reproduces deterministically under
/// `taskset -c 0`; on a loaded machine (11 parallel builds of the wave) —
/// roughly one red run out of ten.
async fn handle_with_draining_radio(peer: [u8; ADDRESS_LEN]) -> (BleTransportHandle, DrainedCount) {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected { peer, mtu: 185 })
        .await
        .unwrap();
    let keep_tx = port.inbound_tx;
    let mut out = port.outbound_rx;
    let drained: DrainedCount = Arc::new(AtomicU64::new(0));
    let drained_task = Arc::clone(&drained);
    tokio::spawn(async move {
        let _keep = keep_tx;
        while out.recv().await.is_some() {
            drained_task.fetch_add(1, Ordering::Relaxed);
        }
    });
    for _ in 0..200 {
        if h.peer_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(h.peer_count().await, 1, "peer не зарегистрировался");
    (h, drained)
}

/// Wait until the radio has taken everything sent. `yield_now` hands
/// control to the drain task explicitly, so the scene stops depending on
/// whether a free core was found for it.
async fn wait_until_drained(drained: &DrainedCount, expected: u64) {
    while drained.load(Ordering::Relaxed) < expected {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_counts_its_own_drops_when_the_radio_stops_draining() {
    let (h, _port) = handle_with_stalled_radio([0x21; ADDRESS_LEN]).await;
    assert_eq!(h.dropped_frames(), 0, "до отправок дропов быть не может");

    // We send deliberately more frames than the queue holds; `broadcast` is
    // a best-effort path, it does not wait for space, and drops the packet whole.
    // The number is taken FROM the queue depth, not a literal: the scene must
    // overflow it even after the depth was changed for the reserve
    // (`BLE-OUTBOUND-QUEUE-SHARED-PEER-CONTROLLED-MTU`) — the former 100 frames
    // after that stopped overflowing anything and the test would pass for nothing.
    let rounds = BLE_OUTBOUND_QUEUE_DEPTH + 36;
    let mut refused = 0usize;
    for _ in 0..rounds {
        if h.broadcast(vec![0xAB; 64]).await == 0 {
            refused += 1;
        }
    }

    // Execution evidence: a frame at MTU 185 is exactly one chunk, so the
    // refusals must be exactly as many as the frames by which we overshot
    // the depth. "> 0" would have missed a scene that overflowed by one.
    assert_eq!(
        refused,
        rounds - BLE_OUTBOUND_QUEUE_DEPTH,
        "сцена переполнила очередь не на столько кадров, на сколько собиралась"
    );
    assert_eq!(
        h.dropped_frames(),
        refused as u64,
        "счётчик обязан совпасть С ЧИСЛОМ отказов, а не просто быть ненулевым: \
         счётчик, срабатывающий не на то событие, иначе прошёл бы тест"
    );
}

/// The control arm. Without it "the counter is always 0" and "the counter is always > 0"
/// would look equally working.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_reports_zero_when_nothing_is_dropped() {
    let (h, drained) = handle_with_draining_radio([0x22; ADDRESS_LEN]).await;
    // A 64-byte packet at MTU 185 = exactly one chunk ⇒ after the i-th send
    // the radio had to take exactly i chunks.
    for sent in 1..=100u64 {
        assert_eq!(h.broadcast(vec![0xCD; 64]).await, 1);
        wait_until_drained(&drained, sent).await;
    }
    assert_eq!(
        h.dropped_frames(),
        0,
        "радио сливает очередь — отбрасывать нечего"
    );
}

/// The very number the breakdown was introduced for. Before the change this
/// assert could not have been written: both cells were default zeros.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_transport_breakdown_names_the_choking_iface() {
    let (stalled, _port) = handle_with_stalled_radio([0x31; ADDRESS_LEN]).await;
    let (healthy, drained) = handle_with_draining_radio([0x32; ADDRESS_LEN]).await;
    let mt = MultiTransport::new(vec![Iface::Ble(stalled), Iface::Ble(healthy)]);

    // As above: more rounds than the queue depth, otherwise the choked
    // link has nothing to choke on.
    for sent in 1..=(BLE_OUTBOUND_QUEUE_DEPTH as u64 + 36) {
        mt.broadcast(vec![0xEF; 64]).await;
        wait_until_drained(&drained, sent).await;
    }

    let per_iface = mt.dropped_frames_per_iface();
    assert_eq!(per_iface.len(), 2);
    assert!(
        per_iface[0] > 0,
        "захлебнувшийся iface обязан назваться, а не раствориться в сумме"
    );
    assert_eq!(
        per_iface[1], 0,
        "здоровый iface не должен получить чужие дропы"
    );
    assert_eq!(
        mt.dropped_frames(),
        per_iface.iter().sum::<u64>(),
        "сумма обязана сходиться с разбивкой"
    );
}

// ---------------------------------------------------------------------------
// `BLE-SEND-PACKET-TO-NOT-ATOMIC` — the addressed path (`send_to`) must put into
// outbound EITHER all fragments of the packet, OR none.
// ---------------------------------------------------------------------------

/// The MTU with which `handle_with_stalled_radio` registers the peer.
const TEST_MTU: u16 = 185;

/// The payload of one fragment at [`TEST_MTU`]: a packet of exactly such
/// length yields EXACTLY one chunk — convenient for filling the queue one slot at a time.
const PAYLOAD: usize = TEST_MTU as usize - HEADER_SIZE;

/// The number of fragments of the "big" packet in these scenes. Taken larger than the
/// free slots in the filled queue, and smaller than [`BLE_OUTBOUND_QUEUE_DEPTH`],
/// so that the refusal is due to occupancy, not to a principled impossibility of fitting.
const BIG_FRAGMENTS: usize = 10;

/// The radio's "wake-up" delay in the control arm. Noticeably less than
/// `SEND_ENQUEUE_TIMEOUT` (5 s) ⇒ the sender must sit it out rather than
/// refuse at once.
const RADIO_WAKEUP_DELAY: Duration = Duration::from_millis(100);

/// The `total` field of the fragment header (`[type:u8][seq:u16 BE][total:u16 BE]`)
/// — by it the chunks of different packets are distinguishable in the shared queue.
fn fragment_total(chunk: &[u8]) -> u16 {
    u16::from_be_bytes([chunk[3], chunk[4]])
}

/// Fill the outbound with single-fragment packets, leaving exactly `free` slots.
async fn fill_outbound_leaving(h: &BleTransportHandle, peer: [u8; ADDRESS_LEN], free: usize) {
    for _ in 0..(BLE_OUTBOUND_QUEUE_DEPTH - free) {
        h.send_to(TransportAddr::Ble(peer), vec![0x01; PAYLOAD])
            .await
            .expect("одно-фрагментный пакет обязан влезть в свободную очередь");
    }
}

/// The property itself: "all or nothing". Before the change `send_packet_to` sent
/// chunks one by one and did `return false` IN THE MIDDLE of the loop: the fragments already
/// placed stayed in the queue and went out on the air.
///
/// An assert on the EXACT number of chunks, not "fewer than 64": a break at any other
/// fragment is the same defect, and "just not a complete packet" would have missed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_send_to_leaves_not_one_fragment_behind_when_the_packet_does_not_fit() {
    let peer = [0x41; ADDRESS_LEN];
    let (h, mut port) = handle_with_stalled_radio(peer).await;

    let free = 4usize;
    fill_outbound_leaving(&h, peer, free).await;
    let filler = BLE_OUTBOUND_QUEUE_DEPTH - free;

    // BIG_FRAGMENTS chunks will not fit into the `free` free slots.
    let err = h
        .send_to(
            TransportAddr::Ble(peer),
            vec![0x02; PAYLOAD * BIG_FRAGMENTS],
        )
        .await
        .expect_err("пакет не помещается — send_to обязан отказать");
    // `BLE-SEND-ERROR-REASON-LOST`: here there was `BrokenPipe` — not because
    // the radio had broken, but because ALL the refusal reasons collapsed into it.
    // The radio here is alive, it just does not drain the queue ⇒ congestion is temporary,
    // and to the caller this reads as "retry later".
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(
        h.dropped_frames(),
        1,
        "отказ — это ОДИН дропнутый кадр, а не по дропу на каждый неушедший чанк"
    );

    let mut drained = Vec::new();
    while let Ok(o) = port.outbound_rx.try_recv() {
        drained.push(o);
    }
    assert_eq!(
        drained.len(),
        filler,
        "в очереди обязаны остаться только набивочные чанки: \
         отказавший пакет не имеет права оставить в эфире свой префикс"
    );
    assert!(
        drained.iter().all(|o| fragment_total(&o.chunk) == 1),
        "ни один чанк отказавшего пакета (total={BIG_FRAGMENTS}) не должен уехать"
    );
}

/// Why "all or nothing" is needed at all: a half-sent packet POISONS
/// the receiver's reassembler, rather than merely being lost.
///
/// `BleReassembler` keys the buffer by the pair `(sender, total)` and resets its
/// state only on a mismatch of `total`. The tail of a truncated packet
/// therefore survives the next packet of the SAME size, and after one packet
/// a chimera of halves of two different messages is assembled.
///
/// The scene deliberately runs the truncated remnant through the REAL `send_to`, not through
/// a prefix assembled by hand: the test must fail because of the sender.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_send_to_does_not_poison_the_peer_reassembler_with_a_half_sent_packet() {
    let peer = [0x42; ADDRESS_LEN];
    let (h, mut port) = handle_with_stalled_radio(peer).await;

    // One free slot with a two-fragment packet ⇒ a break exactly in the middle.
    fill_outbound_leaving(&h, peer, 1).await;
    let truncated = vec![0x11; PAYLOAD * 2];
    h.send_to(TransportAddr::Ble(peer), truncated)
        .await
        .expect_err("двух-фрагментный пакет в одно место не влезает");

    // Everything that would actually go out on the air from this packet.
    let mut leaked = Vec::new();
    while let Ok(o) = port.outbound_rx.try_recv() {
        if fragment_total(&o.chunk) == 2 {
            leaked.push(o.chunk);
        }
    }

    // The receiver's side: first a leak, then two whole packets of the same size.
    let mut reasm = BleReassembler::new();
    for chunk in &leaked {
        let _ = reasm.receive_fragment(chunk, peer);
    }
    let fragmenter = BleFragmenter::new(TEST_MTU);
    let second = vec![0x22; PAYLOAD * 2];
    let third = vec![0x33; PAYLOAD * 2];
    let mut assembled: Vec<Vec<u8>> = Vec::new();
    for packet in [&second, &third] {
        for fragment in fragmenter.fragment_packet(packet) {
            if let Ok(Some(done)) = reasm.receive_fragment(&fragment, peer) {
                assembled.push(done);
            }
        }
    }

    assert_eq!(
        assembled,
        vec![second, third],
        "получатель обязан собрать РОВНО два отправленных пакета; \
         хвост обрезанного склеивается со следующим в химеру, \
         которая проходит try_parse_packet как настоящий пакет"
    );
}

/// The control arm: proves that the first two tests are green not by chance, and
/// also guards against a "fix" via a bare `capacity() < len` check at the
/// start. `send_packet_to` is async and by construction assumes that the queue is
/// DRAINED during sending: turning the wait into an instant refusal is a regression
/// of useful behaviour, not a fix.
///
/// Passes both before and after the change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ble_send_to_still_waits_out_a_slow_radio_instead_of_refusing_outright() {
    let peer = [0x43; ADDRESS_LEN];
    let (h, port) = handle_with_stalled_radio(peer).await;

    // Zero free slots: a bare capacity check would refuse here at once.
    fill_outbound_leaving(&h, peer, 0).await;

    let keep_tx = port.inbound_tx;
    let mut out = port.outbound_rx;
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _keep = keep_tx;
        tokio::time::sleep(RADIO_WAKEUP_DELAY).await;
        let mut seen = Vec::new();
        while let Some(o) = out.recv().await {
            seen.push(o);
            if seen.len() == BLE_OUTBOUND_QUEUE_DEPTH + BIG_FRAGMENTS {
                break;
            }
        }
        let _ = seen_tx.send(seen);
    });

    h.send_to(
        TransportAddr::Ble(peer),
        vec![0x02; PAYLOAD * BIG_FRAGMENTS],
    )
    .await
    .expect("радио разгребло очередь в пределах SEND_ENQUEUE_TIMEOUT");

    let seen = seen_rx.await.expect("drain-задача обязана дособрать чанки");
    assert_eq!(
        seen.iter()
            .filter(|o| fragment_total(&o.chunk) == BIG_FRAGMENTS as u16)
            .count(),
        BIG_FRAGMENTS,
        "все фрагменты дождавшегося пакета обязаны уехать"
    );
    assert_eq!(
        h.dropped_frames(),
        0,
        "ожидание места не должно превращаться в отказ"
    );
}
