// SPDX-License-Identifier: Apache-2.0
//! `BLE-SEND-ERROR-REASON-LOST`: three different reasons for a send refusal were
//! returned to the caller as one `ErrorKind::BrokenPipe` with the text
//! "BLE outbound closed".
//!
//! The cost is not cosmetic. The reasons are cured differently, and on an error this must be
//! visible WITHOUT reading the logs:
//!   * the queue does not drain — the congestion is temporary, a retry makes sense;
//!   * the radio dropped off — there is nothing to retry until a reconnect;
//!   * the packet is longer than the whole queue — it will never fit, a retry is pointless.
//!
//! Class — "the instrument exists, but its readings mean nothing": the refusal was visible,
//! but indistinguishable, so the caller could not choose the behaviour.
//!
//! The discriminator is `ErrorKind`, not the text: nobody programs against the text.

use min_identity::ADDRESS_LEN;
use min_transport::ble::transport_handle::BLE_OUTBOUND_QUEUE_DEPTH;
use min_transport::ble::HEADER_SIZE;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, BleTransportHandle, Transport, TransportAddr,
};
use std::io::ErrorKind;
use std::time::Duration;

const TEST_MTU: u16 = 185;
const PAYLOAD: usize = TEST_MTU as usize - HEADER_SIZE;

async fn connected(peer: [u8; ADDRESS_LEN]) -> (BleTransportHandle, BleRadioPort) {
    let (h, port) = start_ble_transport();
    port.inbound_tx
        .send(BleInbound::PeerConnected {
            peer,
            mtu: TEST_MTU,
        })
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

/// A packet longer than the whole queue: there are more slots than exist in total, which will
/// never be freed. The refusal must be immediate and permanent — `InvalidInput`,
/// not "retry later".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packet_longer_than_the_whole_queue_is_permanent_refusal() {
    let peer = [0x51; ADDRESS_LEN];
    let (h, _port) = connected(peer).await;

    let too_big = vec![0x01; PAYLOAD * (BLE_OUTBOUND_QUEUE_DEPTH + 1)];
    let err = h
        .send_to(TransportAddr::Ble(peer), too_big)
        .await
        .expect_err("пакет длиннее всей очереди обязан отказать");

    assert_eq!(
        err.kind(),
        ErrorKind::InvalidInput,
        "постоянный отказ по свойству пакета обязан отличаться от заторов"
    );
}

/// The radio dropped off (the outbound receiver is closed) ⇒ `BrokenPipe`. There is nothing
/// to retry until a reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dead_radio_is_broken_pipe() {
    let peer = [0x52; ADDRESS_LEN];
    let (h, port) = connected(peer).await;

    // The outbound receiver is closed, the inbound is held — otherwise the peer would "disconnect"
    // itself and we would measure NotConnected instead of the cause of the send refusal.
    let _keep = port.inbound_tx;
    drop(port.outbound_rx);

    let err = h
        .send_to(TransportAddr::Ble(peer), vec![0x02; PAYLOAD])
        .await
        .expect_err("закрытый outbound обязан отказать");

    assert_eq!(
        err.kind(),
        ErrorKind::BrokenPipe,
        "мёртвое радио — это BrokenPipe, а не временный затор"
    );
}

/// The queue is full and does not drain ⇒ `TimedOut`: the congestion is TEMPORARY, so
/// this is the only one of the three reasons for which a retry makes sense.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_queue_is_timed_out_not_broken_pipe() {
    let peer = [0x53; ADDRESS_LEN];
    let (h, _port) = connected(peer).await;

    for _ in 0..BLE_OUTBOUND_QUEUE_DEPTH {
        h.send_to(TransportAddr::Ble(peer), vec![0x03; PAYLOAD])
            .await
            .expect("набивка обязана влезать, пока есть места");
    }

    let err = h
        .send_to(TransportAddr::Ble(peer), vec![0x04; PAYLOAD])
        .await
        .expect_err("в полную несливающуюся очередь пакет не влезет");

    assert_eq!(
        err.kind(),
        ErrorKind::TimedOut,
        "временный затор обязан читаться как «повторяй», а не как «радио умерло»"
    );
}

/// The property itself, for which the change was made: the three reasons give three
/// DIFFERENT `ErrorKind`s. Without this arm each test separately would pass even
/// on the old code, if someone had chosen the same variant for all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_three_reasons_are_pairwise_distinguishable() {
    let (h1, _p1) = connected([0x61; ADDRESS_LEN]).await;
    let too_long = h1
        .send_to(
            TransportAddr::Ble([0x61; ADDRESS_LEN]),
            vec![0x01; PAYLOAD * (BLE_OUTBOUND_QUEUE_DEPTH + 1)],
        )
        .await
        .unwrap_err()
        .kind();

    let (h2, p2) = connected([0x62; ADDRESS_LEN]).await;
    let _keep = p2.inbound_tx;
    drop(p2.outbound_rx);
    let radio_gone = h2
        .send_to(TransportAddr::Ble([0x62; ADDRESS_LEN]), vec![0x02; PAYLOAD])
        .await
        .unwrap_err()
        .kind();

    let (h3, _p3) = connected([0x63; ADDRESS_LEN]).await;
    for _ in 0..BLE_OUTBOUND_QUEUE_DEPTH {
        h3.send_to(TransportAddr::Ble([0x63; ADDRESS_LEN]), vec![0x03; PAYLOAD])
            .await
            .unwrap();
    }
    let stalled = h3
        .send_to(TransportAddr::Ble([0x63; ADDRESS_LEN]), vec![0x04; PAYLOAD])
        .await
        .unwrap_err()
        .kind();

    let kinds = [too_long, radio_gone, stalled];
    for (i, a) in kinds.iter().enumerate() {
        for b in kinds.iter().skip(i + 1) {
            assert_ne!(
                a, b,
                "причины обязаны различаться попарно: {kinds:?} — иначе \
                 вызывающий по-прежнему не может выбрать поведение"
            );
        }
    }
}
