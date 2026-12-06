// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use super::*;

const PEER_A: Label = [0xA1; crate::ble::profile::LABEL_LEN];
const PEER_B: Label = [0xB2; crate::ble::profile::LABEL_LEN];

/// A hub with a central link to each of `PEER_A` and `PEER_B`, its pump
/// running; the lanes' receivers are handed back.
fn two_links() -> (
    mpsc::Sender<BleOutbound>,
    mpsc::Receiver<BleOutbound>,
    mpsc::Receiver<BleOutbound>,
) {
    let hub = RadioHub::<String>::default().shared();
    let (lane_a, rx_a) = mpsc::channel(LINK_LANE_DEPTH);
    let (lane_b, rx_b) = mpsc::channel(LINK_LANE_DEPTH);
    assert!(lock(&hub).claim_central(PEER_A, lane_a));
    assert!(lock(&hub).claim_central(PEER_B, lane_b));
    let (out_tx, out_rx) = mpsc::channel(4 * LINK_LANE_DEPTH);
    tokio::spawn(run_outbound_pump(out_rx, hub));
    (out_tx, rx_a, rx_b)
}

/// TASK-587 p.3 (TASK-640): one pump serves every link, and it used to
/// wait on a full lane with no bound. A link whose writes never finish
/// filled its lane, the pump stopped, and every other peer stopped with it.
/// Here no one reads peer A's lane: after more chunks to A than its lane
/// holds, one chunk to B must still arrive.
#[tokio::test]
async fn a_slow_ble_link_does_not_stall_the_others() {
    let (out_tx, _rx_a, mut rx_b) = two_links();
    let to_a = LINK_LANE_DEPTH + 4;
    for i in 0..to_a {
        out_tx
            .send(BleOutbound::unaccounted(PEER_A, vec![i as u8]))
            .await
            .unwrap();
    }
    out_tx
        .send(BleOutbound::unaccounted(PEER_B, vec![0xBB]))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .expect("B's chunk is held behind A's full lane")
        .expect("B's lane closed");
    assert_eq!(got.chunk, vec![0xBB]);
}

/// The other half: a link that is slow but drains loses nothing. Its
/// reader takes one chunk per 20 ms, well inside [`LANE_SEND_WAIT`], and
/// every chunk of a burst three lanes deep arrives, in order.
#[tokio::test]
async fn a_link_that_drains_slowly_loses_no_chunk() {
    let (out_tx, mut rx_a, _rx_b) = two_links();
    let burst = 3 * LINK_LANE_DEPTH;
    let reader = tokio::spawn(async move {
        let mut seen = Vec::new();
        while seen.len() < burst {
            match tokio::time::timeout(Duration::from_secs(5), rx_a.recv()).await {
                Ok(Some(out)) => seen.push(out.chunk[0]),
                _ => break,
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        seen
    });
    for i in 0..burst {
        out_tx
            .send(BleOutbound::unaccounted(PEER_A, vec![i as u8]))
            .await
            .unwrap();
    }
    let seen = reader.await.unwrap();
    assert_eq!(seen, (0..burst as u8).collect::<Vec<_>>());
}
