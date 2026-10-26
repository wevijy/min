// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use super::*;
use crate::ble::mock_gatt::mock_gatt_pair;

/// The Android peripheral routes its first chunk to a central the moment the
/// proof lands (`blePeerConnected`, then its TASK-395 card) and drops it if
/// that central's TX CCCD is not on yet (`egressToSubscribedCentralAllowed`).
/// TASK-459 field run: with TX subscribed after the proof, the Redmi's card
/// never arrived — 0 chunks in over 45 s. So TX is subscribed before the
/// proof, in both label orders.
#[tokio::test]
async fn tx_is_subscribed_before_the_proof_in_both_label_orders() {
    for label_order in [LabelOrder::BeforeChallenge, LabelOrder::AfterProof] {
        let pair = mock_gatt_pair(
            185,
            4096,
            CentralLinkConfig {
                label_order,
                ..Default::default()
            },
        );
        let ops = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let ops = pair.ops.lock().unwrap().clone();
                if ops.iter().any(|o| o == "subscribe Tx")
                    && ops.iter().any(|o| o == "write AuthPeerResponse")
                {
                    return ops;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{label_order:?}: handshake did not finish"));
        let at = |op: &str| ops.iter().position(|o| o == op).unwrap();
        assert!(
            at("subscribe Tx") < at("write AuthPeerResponse"),
            "{label_order:?}: {ops:?}"
        );
    }
}

/// TASK-476: the PC dials a phone it already holds under the phone's rotated
/// address. The phone's GATT server keeps one state per central address
/// (`serverLabelByAddr`), so the new connection reads the label of the held
/// link. Field (TASK-472): the challenge on it reset the phone's auth state
/// (`OUT_OF_ORDER`, 3 of 3) and the held link died; closing the new
/// connection instead fires the phone's per-address `state=0`, which also
/// drops the held link while the PC keeps it (the 14-minute stale link of
/// 08:16). So the held link is closed, the new connection waits for a fresh
/// label and runs the handshake: one link up, the other gone.
#[tokio::test]
async fn a_second_address_of_a_held_peer_leaves_one_link() {
    for label_order in [LabelOrder::BeforeChallenge, LabelOrder::AfterProof] {
        let mut pair = mock_gatt_pair(
            185,
            4096,
            CentralLinkConfig {
                label_order,
                ..Default::default()
            },
        );
        wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
            .await
            .unwrap_or_else(|| panic!("{label_order:?}: the first link did not come up"));

        let (second, ops) = pair.redial();
        let old_finished = tokio::time::timeout(Duration::from_secs(5), async {
            while !pair.link.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            old_finished.is_ok(),
            "{label_order:?}: the held link is still running"
        );
        let old = (&mut pair.link).await.expect("the held link panicked");
        assert!(
            matches!(old, Err(CentralLinkError::Superseded)),
            "{label_order:?}: {old:?}"
        );
        let up = wait_for(|| async {
            pair.a.peer_count().await == 1
                && pair.b.peer_count().await == 1
                && lock(&pair.hub_a).central_count() == 1
        })
        .await;
        let ops = ops.lock().unwrap().clone();
        assert!(
            up.is_some() && !second.is_finished(),
            "{label_order:?}: one link must be up on the new connection: a {} b {} centrals {} second finished {}, ops {ops:?}",
            pair.a.peer_count().await,
            pair.b.peer_count().await,
            lock(&pair.hub_a).central_count(),
            second.is_finished(),
        );
        assert_eq!(lock(&pair.hub_b).peripheral.len(), 1, "{label_order:?}");
        // The challenge went only after the label changed: at least two
        // IDENTITY reads before any handshake step.
        let first_step = ops.iter().position(|o| !o.starts_with("read")).unwrap();
        assert!(first_step >= 2, "{label_order:?}: {ops:?}");
        assert_eq!(
            ops.iter().filter(|o| *o == "write AuthChallenge").count(),
            1,
            "{label_order:?}: {ops:?}"
        );
        second.abort();
    }
}

/// TASK-476 AC#2, the half the mock reaches: a link the peer closes ends
/// `run_central_link`, and the backend's connection goes with it (the mock
/// drops it; `bluez::client::dial` disconnects the device once the link
/// returns). Our own close is the superseded link above.
#[tokio::test]
async fn a_link_the_peer_closes_ends_the_central_link() {
    let mut pair = mock_gatt_pair(185, 4096, CentralLinkConfig::default());
    wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
        .await
        .expect("the link did not come up");
    let gone = lock(&pair.hub_b)
        .peripheral
        .disconnect(&crate::ble::mock_gatt::MOCK_CENTRAL_ADDR.to_owned());
    assert!(gone.is_some(), "the peripheral had announced the link");
    let ended = tokio::time::timeout(Duration::from_secs(5), &mut pair.link).await;
    assert!(ended.is_ok(), "the central link outlived the peer's close");
    wait_for(|| async { pair.a.peer_count().await == 0 && lock(&pair.hub_a).central_count() == 0 })
        .await
        .expect("the central still counts the closed link");
}

/// Poll `cond` for up to 5 s; `Some(())` once it holds.
async fn wait_for<F, Fut>(mut cond: F) -> Option<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(5), async {
        while !cond().await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .ok()
}
