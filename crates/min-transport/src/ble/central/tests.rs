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
