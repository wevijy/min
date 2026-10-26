// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use super::*;
use std::sync::Arc;

use crate::ble::mock_gatt::{mock_gatt_pair, GattOps};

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
/// link. Field (TASK-472): the challenge on it reset the phone's state and
/// the held link died (`OUT_OF_ORDER`, 3 of 3). The new connection is now
/// dropped after the IDENTITY read, with nothing sent to it.
///
/// What follows is the peripheral's: this mock, like the phone, keeps its
/// state per address, so the newcomer's disconnect forgets the held link
/// too. The mock also closes its TX stream, so the held link ends and
/// nothing is left half open. The phone does not close that stream, so in
/// the field the PC keeps a link the phone forgot (TASK-472 AC#2, phone
/// side).
#[tokio::test]
async fn a_second_address_of_a_held_peer_gets_no_handshake_step() {
    for label_order in [LabelOrder::BeforeChallenge, LabelOrder::AfterProof] {
        let pair = mock_gatt_pair(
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
        let second = tokio::time::timeout(Duration::from_secs(5), second)
            .await
            .unwrap_or_else(|_| panic!("{label_order:?}: the new connection is still running"))
            .expect("the new connection panicked");
        let ops = ops.lock().unwrap().clone();
        assert!(
            matches!(second, Err(CentralLinkError::LabelHeld)),
            "{label_order:?}: {second:?}"
        );
        assert_eq!(
            ops,
            ["read Identity"],
            "{label_order:?}: nothing sent to the newcomer"
        );
        wait_for(|| async {
            pair.a.peer_count().await == 0
                && pair.b.peer_count().await == 0
                && lock(&pair.hub_a).central_count() == 0
        })
        .await
        .unwrap_or_else(|| panic!("{label_order:?}: a half-open link is left"));
        assert!(lock(&pair.hub_b).peripheral.is_empty(), "{label_order:?}");
    }
}

/// TASK-476 AC#2, the half the mock reaches: a link the peer closes ends
/// `run_central_link`, and the backend's connection goes with it (the mock
/// drops it; `bluez::client::dial` disconnects the device once the link
/// returns). Our own close of a newcomer is in the tests above.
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

/// TASK-476 security review: the IDENTITY label is an unauthenticated read
/// in clear on the air, and the BLE auth signs with one-off pairs, so no
/// handshake step binds it to the peer. A device nearby that overheard the
/// label of a held link can advertise Min, get dialled and present that
/// label. It must not cost the held link: only the newcomer is closed, and
/// before it is sent anything.
#[tokio::test]
async fn a_newcomer_presenting_the_held_label_leaves_the_held_link_up() {
    let pair = mock_gatt_pair(185, 4096, CentralLinkConfig::default());
    wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
        .await
        .expect("the held link did not come up");
    let held = lock(&pair.hub_b)
        .peripheral
        .read_identity(&crate::ble::mock_gatt::MOCK_CENTRAL_ADDR.to_owned(), 0, 185)
        .expect("the held link's label");
    let ops = GattOps::default();
    let replay = pair.central_link(ReplayGatt {
        label: held,
        ops: Arc::clone(&ops),
        _auth: Vec::new(),
    });

    let newcomer = tokio::time::timeout(Duration::from_secs(2), replay).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ops = ops.lock().unwrap().clone();
    assert!(
        !pair.link.is_finished(),
        "the held link was closed by an unauthenticated label: newcomer {newcomer:?}, ops {ops:?}"
    );
    assert_eq!(pair.a.peer_count().await, 1);
    assert_eq!(pair.b.peer_count().await, 1);
    assert_eq!(lock(&pair.hub_a).central_count(), 1);
    assert!(
        matches!(newcomer, Ok(Ok(Err(CentralLinkError::LabelHeld)))),
        "the newcomer must be refused at once: {newcomer:?}"
    );
    assert_eq!(
        ops,
        ["read Identity", "dropped"],
        "nothing sent to the newcomer"
    );
}

/// A peripheral that answers IDENTITY with a replayed label and never
/// answers the challenge.
struct ReplayGatt {
    label: Vec<u8>,
    ops: GattOps,
    /// The AUTH_RESPONSE senders, kept so the channels never close.
    _auth: Vec<mpsc::Sender<Vec<u8>>>,
}

impl Drop for ReplayGatt {
    fn drop(&mut self) {
        self.ops.lock().unwrap().push("dropped".into());
    }
}

impl CentralGatt for ReplayGatt {
    fn att_mtu(&self) -> u16 {
        185
    }

    async fn read(&mut self, ch: GattChar) -> Result<Vec<u8>, GattError> {
        self.ops.lock().unwrap().push(format!("read {ch:?}"));
        Ok(self.label.clone())
    }

    async fn write(&mut self, ch: GattChar, _value: &[u8]) -> Result<(), GattError> {
        self.ops.lock().unwrap().push(format!("write {ch:?}"));
        Ok(())
    }

    async fn subscribe(&mut self, ch: GattChar) -> Result<mpsc::Receiver<Vec<u8>>, GattError> {
        self.ops.lock().unwrap().push(format!("subscribe {ch:?}"));
        let (tx, rx) = mpsc::channel(1);
        self._auth.push(tx);
        Ok(rx)
    }

    async fn open_data(&mut self) -> Result<usize, GattError> {
        Ok(4096)
    }

    async fn write_data(&mut self, _chunk: &[u8]) -> Result<(), GattError> {
        Ok(())
    }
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
