// SPDX-License-Identifier: Apache-2.0
use std::time::Duration;

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::ble::mock_gatt::{mock_gatt_pair, GattOps, HeldAnswer};
use crate::ble::radio::MAX_PARKED;
use crate::transport::{Transport, TransportEvent};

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

/// TASK-476: the PC dials a phone it already holds under another address of
/// the phone: its advertising address differs from the one it dials us from
/// (field 2026-11-03, `45:F2…` and `63:7B…` at the same second), and it
/// rotates. The phone's GATT server keeps one state per central address
/// (`serverLabelByAddr`), so the new connection reads the label of the held
/// link. A challenge on it reset the phone's state (`OUT_OF_ORDER`, TASK-472),
/// and so did closing it: Android reports the close of either connection as
/// the PC gone, and both phone links ended in the same millisecond while the
/// PC kept writing into them. So the newcomer is sent nothing and is kept,
/// parked, until the held link ends; only then is it closed.
///
/// The mock, like the phone, keeps its state per address: closing the
/// newcomer forgets the held link too.
#[tokio::test]
async fn a_second_address_of_a_held_peer_is_parked_until_the_held_link_ends() {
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

        let (mut second, ops) = pair.redial();
        tokio::time::sleep(PARK_POLL * 4).await;
        let seen = ops.lock().unwrap().clone();
        assert!(
            !pair.link.is_finished() && !second.is_finished(),
            "{label_order:?}: the held link went with the newcomer; newcomer ops {seen:?}"
        );
        assert_eq!(pair.a.peer_count().await, 1, "{label_order:?}");
        assert_eq!(pair.b.peer_count().await, 1, "{label_order:?}");
        assert_eq!(
            seen,
            ["read Identity"],
            "{label_order:?}: nothing sent to the newcomer"
        );

        // The held link ends from the peer's side: the parked one follows.
        let gone = lock(&pair.hub_b)
            .peripheral
            .disconnect(&crate::ble::mock_gatt::MOCK_CENTRAL_ADDR.to_owned());
        assert!(
            gone.is_some(),
            "{label_order:?}: the peripheral had the link"
        );
        let second = tokio::time::timeout(Duration::from_secs(5), &mut second)
            .await
            .unwrap_or_else(|_| {
                panic!("{label_order:?}: the parked connection outlived the held link")
            })
            .expect("the new connection panicked");
        assert!(
            matches!(second, Err(CentralLinkError::LabelHeld)),
            "{label_order:?}: {second:?}"
        );
        wait_for(|| async {
            pair.a.peer_count().await == 0 && lock(&pair.hub_a).central_count() == 0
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
/// label. It must not cost the held link: the newcomer is sent nothing and
/// waits, parked, for the held link to end on its own.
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
    let newcomer = pair.central_link(ReplayGatt {
        label: held,
        ops: Arc::clone(&ops),
        _auth: Vec::new(),
        gone: Arc::default(),
    });

    tokio::time::sleep(PARK_POLL * 4).await;
    let seen = ops.lock().unwrap().clone();
    assert!(
        !pair.link.is_finished(),
        "the held link was closed by an unauthenticated label: ops {seen:?}"
    );
    assert_eq!(pair.a.peer_count().await, 1);
    assert_eq!(pair.b.peer_count().await, 1);
    assert_eq!(lock(&pair.hub_a).central_count(), 1);
    assert!(
        !newcomer.is_finished(),
        "the newcomer is parked, not run or closed"
    );
    assert_eq!(seen, ["read Identity"], "nothing sent to the newcomer");
}

/// TASK-476 security review of the parking: a device that overheard a held
/// label can present it again and again. Parked connections have a pool of
/// their own, [`MAX_PARKED`], outside the dial budget; full, a newcomer is
/// closed at once, as before parking, and the held link stays up. The places
/// come back when the held link ends.
#[tokio::test]
async fn a_full_parking_pool_closes_the_newcomer_at_once() {
    let pair = mock_gatt_pair(185, 4096, CentralLinkConfig::default());
    wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
        .await
        .expect("the held link did not come up");
    let held = lock(&pair.hub_b)
        .peripheral
        .read_identity(&crate::ble::mock_gatt::MOCK_CENTRAL_ADDR.to_owned(), 0, 185)
        .expect("the held link's label");
    let replay = |ops: &GattOps| {
        pair.central_link(ReplayGatt {
            label: held.clone(),
            ops: Arc::clone(ops),
            _auth: Vec::new(),
            gone: Arc::default(),
        })
    };
    let mut parked = Vec::new();
    for _ in 0..MAX_PARKED {
        let ops = GattOps::default();
        parked.push((replay(&ops), ops));
    }
    wait_for(|| async { lock(&pair.hub_a).parked_count() == MAX_PARKED })
        .await
        .expect("the pool did not fill");

    let ops = GattOps::default();
    let over = tokio::time::timeout(Duration::from_secs(2), replay(&ops)).await;
    let seen = ops.lock().unwrap().clone();
    assert!(
        matches!(over, Ok(Ok(Err(CentralLinkError::LabelHeld)))),
        "a newcomer past a full pool must be closed at once: {over:?}, ops {seen:?}"
    );
    assert_eq!(seen, ["read Identity", "dropped"], "nothing sent to it");
    assert_eq!(lock(&pair.hub_a).parked_count(), MAX_PARKED);
    assert!(
        !pair.link.is_finished(),
        "the held link went with a newcomer"
    );
    for (task, ops) in &parked {
        assert!(
            !task.is_finished(),
            "a parked one ended: {:?}",
            ops.lock().unwrap()
        );
    }

    let gone = lock(&pair.hub_b)
        .peripheral
        .disconnect(&crate::ble::mock_gatt::MOCK_CENTRAL_ADDR.to_owned());
    assert!(gone.is_some(), "the peripheral had the link");
    wait_for(|| async { lock(&pair.hub_a).parked_count() == 0 })
        .await
        .expect("the parking places did not come back after the held link ended");
}

/// TASK-472, field 2026-12-28: the parked connection to the Redmi went away
/// by itself, and Android reported it as the PC gone: the phone dropped the
/// held link too. The held connection stayed up on the air, so the PC heard
/// nothing of it, wrote 9 chunks into it over 7 minutes and read none. So
/// when a parked connection goes, the held link reads the IDENTITY again,
/// over its own connection, where no outsider can answer: a new label or no
/// answer means the phone has forgotten it, and the link ends.
#[tokio::test(start_paused = true)]
async fn a_held_link_the_peer_forgot_with_the_parked_one_ends() {
    for answer in [HeldAnswer::Kept, HeldAnswer::Renewed, HeldAnswer::Mute] {
        let mut pair = mock_gatt_pair(185, 4096, CentralLinkConfig::default());
        wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
            .await
            .unwrap_or_else(|| panic!("{answer:?}: the held link did not come up"));
        let label = lock(&pair.hub_b)
            .peripheral
            .read_identity(&crate::ble::mock_gatt::MOCK_CENTRAL_ADDR.to_owned(), 0, 185)
            .expect("the held link's label");
        let gone = Arc::new(AtomicBool::new(false));
        let newcomer = pair.central_link(ReplayGatt {
            label,
            ops: GattOps::default(),
            _auth: Vec::new(),
            gone: Arc::clone(&gone),
        });
        wait_for(|| async { lock(&pair.hub_a).parked_count() == 1 })
            .await
            .unwrap_or_else(|| panic!("{answer:?}: the newcomer was not parked"));
        let reads = || {
            let ops = pair.ops.lock().unwrap();
            ops.iter().filter(|o| *o == "read Identity").count()
        };
        // The parking itself asks; the answer changes only after that.
        wait_for(|| async { reads() == 2 })
            .await
            .unwrap_or_else(|| panic!("{answer:?}: the parking asked nothing"));

        *pair.held_answer.lock().unwrap() = answer;
        gone.store(true, Ordering::Relaxed);
        let newcomer = newcomer.await.expect("the newcomer panicked");
        assert!(matches!(newcomer, Err(CentralLinkError::LabelHeld)));
        tokio::time::sleep(HELD_ASK_GAP + HELD_ANSWER_WAIT * 2).await;
        assert_eq!(reads(), 3, "{answer:?}: the held link is asked once more");

        if answer == HeldAnswer::Kept {
            assert!(!pair.link.is_finished(), "a link the peer keeps was closed");
            assert_eq!(pair.a.peer_count().await, 1);
            continue;
        }
        let ended = tokio::time::timeout(Duration::from_secs(5), &mut pair.link)
            .await
            .unwrap_or_else(|_| panic!("{answer:?}: the PC holds a link the peer forgot"))
            .expect("the held link panicked");
        assert!(
            matches!(ended, Err(CentralLinkError::Forgotten)),
            "{answer:?}: {ended:?}"
        );
        assert_eq!(lock(&pair.hub_a).central_count(), 0, "{answer:?}");
        wait_for(|| async { pair.a.peer_count().await == 0 })
            .await
            .unwrap_or_else(|| panic!("{answer:?}: the transport still counts the peer"));
    }
}

/// TASK-472, field 2026-12-28 14:33–14:57: with a second connection from
/// our address up, the Redmi's app gets nothing from the held one, 6 of 6,
/// so the held link is dead for as long as the parked connection lives (431 s
/// once). The parking asks the held link at once; one that answers stays.
#[tokio::test(start_paused = true)]
async fn a_parked_connection_makes_the_held_link_prove_itself() {
    for answer in [HeldAnswer::Kept, HeldAnswer::Mute] {
        let mut pair = mock_gatt_pair(185, 4096, CentralLinkConfig::default());
        wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
            .await
            .unwrap_or_else(|| panic!("{answer:?}: the held link did not come up"));
        let label = lock(&pair.hub_b)
            .peripheral
            .read_identity(&crate::ble::mock_gatt::MOCK_CENTRAL_ADDR.to_owned(), 0, 185)
            .expect("the held link's label");
        *pair.held_answer.lock().unwrap() = answer;
        let mut newcomer = pair.central_link(ReplayGatt {
            label,
            ops: GattOps::default(),
            _auth: Vec::new(),
            gone: Arc::default(),
        });
        let ended = tokio::time::timeout(HELD_ANSWER_WAIT * 2, &mut pair.link).await;
        if answer == HeldAnswer::Kept {
            assert!(ended.is_err(), "a link the peer keeps was closed");
            assert!(!newcomer.is_finished(), "the newcomer stays parked");
            continue;
        }
        let ended = ended.expect("the PC holds a dead link").expect("no panic");
        assert!(
            matches!(ended, Err(CentralLinkError::Forgotten)),
            "{ended:?}"
        );
        let newcomer = tokio::time::timeout(PARK_POLL * 4, &mut newcomer)
            .await
            .expect("the parked connection outlived the link it waits on")
            .expect("no panic");
        assert!(matches!(newcomer, Err(CentralLinkError::LabelHeld)));
    }
}

/// TASK-472, field 2026-12-28 14:21: the connection to the phone's new
/// address ended half a second in, before the IDENTITY read, so it was never
/// parked; the phone forgot the held link all the same.
#[tokio::test(start_paused = true)]
async fn a_dial_that_fails_before_the_identity_read_asks_the_held_link() {
    let mut pair = mock_gatt_pair(185, 4096, CentralLinkConfig::default());
    wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
        .await
        .expect("the held link did not come up");
    *pair.held_answer.lock().unwrap() = HeldAnswer::Renewed;
    let newcomer = pair.central_link(ReplayGatt {
        label: Vec::new(),
        ops: GattOps::default(),
        _auth: Vec::new(),
        gone: Arc::default(),
    });
    let newcomer = newcomer.await.expect("the newcomer panicked");
    assert!(
        matches!(newcomer, Err(CentralLinkError::Handshake(_))),
        "{newcomer:?}"
    );
    let ended = tokio::time::timeout(Duration::from_secs(5), &mut pair.link)
        .await
        .expect("the PC holds a link the peer forgot")
        .expect("the held link panicked");
    assert!(
        matches!(ended, Err(CentralLinkError::Forgotten)),
        "{ended:?}"
    );
}

/// TASK-472 security review: whoever overheard the label can park and drop
/// connections at will, and each drop brings the question up. A peer slow to
/// answer that still sends keeps its link, what it sent meanwhile reaches the
/// core, and the questions come no closer than [`HELD_ASK_GAP`]. Once the
/// peer is silent too, the waiting question ends the link.
#[tokio::test(start_paused = true)]
async fn an_outsiders_doubts_do_not_cost_a_link_that_still_carries_data() {
    let mut pair = mock_gatt_pair(185, 4096, CentralLinkConfig::default());
    wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
        .await
        .expect("the held link did not come up");
    *pair.held_answer.lock().unwrap() = HeldAnswer::Mute;
    let reads = |ops: &GattOps| {
        let ops = ops.lock().unwrap();
        ops.iter().filter(|o| *o == "read Identity").count()
    };

    lock(&pair.hub_a).doubt_centrals();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(reads(&pair.ops), 2, "the link was asked");
    let frame = min_packet::DataPacket::new([7; 24], vec![9; 64], 0).to_bytes();
    assert_eq!(pair.b.broadcast(frame).await, 1);
    let got = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match pair.a.recv().await {
                Some(TransportEvent::Packet { .. }) => return true,
                Some(_) => {}
                None => return false,
            }
        }
    })
    .await;
    assert_eq!(
        got,
        Ok(true),
        "data that came during the question is held back"
    );
    for _ in 0..5 {
        lock(&pair.hub_a).doubt_centrals();
        tokio::time::sleep(HELD_ANSWER_WAIT / 4).await;
    }
    assert!(!pair.link.is_finished(), "a link with data was closed");
    assert_eq!(reads(&pair.ops), 2, "asked again before the gap");

    let ended = tokio::time::timeout(HELD_ASK_GAP + HELD_ANSWER_WAIT * 2, &mut pair.link)
        .await
        .expect("the question that waited was lost")
        .expect("the held link panicked");
    assert!(
        matches!(ended, Err(CentralLinkError::Forgotten)),
        "{ended:?}"
    );
    assert_eq!(reads(&pair.ops), 3);
}

/// TASK-488 security review: the label a central link is keyed by is the
/// remote's IDENTITY value, so the remote picks it; the label of a central
/// connected to OUR GATT server is minted by us, and travels in clear on
/// that connection. A device that overheard it could present it as its own
/// IDENTITY and get dialled: two live connections under one label, and the
/// impostor's disconnect would be reported as the honest one's —
/// `PeerDisconnected` wipes the node's Link routes and relay state for that
/// label. The central refuses a label our peripheral holds, at once and
/// with nothing sent, as it refuses one a central link holds.
#[tokio::test]
async fn a_central_link_cannot_take_a_label_our_peripheral_holds() {
    let pair = mock_gatt_pair(185, 4096, CentralLinkConfig::default());
    wait_for(|| async { pair.a.peer_count().await == 1 && pair.b.peer_count().await == 1 })
        .await
        .expect("the pair did not come up");
    // A central of its own connected to `a`'s GATT server; this is its label.
    let honest = lock(&pair.hub_a)
        .peripheral
        .read_identity(&"honest-central".to_owned(), 0, 185)
        .expect("our label of that connection");
    let ops = GattOps::default();
    let impostor = pair.central_link(ReplayGatt {
        label: honest.clone(),
        ops: Arc::clone(&ops),
        _auth: Vec::new(),
        gone: Arc::default(),
    });
    let impostor = tokio::time::timeout(Duration::from_secs(2), impostor).await;
    let ops = ops.lock().unwrap().clone();
    assert!(
        matches!(impostor, Ok(Ok(Err(CentralLinkError::LabelHeld)))),
        "a central link went on under a label our peripheral holds: {impostor:?}, ops {ops:?}"
    );
    assert_eq!(
        ops,
        ["read Identity", "dropped"],
        "nothing sent to the impostor"
    );
    let label: Label = honest.as_slice().try_into().unwrap();
    let (lane, _rx) = mpsc::channel(1);
    assert!(
        !lock(&pair.hub_a).claim_central(label, lane),
        "the hub gave the central slot for a label our peripheral holds"
    );
}

/// A peripheral that answers IDENTITY with a replayed label and never
/// answers the challenge.
struct ReplayGatt {
    label: Vec<u8>,
    ops: GattOps,
    /// The AUTH_RESPONSE senders, kept so the channels never close.
    _auth: Vec<mpsc::Sender<Vec<u8>>>,
    /// Set once the connection is gone.
    gone: Arc<AtomicBool>,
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

    async fn is_up(&mut self) -> bool {
        !self.gone.load(Ordering::Relaxed)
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
