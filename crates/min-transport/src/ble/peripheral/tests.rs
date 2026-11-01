// SPDX-License-Identifier: Apache-2.0
//! The GATT server state over whole connections.

use super::*;
use crate::ble::handshake::CentralHandshake;
use crate::ble::link_policy::ATT_VALUE_OVERHEAD;

const ADDR: &str = "aa:bb";
const ATT: u16 = 185;

type Core = PeripheralCore<String>;

fn addr() -> String {
    ADDR.to_owned()
}

fn write(core: &mut Core, ch: GattChar, value: &[u8]) -> WriteOutcome {
    core.write(&addr(), ch, value, 0, false, ATT)
}

struct Subs {
    auth: mpsc::Receiver<Vec<u8>>,
    tx: Option<mpsc::Receiver<BleOutbound>>,
}

fn subscribe_auth(core: &mut Core) -> Subs {
    let (auth_tx, auth) = mpsc::channel(4);
    core.subscribe_auth(&addr(), auth_tx, ATT);
    Subs { auth, tx: None }
}

fn subscribe_tx(core: &mut Core, subs: &mut Subs, limit: usize) -> Option<BleInbound> {
    let (sink, rx) = mpsc::channel(4);
    subs.tx = Some(rx);
    core.subscribe_tx(&addr(), sink, limit, ATT)
}

/// Read IDENTITY, challenge, answer: the central side of a full handshake.
/// `label_first` writes the RX label before the challenge.
fn authenticate(core: &mut Core, subs: &mut Subs, label_first: bool) -> Label {
    let identity = core.read_identity(&addr(), 0, ATT).expect("identity");
    let mut crypto = SystemCrypto;
    let (mut central, nonce) = CentralHandshake::start(&identity, &mut crypto).expect("start");
    let central_label = [0x5a; 24];
    if label_first {
        assert!(write(core, GattChar::Rx, &central_label).inbound.is_empty());
    }
    let out = write(core, GattChar::AuthChallenge, &nonce);
    assert!(out.result.is_ok() && !out.disconnect);
    let response = subs.auth.try_recv().expect("AUTH_RESPONSE notified");
    let proof = central
        .on_response(&response, &mut crypto)
        .expect("peripheral proves");
    let out = write(core, GattChar::AuthPeerResponse, &proof);
    assert!(out.result.is_ok() && !out.disconnect);
    if !label_first {
        assert!(write(core, GattChar::Rx, &central_label).inbound.is_empty());
    }
    central.authed_label().expect("authed")
}

#[test]
fn identity_is_one_label_per_connection_at_every_offset() {
    let mut core = Core::default();
    let full = core.read_identity(&addr(), 0, ATT).unwrap();
    assert_eq!(full.len(), 24);
    assert_eq!(core.read_identity(&addr(), 0, ATT).unwrap(), full);
    assert_eq!(core.read_identity(&addr(), 10, ATT).unwrap(), full[10..]);
    assert_eq!(
        core.read_identity(&addr(), 25, ATT),
        Err(AttError::InvalidOffset)
    );
    let other = core.read_identity(&"cc:dd".to_owned(), 0, ATT).unwrap();
    assert_ne!(other, full, "a second connection gets its own label");
}

/// The announce waits for auth AND the TX subscription, in either order, and
/// carries a chunk that fits one ATT value.
#[test]
fn peer_connected_needs_auth_and_tx_and_fits_one_value() {
    for tx_first in [false, true] {
        let mut core = Core::default();
        let mut subs = subscribe_auth(&mut core);
        let mut announced = Vec::new();
        if tx_first {
            assert!(
                subscribe_tx(&mut core, &mut subs, 4096).is_none(),
                "not before auth"
            );
        }
        let identity = core.read_identity(&addr(), 0, ATT).unwrap();
        let mut crypto = SystemCrypto;
        let (mut central, nonce) = CentralHandshake::start(&identity, &mut crypto).unwrap();
        write(&mut core, GattChar::Rx, &[0x5a; 24]);
        write(&mut core, GattChar::AuthChallenge, &nonce);
        let proof = central
            .on_response(&subs.auth.try_recv().unwrap(), &mut crypto)
            .unwrap();
        announced.extend(write(&mut core, GattChar::AuthPeerResponse, &proof).inbound);
        if !tx_first {
            assert!(announced.is_empty(), "not before the TX subscription");
            announced.extend(subscribe_tx(&mut core, &mut subs, 4096));
        }
        let [BleInbound::PeerConnected { peer, mtu }] = announced.as_slice() else {
            panic!("one PeerConnected, got {announced:?} (tx_first={tx_first})");
        };
        assert_eq!(
            peer.as_slice(),
            identity.as_slice(),
            "keyed by our own label"
        );
        assert_eq!(*mtu, ATT - ATT_VALUE_OVERHEAD);
    }
}

#[test]
fn the_io_limit_caps_the_chunk() {
    let mut core = Core::default();
    let mut subs = subscribe_auth(&mut core);
    authenticate(&mut core, &mut subs, true);
    let Some(BleInbound::PeerConnected { mtu, .. }) = subscribe_tx(&mut core, &mut subs, 100)
    else {
        panic!("announce");
    };
    assert_eq!(mtu, 100);
}

#[test]
fn both_label_orders_authenticate() {
    for label_first in [true, false] {
        let mut core = Core::default();
        let mut subs = subscribe_auth(&mut core);
        let label = authenticate(&mut core, &mut subs, label_first);
        assert!(core.route(&label).is_none(), "no route before TX");
        assert!(subscribe_tx(&mut core, &mut subs, 4096).is_some());
        assert!(core.route(&label).is_some(), "label_first={label_first}");
        let out = write(&mut core, GattChar::Rx, b"chunk");
        assert!(
            matches!(out.inbound.as_slice(), [BleInbound::Chunk { from, chunk }] if *from == label && chunk == b"chunk"),
            "data after auth reaches the transport (label_first={label_first})"
        );
    }
}

#[test]
fn data_before_auth_is_dropped_and_not_routed() {
    let mut core = Core::default();
    let mut subs = subscribe_auth(&mut core);
    let label = Label::try_from(core.read_identity(&addr(), 0, ATT).unwrap()).unwrap();
    assert!(subscribe_tx(&mut core, &mut subs, 4096).is_none());
    write(&mut core, GattChar::Rx, &[0x5a; 24]);
    assert!(write(&mut core, GattChar::Rx, b"early").inbound.is_empty());
    assert!(core.route(&label).is_none(), "BLE-EGRESS-NO-AUTH-GATE");
}

#[test]
fn a_bad_challenge_or_proof_drops_the_link() {
    let mut core = Core::default();
    let _subs = subscribe_auth(&mut core);
    assert!(write(&mut core, GattChar::AuthChallenge, &[0; 31]).disconnect);

    let mut core = Core::default();
    let mut subs = subscribe_auth(&mut core);
    core.read_identity(&addr(), 0, ATT).unwrap();
    write(&mut core, GattChar::AuthChallenge, &[7; 32]);
    subs.auth.try_recv().expect("response");
    let out = write(&mut core, GattChar::AuthPeerResponse, &[0; 128]);
    assert!(out.disconnect && out.inbound.is_empty());
}

#[test]
fn prepared_writes_and_read_only_chars_are_refused() {
    let mut core = Core::default();
    let out = core.write(&addr(), GattChar::Rx, &[1; 24], 3, false, ATT);
    assert_eq!(out.result, Err(AttError::NotSupported));
    let out = core.write(&addr(), GattChar::Rx, &[1; 24], 0, true, ATT);
    assert_eq!(out.result, Err(AttError::NotSupported));
    let out = write(&mut core, GattChar::Identity, &[1; 24]);
    assert_eq!(out.result, Err(AttError::NotSupported));
}

#[test]
fn disconnect_is_reported_only_for_an_announced_peer() {
    let mut core = Core::default();
    core.read_identity(&addr(), 0, ATT).unwrap();
    assert!(
        core.disconnect(&addr()).is_none(),
        "BLE-PEER-DISCONNECT-UNAUTHENTICATED"
    );
    assert!(core.is_empty());

    let mut subs = subscribe_auth(&mut core);
    let label = authenticate(&mut core, &mut subs, true);
    subscribe_tx(&mut core, &mut subs, 4096).expect("announce");
    let Some(BleInbound::PeerDisconnected { peer }) = core.disconnect(&addr()) else {
        panic!("PeerDisconnected");
    };
    assert_eq!(peer, label);
    assert!(core.route(&label).is_none());
}

/// TASK-494: a central that reaches our GATT server and never proves its pair
/// holds a connection slot only until the handshake deadline; one that did is
/// left alone however quiet it is.
#[test]
fn a_central_that_never_challenges_is_overdue() {
    let mut core = Core::default();
    let silent = "cc:dd".to_owned();
    core.read_identity(&silent, 0, ATT).expect("identity");
    let mut subs = subscribe_auth(&mut core);
    authenticate(&mut core, &mut subs, true);
    let now = Instant::now();
    assert!(
        core.overdue_handshakes(now, HANDSHAKE_DEADLINE).is_empty(),
        "within the deadline nobody is overdue"
    );
    let later = now + HANDSHAKE_DEADLINE + Duration::from_secs(1);
    assert_eq!(
        core.overdue_handshakes(later, HANDSHAKE_DEADLINE),
        vec![silent],
        "the silent connection is overdue, the authenticated one is not"
    );
}
