// SPDX-License-Identifier: Apache-2.0
//! TASK-790: the initiator of a restore-Link resumes the session the store
//! holds when the upgrade lands, not the snapshot taken when the request was
//! built.
//!
//! Measured (`restore_crossing_sim`, seed 2, a process that missed the
//! crossing before TASK-789): the session resumed on the peer's restore-Link
//! first and ran on it for 34 s, the store went from version 28 to 58; then
//! our own restore-Link's upgrade landed, the crossing was not seen, and the
//! session resumed from the version-28 snapshot taken at the start. Every
//! frame after that was `mls-state rollback (stored version 58, expected 28)`
//! and the pair never recovered.
//!
//! The version check is TASK-177's rollback protection, so the cure must
//! still refuse a store that went back: the second test substitutes an
//! older genuine copy of the database before the upgrade lands.

use super::client_channel::start_chat;
use super::tests::queue_rebuild_refuses_multi_file::minimal_state;
use super::*;
use crate::client_channel::RatchetResume;
use crate::link::state::{LinkRole, LinkSession, LinkState, LinkTargetKind};
use crate::ratchet_session::tests::{exchange, run_handshake, side, Side};
use crate::ratchet_session::RatchetSessionError;
use std::time::{Duration, Instant};

/// The Link the session ran on before the relay left.
const OLD: [u8; 16] = [0x01; 16];
/// The peer's restore-Link: this node answers it, the session resumes on it.
const THEIRS: [u8; 16] = [0x22; 16];
/// This node's own restore-Link, whose upgrade lands late.
const OURS: [u8; 16] = [0x33; 16];
const KEY: [u8; 64] = [0x42; 64];

const INIT: u8 = min_crypto::LINK_DIR_INITIATOR;
const RESP: u8 = min_crypto::LINK_DIR_RESPONDER;

struct NullTransport;
impl Transport for NullTransport {
    async fn broadcast(&self, _b: Vec<u8>) -> usize {
        1
    }
    async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
        1
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        None
    }
}

fn link(link_id: [u8; 16], role: LinkRole, at: Instant) -> LinkSession {
    LinkSession {
        established_hops: None,
        link_id,
        derived_key: Zeroizing::new(KEY),
        role,
        target_kind: LinkTargetKind::Delivery,
        state: LinkState::Active,
        activated_at: at,
        last_inbound: at,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
        mtu: min_packet::RNS_MTU,
    }
}

/// The version `side`'s store holds for its session with `peer`.
fn stored_version(side: &Side, peer: &[u8; ADDRESS_LEN]) -> u64 {
    side.store
        .mls_state_load(peer)
        .expect("load")
        .expect("row")
        .version
}

/// Resumes `side`'s stored session with `peer` on `link_id`, as the
/// responder of a restore-Link does (`resume_restored_session`).
fn resume_from_store(side: &mut Side, peer: &[u8; ADDRESS_LEN], link_id: [u8; 16]) {
    let row = side.store.mls_state_load(peer).expect("load").expect("row");
    side.reg
        .restore_established(*peer, &row.blob, link_id, row.version)
        .expect("resume");
}

/// The snapshot a restore request takes when it is built
/// (`ratchet_link::establish_secure_session`).
fn restore_snapshot(side: &Side, peer: &[u8; ADDRESS_LEN]) -> RatchetResume {
    let row = side.store.mls_state_load(peer).expect("load").expect("row");
    RatchetResume {
        blob: row.blob,
        version: row.version,
    }
}

/// Alice's restore-Link `OURS` lands its upgrade: `start_chat` runs on her
/// node with `snapshot`, her registry and store moved into the node state
/// and back. `theirs_born_early`: the peer's Link is in her table, come up
/// past the crossing window before `OURS` (a live Link a later restore
/// replaces, TASK-712); otherwise it is not there at all. Either way the
/// crossing rule lets `OURS` take the session.
async fn land_our_upgrade(
    alice: &mut Side,
    peer: [u8; ADDRESS_LEN],
    snapshot: RatchetResume,
    theirs_born_early: bool,
) {
    let mut state = minimal_state(alice.dest);
    let t0 = Instant::now();
    let ours_at = t0 + Duration::from_secs(60);
    if theirs_born_early {
        let _ = state
            .link_registry
            .insert(link(THEIRS, LinkRole::Responder, t0));
    }
    let _ = state
        .link_registry
        .insert(link(OURS, LinkRole::Initiator, ours_at));
    std::mem::swap(&mut state.ratchet_registry, &mut alice.reg);
    std::mem::swap(&mut state.store, &mut alice.store);
    start_chat(
        OURS,
        peer,
        Some(snapshot),
        Clock::real(),
        &NullTransport,
        &None,
        &mut state,
    )
    .await;
    std::mem::swap(&mut state.ratchet_registry, &mut alice.reg);
    std::mem::swap(&mut state.store, &mut alice.store);
    assert_eq!(
        alice.reg.established_link_id(&peer),
        Some(OURS),
        "the scene: the session resumed on our restore-Link"
    );
}

/// The scene before `OURS` lands: Alice and Bob share a session on `OLD`;
/// the relay leaves, both raise restore-Links, Alice's request takes its
/// snapshot, and the session resumes on Bob's `THEIRS` and runs there for
/// a while. Returns Alice's snapshot.
fn session_moved_on(alice: &mut Side, bob: &mut Side) -> RatchetResume {
    run_handshake(alice, bob, OLD, KEY);
    exchange(alice, bob, OLD, KEY, INIT, b"before the relay left");
    let snapshot = restore_snapshot(alice, &bob.dest);
    resume_from_store(bob, &alice.dest, THEIRS);
    resume_from_store(alice, &bob.dest, THEIRS);
    for _ in 0..3 {
        exchange(bob, alice, THEIRS, KEY, INIT, b"from bob on theirs");
        exchange(alice, bob, THEIRS, KEY, RESP, b"from alice on theirs");
    }
    snapshot
}

/// AC#1: the crossing is missed (or a live Link is replaced), and the
/// session already moved on since Alice's restore request took its
/// snapshot. Resumed on `OURS`, it carries frames both ways.
#[tokio::test(flavor = "current_thread")]
async fn a_restore_resumes_the_session_the_store_holds_when_its_upgrade_lands() {
    let mut stuck = Vec::new();
    for theirs_born_early in [false, true] {
        let (mut alice, mut bob) = (side(), side());
        let snapshot = session_moved_on(&mut alice, &mut bob);
        let stored = stored_version(&alice, &bob.dest);
        assert!(
            stored > snapshot.version,
            "the scene: the store moved on ({stored}) past the snapshot ({})",
            snapshot.version
        );
        land_our_upgrade(&mut alice, bob.dest, snapshot, theirs_born_early).await;
        resume_from_store(&mut bob, &alice.dest, OURS);

        let sent = alice
            .reg
            .encrypt_app(&bob.dest, b"after the late upgrade", &mut alice.store);
        if let Err(e) = sent {
            stuck.push(format!("theirs in the table: {theirs_born_early}: {e}"));
            continue;
        }
        exchange(&mut bob, &mut alice, OURS, KEY, RESP, b"from bob on ours");
        exchange(&mut alice, &mut bob, OURS, KEY, INIT, b"from alice on ours");
    }
    assert!(
        stuck.is_empty(),
        "the resumed session cannot send in {} of 2 shapes: {stuck:#?}",
        stuck.len()
    );
}

/// AC#2: between Alice's restore request and its upgrade, her database is
/// swapped for an older genuine copy (TASK-177). The session must not
/// resume from it: the first save after the resume still refuses.
#[tokio::test(flavor = "current_thread")]
async fn a_store_that_went_back_since_the_restore_began_is_still_refused() {
    let dir = std::env::temp_dir();
    let tag = format!("{}-{}", std::process::id(), rand::random::<u64>());
    let path = dir.join(format!("min-t790-{tag}.db"));
    let old_copy = dir.join(format!("min-t790-{tag}-old.db"));
    let (mut alice, mut bob) = (side(), side());
    alice.store = min_store::Store::open(&path, None).expect("file store");

    run_handshake(&mut alice, &mut bob, OLD, KEY);
    exchange(&mut alice, &mut bob, OLD, KEY, INIT, b"one");
    std::fs::copy(&path, &old_copy).expect("copy the database");
    let old_version = stored_version(&alice, &bob.dest);
    for _ in 0..3 {
        exchange(&mut alice, &mut bob, OLD, KEY, INIT, b"two");
        exchange(&mut bob, &mut alice, OLD, KEY, RESP, b"three");
    }
    let snapshot = restore_snapshot(&alice, &bob.dest);
    assert!(
        old_version < snapshot.version,
        "the scene: the copy ({old_version}) is older than the snapshot ({})",
        snapshot.version
    );

    alice.store = min_store::Store::open(&old_copy, None).expect("old copy");
    land_our_upgrade(&mut alice, bob.dest, snapshot, false).await;
    resume_from_store(&mut bob, &alice.dest, OURS);
    let sent = alice
        .reg
        .encrypt_app(&bob.dest, b"after the store went back", &mut alice.store);
    let back = stored_version(&alice, &bob.dest);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&old_copy);
    assert!(
        matches!(&sent, Err(RatchetSessionError::Store(e)) if e.contains("rollback")),
        "a store gone back to version {old_version} must be refused: {sent:?}"
    );
    assert_eq!(back, old_version, "nothing was written over the old copy");
}
