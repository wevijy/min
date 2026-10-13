// SPDX-License-Identifier: Apache-2.0
//! `RESTORE-MARKER-BROADCASTS-MLS-EPOCH-IN-CLEAR` (P2).
//!
//! Red arm BEFORE the fix: `restore_marker` in the restore-LR was a deterministic
//! function of a single `StateFingerprint` — two calls to `build_restore_link_request`
//! with the SAME persisted state (= one pair, a reconnect within the same epoch)
//! gave byte-identical markers on the wire. A passive observer who sees the LR as a broadcast
//! correlates reconnects of one pair by this
//! unchanging value — the very anonymity that the initiator's ephemerality
//! (`link_initiator.rs:101`) should provide was cancelled by the marker.
//!
//! Fix (task `RESTORE-MARKER-BROADCASTS-MLS-EPOCH-IN-CLEAR`, wave 4
//! arm K + the fix of arm N): on every attempt the initiator generates fresh
//! 16 bytes of `salt` and sends `blinded = SHA-256(fingerprint‖salt)[:16]` instead of the bare
//! fingerprint. Two reconnects of one pair now give DIFFERENT bytes.
//!
//! The second test in this file — that the responder still finds its session
//! (otherwise the fix would break restore): it also ran BEFORE the fix (as a baseline).
#![allow(clippy::print_stdout)]

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::link::initiator::build_restore_link_request;
use min_node::link::restore::{resolve_restore_marker, RestoreOutcome};
use min_ratchet::{Identity, Session, StateFingerprint};
use min_store::mls_state::MlsStateIndex;
use min_store::Store;

/// A live 1:1 MLS session (Alice+Bob via Welcome) — as in `link_restore.rs`'s
/// own tests (`pair_synced_sessions`).
fn pair_synced_sessions() -> (Session, Session) {
    let alice = Identity::new(b"alice").unwrap();
    let bob = Identity::new(b"bob").unwrap();
    let bob_kp = bob.keypackage().unwrap();
    let mut alice_session = Session::create_group(alice).unwrap();
    let artifacts = alice_session.add_member(&bob_kp).unwrap();
    let bob_session = Session::join_from_welcome(bob, &artifacts.welcome).unwrap();
    assert_eq!(
        alice_session.state_fingerprint(),
        bob_session.state_fingerprint()
    );
    (alice_session, bob_session)
}

/// Red arm: N reconnects of one pair within one epoch — how many of them
/// matched the first byte-for-byte. Before the fix: N-1 of N-1 (a deterministic
/// function of an unchanging input). After the fix: 0.
#[test]
fn restore_marker_wire_bytes_differ_across_reconnects() {
    let peer = PrivateIdentity::generate();
    let peer_pub = peer.public().to_bytes();
    let dest = [0x11u8; ADDRESS_LEN];
    let fp = StateFingerprint {
        epoch: 7,
        fingerprint: [0x42u8; 16],
    };

    // IMPORTANT: we compare EXACTLY `restore_marker`, not the whole `lr.to_bytes()`.
    // The first version of this test compared the whole-wire LR and silently got
    // 0 collisions BEFORE the fix — but for the wrong reason: the LR also carries the fresh
    // ephemeral x25519/ed25519 of the initiator (`link_initiator.rs:101`,
    // `PrivateIdentity::generate()` on each call), which changes anyway
    // at every reconnect and masks the fact that the marker inside did not change at all.
    // An isolated comparison of the field — the same separation as in the measurement of
    // wave 3 (`LR len=118 marker_at=Some(94) needle_len=24`: 64/118 bytes —
    // those are exactly both pubkeys, and the marker among them does not move).
    const RECONNECTS: usize = 8;
    let mut markers = Vec::with_capacity(RECONNECTS);
    for _ in 0..RECONNECTS {
        let built = build_restore_link_request(dest, peer_pub, fp);
        markers.push(built.lr.restore_marker.expect("restore-LR has a marker"));
    }
    let first = markers[0];
    let collisions = markers[1..].iter().filter(|m| **m == first).count();
    println!("MARKER_RECONNECTS={RECONNECTS} MARKER_COLLISIONS_WITH_FIRST={collisions}");
    assert_eq!(
        collisions,
        0,
        "restore marker byte-identical to the first in {collisions} of {} reconnects — \
         the correlator is still on the wire",
        RECONNECTS - 1
    );
    // Literal tripwire (maintainer, remark 2): full struct equality of the markers
    // would also pass with a fixed salt, if `blinded` differed some other
    // way with an unchanged salt — this check requires in isolation
    // that the SALT itself be fresh on every call, not only the
    // derived `blinded`.
    assert_ne!(
        markers[0].salt, markers[1].salt,
        "the salt must be fresh on EVERY call — otherwise unlinkability \
         holds by chance, not by construction"
    );
}

/// Non-regression: the responder still finds its session by the marker.
/// Ran BEFORE the fix (baseline — already passes on the old code) AND after
/// (proof that the anti-correlation fix did not break matching).
#[test]
fn responder_still_resolves_matching_marker() {
    let (alice_session, bob_session) = pair_synced_sessions();
    let bob_fp = bob_session.state_fingerprint();

    let mut store = Store::open_in_memory().unwrap();
    let peer_cred = b"bob-credpk-unlinkable-test";
    store
        .mls_state_save(
            peer_cred,
            &alice_session.snapshot().unwrap(),
            Some(MlsStateIndex {
                epoch: alice_session.state_fingerprint().epoch,
                fingerprint: alice_session.state_fingerprint().fingerprint,
            }),
        )
        .unwrap();

    let peer = PrivateIdentity::generate();
    let built = build_restore_link_request([0x22u8; ADDRESS_LEN], peer.public().to_bytes(), bob_fp);
    let marker = built.lr.restore_marker.expect("restore-LR has a marker");

    let (outcome, cost) = resolve_restore_marker(&marker, &store);
    match outcome {
        RestoreOutcome::Match {
            peer_credential_pk, ..
        } => {
            assert_eq!(peer_credential_pk, peer_cred);
        }
        RestoreOutcome::NoMatch => panic!("expected Match: responder did not find its session"),
    }
    println!(
        "MARKER_MATCH_ROWS_EXAMINED={} MARKER_MATCH_BLOBS_UNSEALED={} MARKER_MATCH_SESSIONS_DECODED={}",
        cost.rows_examined, cost.blobs_unsealed, cost.sessions_decoded
    );
}
