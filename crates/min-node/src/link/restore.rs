// SPDX-License-Identifier: Apache-2.0
//! A-S1-persist-startup-wiring S3a: pure-functional decision layer for the
//! responder side of restore-LR. A safe wire-silence policy when there is no
//! match (per the decision of user/advisor 2026-05-28).
//!
//! ## Contract
//!
//! The initiator puts a [`RestoreMarker`] (epoch + salt + blinded fingerprint) into
//! LR. The responder decides via [`resolve_restore_marker`]:
//! - **Match** — `(epoch, blinded)` matched one of the responder's persisted MLS states
//!   (after blinding its `fingerprint` with the same `salt`) →
//!   reply with LP, resume the session without `BUNDLE_REQUEST`.
//! - **NoMatch** — no match → the responder answers the LR as a vanilla one, with
//!   a *refusal* proof ([`refused_proof_signed_data`]): the same LP, signed over
//!   the vanilla transcript plus [`RESTORE_REFUSED_PROOF_TAG`]. The initiator
//!   drops its resume and runs the BUNDLE handshake on this same Link, with no
//!   wait. A vanilla RNS peer still rejects the 104/107 payload as
//!   `BadPayloadLen`, and that initiator falls back on the LP timeout.
//!
//! ## TASK-469: why NoMatch is answered, not dropped
//!
//! The drop cost the initiator the whole LP wait (10 s, and with no end while
//! the peer keeps announcing: each announce restarts the window, SIM-FIND-9)
//! on every NoMatch, and one NoMatch is routine: a locked store (APPLOCK,
//! `Store::Locked`) cannot be read, so a phone in the background never
//! matches. The field round of 2026-10-26 paid exactly that.
//!
//! The answer leaks nothing a silent drop would not:
//! - **To the sender of the LR.** It gets the LP a vanilla LR to the same
//!   address gets, which anyone can ask for, plus one bit, "no resume". The
//!   bit is the same for every cause (locked, no row, another epoch, a
//!   guessed or garbage marker), so it does not tell a locked store from an
//!   empty one: answering only the locked case would have.
//! - **To a passive observer.** Match vs no match was visible before as LP vs
//!   silence; it is visible now as two kinds of LP. Same bit, same observer.
//! - **Work and state.** The responder spends what a vanilla LR costs it (one
//!   ephemeral, one signature, one responder Link under the same cap), so a
//!   marker buys an attacker no amplification over a vanilla LR.
//! - **Forgery.** The refusal is signed by the responder's long-term key over
//!   this `link_id`, so no neighbour can refuse on its behalf. A classical
//!   forger who could would only force a fresh BUNDLE handshake, which is
//!   PQ-hybrid: no "record now, decrypt later" opens.
//!
//! The tag goes into the signed transcript rather than into a mode bit so that
//! an initiator without this code fails the signature and falls back on its
//! timeout, as before. A mode bit it ignores would make it resume a session
//! the responder never resumed. The same holds for a relay without this code:
//! it drops the refusal, and the initiator falls back on its timeout.
//!
//! Scope v1: only 1:1 sessions from `mls_state`; groups (see `mls_groups`)
//! are isolated in their own table and do not take part in the lookup.
//!
//! ## A-S1-RESTORE-SCAN-PREAUTH: why the lookup is indexed and why there is no drift
//!
//! The marker is 40 bytes in an UNAUTHENTICATED `LinkRequest`: any neighbour on the
//! interface can send it, having proven nothing. Hence two constraints.
//!
//! **Work before authentication is limited to an index SELECT by `epoch` plus a
//! cheap hash comparison.** The version before A-S1-RESTORE-SCAN-PREAUTH iterated over
//! ALL rows of `mls_state` with a full `unseal` + `Session::from_snapshot` on
//! each. Measured (on-disk + Tier-2 DEK, N=256): 742 ms, exactly 256 unseals +
//! 256 decodes per such packet — and the call runs synchronously in the `select!` arm
//! of the node. Now the blob is decrypted ONLY on a hit, and a hit
//! requires knowing the 16-byte fingerprint (derived from `epoch_authenticator`,
//! the group's shared secret) — unseal does not take part in the CHECK path at all, even
//! when a node has several foreign 1:1 sessions on one `epoch` (see
//! `min-store/src/mls_state.rs::mls_state_find_by_marker`,
//! RESTORE-MARKER-UNLINKABLE, wave 4 arm N).
//!
//! **`DriftDetected` was removed, because there is nothing to tie it to the peer's identity.**
//! It was issued when ONE `epoch` matched — and an epoch is a small integer
//! (after the first `add_member` it equals 1), and it is guessed by enumeration. Worse
//! than that, the `LinkRequest` has no long-term identity of the initiator at all:
//! `link/initiator.rs` puts a fresh `PrivateIdentity::generate()` there, in both the
//! x25519 and the ed25519 field. There is in principle nothing to bind the signal to a peer:
//! the only secret in the marker is the fingerprint, and under real drift it by definition
//! does NOT match. Therefore an unauthenticated LR cannot distinguish "the peer drifted" from
//! "a neighbour guessed the epoch", and `SessionDesyncDetected`
//! (a dialog in the UI leading to `ResetRatchet`, which tears down a HEALTHY session)
//! is not emitted from this path. Real drift is visible on the authenticated
//! path, and it is now wired: a decryption failure on an Established session,
//! `A-S1-DRIFT-AUTHENTICATED-PATH` in `ratchet_session::dispatch_app`.

use min_packet::link::{blind_restore_fingerprint, RestoreMarker};
use min_ratchet::Session;
use min_store::Store;

/// TASK-469: the domain tag a refusal proof's transcript ends with. ASCII
/// `min-restore-refused-v1`, written as bytes so that no editor or tool can
/// change it unseen.
pub const RESTORE_REFUSED_PROOF_TAG: [u8; 22] = [
    0x6d, 0x69, 0x6e, 0x2d, 0x72, 0x65, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x2d, 0x72, 0x65, 0x66, 0x75,
    0x73, 0x65, 0x64, 0x2d, 0x76, 0x31,
];

/// TASK-469: what the responder signs when it answers a restore-LR it cannot
/// resume: the vanilla LP transcript (`signed_data_for_proof`) followed by
/// [`RESTORE_REFUSED_PROOF_TAG`]. The vanilla transcript has a fixed length,
/// so no vanilla LP signature verifies as a refusal, nor the other way round.
pub fn refused_proof_signed_data(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    responder_x25519_pub: &[u8; 32],
    responder_ed25519_pub: &[u8; 32],
    signalling: &[u8; min_packet::link::SIGNALLING_LEN],
) -> Vec<u8> {
    let mut signed = min_packet::signed_data_for_proof(
        link_id,
        responder_x25519_pub,
        responder_ed25519_pub,
        Some(signalling),
    );
    signed.extend_from_slice(&RESTORE_REFUSED_PROOF_TAG);
    signed
}

/// Decision result of [`resolve_restore_marker`]. The caller (node_loop / S3b)
/// decides what to do with the `Session` (`Match`).
pub enum RestoreOutcome {
    /// The persisted session matched by `(epoch, fingerprint)` — and the match
    /// was re-checked against the decrypted snapshot, not only by the index.
    /// The caller resumes the session without `BUNDLE_REQUEST`. `peer_credential_pk`
    /// = the key in `mls_state` (= the peer identifier in Min: dest_hash or
    /// the long-term Ed25519 pubkey hash — whichever was used at save).
    ///
    /// The `Session` is wrapped in a `Box`: its size is ~1.6 KB, otherwise the enum would
    /// bloat, and each emitted `RestoreOutcome::NoMatch` would cost a heap allocation.
    Match {
        /// The peer's credential key the session was saved under.
        peer_credential_pk: Vec<u8>,
        /// The restored MLS session.
        session: Box<Session>,
    },
    /// No match → the caller answers with a refusal proof (see the module
    /// docs). This also covers `Store::Locked` / a corrupt snapshot / a row
    /// without an index (written before schema v24) — fail-closed: nothing
    /// is resumed.
    NoMatch,
}

impl std::fmt::Debug for RestoreOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `Session` does not implement Debug (private MLS storage). The body is elided.
        match self {
            RestoreOutcome::Match {
                peer_credential_pk, ..
            } => f
                .debug_struct("Match")
                .field("peer_credential_pk", peer_credential_pk)
                .field("session", &"<Session>")
                .finish(),
            RestoreOutcome::NoMatch => f.write_str("NoMatch"),
        }
    }
}

/// The work one call of [`resolve_restore_marker`] cost. An instrument, not a
/// metric for show: exactly these numbers separate "lookup by index" from
/// "enumeration with decryption", and exactly they regress silently. It decomposes
/// without remainder — every decryption falls into exactly one counter.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanCost {
    /// 0 (miss) or 1 (hit found). RESTORE-MARKER-UNLINKABLE
    /// (wave 4 arm N): under the hood the lookup now compares blinded
    /// hashes over ALL candidates of the target `epoch` (not a point lookup on a column),
    /// so the SQL work grows with the number of foreign 1:1 sessions on this epoch —
    /// but this work (a cheap SHA-256) is NOT counted here: this field
    /// still answers only "was a match found", while the expensive operations
    /// (unseal / decode) are counted in the separate fields below and remain
    /// 0 on a miss regardless of the number of candidates — see
    /// `mls_state::find_by_marker_finds_target_among_many_candidates_on_same_epoch`
    /// and `garbage_blinded_on_shared_epoch_costs_zero_unseals` here as well.
    pub rows_examined: usize,
    /// How many sealed blobs were decrypted (`unseal` under the Tier-2 DEK).
    pub blobs_unsealed: usize,
    /// How many `Session::from_snapshot` calls (= `Identity::restore_state` +
    /// `MlsGroup::load`) were performed — the most expensive operation of the three.
    pub sessions_decoded: usize,
}

/// Find the persisted session for a restore marker: a SELECT via `idx_mls_state_marker`
/// (leading column `epoch`) + a cheap comparison of blinded hashes over the
/// candidates of this `epoch`, decryption only on a hit.
///
/// Also returns the cost of the call ([`ScanCost`]): the call runs on the path of an
/// unauthenticated packet, so its cost is part of the contract, not an
/// implementation detail.
pub fn resolve_restore_marker(marker: &RestoreMarker, store: &Store) -> (RestoreOutcome, ScanCost) {
    let mut cost = ScanCost::default();
    let cred_pk = match store.mls_state_find_by_marker(marker.epoch, &marker.salt, &marker.blinded)
    {
        Ok(Some(pk)) => pk,
        // A miss is enough: there is no further work at all (zero unseals —
        // the comparison inside `mls_state_find_by_marker` is already cheap).
        Ok(None) => return (RestoreOutcome::NoMatch, cost),
        // Store::Locked / IO — fail-closed: no resume, the caller refuses.
        Err(_) => return (RestoreOutcome::NoMatch, cost),
    };
    cost.rows_examined = 1;

    let row = match store.mls_state_load(&cred_pk) {
        Ok(Some(r)) => r,
        _ => return (RestoreOutcome::NoMatch, cost),
    };
    cost.blobs_unsealed = 1;

    let sess = match Session::from_snapshot(&row.blob) {
        Ok(s) => s,
        Err(_) => return (RestoreOutcome::NoMatch, cost),
    };
    cost.sessions_decoded = 1;

    // The index is an accelerator, not a proof: if it has drifted from the blob,
    // a "match" would return a state that does not exist. We verify against the decrypted
    // snapshot — blind the REAL fingerprint with the same `salt` that arrived
    // in the marker, and compare with `marker.blinded`. The cost of the check is paid
    // only on a hit, and a hit requires knowing the fingerprint —
    // it cannot be guessed.
    let fp = sess.state_fingerprint();
    let recomputed_blinded = blind_restore_fingerprint(&fp.fingerprint, &marker.salt);
    if fp.epoch != marker.epoch || recomputed_blinded != marker.blinded {
        tracing::warn!(
            peer = %hex::encode(&cred_pk),
            index_epoch = marker.epoch,
            actual_epoch = fp.epoch,
            "restore-marker: mls_state index diverged from the blob — NoMatch"
        );
        return (RestoreOutcome::NoMatch, cost);
    }

    (
        RestoreOutcome::Match {
            peer_credential_pk: cred_pk,
            session: Box::new(sess),
        },
        cost,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_ratchet::{Identity, Session as RatchetSession};
    use min_store::mls_state::MlsStateIndex;

    fn pair_synced_sessions() -> (RatchetSession, RatchetSession) {
        // Create a live 1:1 MLS session (Alice + Bob via Welcome).
        let alice = Identity::new(b"alice").unwrap();
        let bob = Identity::new(b"bob").unwrap();
        let bob_kp = bob.keypackage().unwrap();
        let mut alice_session = RatchetSession::create_group(alice).unwrap();
        let artifacts = alice_session.add_member(&bob_kp).unwrap();
        let bob_session = RatchetSession::join_from_welcome(bob, &artifacts.welcome).unwrap();
        // Sanity: state_fingerprint on both sides is identical at the same epoch.
        assert_eq!(
            alice_session.state_fingerprint(),
            bob_session.state_fingerprint()
        );
        (alice_session, bob_session)
    }

    /// As `persist_after_op` does it: the blob and its index — in one record.
    fn save_indexed(store: &mut Store, pk: &[u8], sess: &RatchetSession) {
        let fp = sess.state_fingerprint();
        let blob = sess.snapshot().unwrap();
        store
            .mls_state_save(
                pk,
                &blob,
                Some(MlsStateIndex {
                    epoch: fp.epoch,
                    fingerprint: fp.fingerprint,
                }),
            )
            .unwrap();
    }

    /// TASK-469: the refusal transcript is the plain one plus the tag, and
    /// the tag is the ASCII it is documented as. The expected bytes are
    /// spelled independently of the constant, so an edit to it shows here.
    #[test]
    fn refusal_transcript_is_the_plain_one_plus_the_documented_tag() {
        let link_id = [0x11u8; 16];
        let x25519 = [0x22u8; 32];
        let ed25519 = [0x33u8; 32];
        let signalling = [0x44u8; 3];
        let plain =
            min_packet::signed_data_for_proof(&link_id, &x25519, &ed25519, Some(&signalling));
        let refused = refused_proof_signed_data(&link_id, &x25519, &ed25519, &signalling);
        assert_eq!(&refused[..plain.len()], plain.as_slice());
        assert_eq!(
            &refused[plain.len()..],
            b"min-restore-refused-v1".as_slice()
        );
    }

    #[test]
    fn match_returns_session_for_synced_peer() {
        let (alice_session, bob_session) = pair_synced_sessions();
        let bob_fp = bob_session.state_fingerprint();

        let mut store = Store::open_in_memory().unwrap();
        let peer_cred = b"bob-credpk-aaa";
        save_indexed(&mut store, peer_cred, &alice_session);

        // A SEMANTICALLY significant change (not only form): the match now
        // depends on `blinded` actually being computed from bob_fp.fingerprint
        // with the same `salt` that goes into the marker — otherwise the test would guard not
        // "finds the match", but "does not find".
        let salt = [0x5Cu8; 16];
        let marker = RestoreMarker {
            epoch: bob_fp.epoch,
            salt,
            blinded: blind_restore_fingerprint(&bob_fp.fingerprint, &salt),
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        match outcome {
            RestoreOutcome::Match {
                peer_credential_pk,
                session,
            } => {
                assert_eq!(peer_credential_pk, peer_cred);
                assert_eq!(
                    session.state_fingerprint(),
                    alice_session.state_fingerprint()
                );
            }
            other => panic!("expected Match, got {:?}", other),
        }
        // A hit costs exactly one row / one unseal / one decode.
        assert_eq!(
            cost,
            ScanCost {
                rows_examined: 1,
                blobs_unsealed: 1,
                sessions_decoded: 1,
            }
        );
    }

    #[test]
    fn no_match_when_store_empty() {
        let store = Store::open_in_memory().unwrap();
        // A mechanical change of form: an empty store matches NOTHING with any
        // marker content — the value of salt/blinded is not
        // load-bearing.
        let marker = RestoreMarker {
            epoch: 1,
            salt: [0xAA; 16],
            blinded: [0xAA; 16],
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        assert!(matches!(outcome, RestoreOutcome::NoMatch));
        assert_eq!(cost, ScanCost::default());
    }

    #[test]
    fn no_match_when_epochs_differ() {
        // A persisted session exists, but the peer sent a marker with an epoch we
        // do not have → silent NoMatch (the initiator falls back on timeout).
        let (alice_session, _bob_session) = pair_synced_sessions();
        let mut store = Store::open_in_memory().unwrap();
        save_indexed(&mut store, b"peer-pk", &alice_session);
        let true_fp = alice_session.state_fingerprint();
        // The form changes, the meaning does not: the epoch filter finds NO
        // candidate row on epoch+99 regardless of blinded — but we derive
        // blinded from the REAL fingerprint, to preserve the original
        // intent of the test ("correct fingerprint, foreign epoch") rather than
        // replacing it with "the marker is garbage altogether".
        let salt = [0x11u8; 16];
        let marker = RestoreMarker {
            epoch: true_fp.epoch + 99,
            salt,
            blinded: blind_restore_fingerprint(&true_fp.fingerprint, &salt),
        };
        let (outcome, _) = resolve_restore_marker(&marker, &store);
        assert!(matches!(outcome, RestoreOutcome::NoMatch));
    }

    #[test]
    fn locked_store_is_silent_no_match() {
        // Fail-closed: a locked store → NoMatch, no panic, no state leak.
        let (alice_session, _bob_session) = pair_synced_sessions();
        let tmp = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-link-restore-locked-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let dek = [0x77u8; 32];
        let mut store = Store::open(&tmp, Some(dek)).unwrap();
        save_indexed(&mut store, b"peer-pk", &alice_session);
        store.lock();
        let fp = alice_session.state_fingerprint();
        // The form changes, the meaning does not: `locked` cuts the path BEFORE SQL, no one
        // looks at the marker. We derive it correctly for realism (this is what
        // a real initiator would send), but it is not load-bearing.
        let salt = [0x22u8; 16];
        let marker = RestoreMarker {
            epoch: fp.epoch,
            salt,
            blinded: blind_restore_fingerprint(&fp.fingerprint, &salt),
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        assert!(matches!(outcome, RestoreOutcome::NoMatch));
        assert_eq!(
            cost,
            ScanCost::default(),
            "a locked store costs not a single row"
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn row_persisted_before_schema_v24_never_matches() {
        // A row without an index (upgrade from v23) — fail-closed, not "just in
        // case by enumeration". The initiator will fall back to vanilla-LR.
        let (alice_session, _bob) = pair_synced_sessions();
        let blob = alice_session.snapshot().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        store.mls_state_save(b"peer-pk", &blob, None).unwrap();
        let fp = alice_session.state_fingerprint();
        // The form changes, the meaning does not: a NULL index ⇒ the row does not take part in
        // WHERE epoch=? regardless of blinded. We derive it correctly for
        // realism, not load-bearing.
        let salt = [0x33u8; 16];
        let marker = RestoreMarker {
            epoch: fp.epoch,
            salt,
            blinded: blind_restore_fingerprint(&fp.fingerprint, &salt),
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        assert!(matches!(outcome, RestoreOutcome::NoMatch));
        assert_eq!(cost, ScanCost::default());
    }

    #[test]
    fn stale_index_does_not_authorise_a_match() {
        // The index is an accelerator, not a proof. If it points to
        // a state that is not in the blob, a match must not be returned.
        let (alice_session, _bob) = pair_synced_sessions();
        let blob = alice_session.snapshot().unwrap();
        let mut store = Store::open_in_memory().unwrap();
        let bogus = MlsStateIndex {
            epoch: 4242,
            fingerprint: [0x5A; 16],
        };
        store
            .mls_state_save(b"peer-pk", &blob, Some(bogus))
            .unwrap();
        // A SEMANTICALLY significant change — the most loaded of the six. `blinded`
        // MUST be computed from bogus.fingerprint (not the real one), otherwise
        // the index SELECT would miss already BEFORE unseal and the test would stop
        // checking what it claims: "the index matched (unseal+decode
        // happened), but the real snapshot diverged from the index". If
        // an arbitrary blinded is taken here, `cost.sessions_decoded` stays
        // 0, not 1 — the assert below would catch that, but it would check a different,
        // less interesting path ("the index did not match at all").
        let salt = [0x2Du8; 16];
        let marker = RestoreMarker {
            epoch: bogus.epoch,
            salt,
            blinded: blind_restore_fingerprint(&bogus.fingerprint, &salt),
        };
        let (outcome, cost) = resolve_restore_marker(&marker, &store);
        assert!(
            matches!(outcome, RestoreOutcome::NoMatch),
            "an index match without a blob match — not a match"
        );
        assert_eq!(cost.sessions_decoded, 1, "the check cost one decode");
    }

    /// RESTORE-MARKER-UNLINKABLE (wave 4 arm N) — a guard of a NEW invariant,
    /// which did not exist before blinding: several FOREIGN 1:1 sessions on
    /// ONE AND THE SAME epoch as the one in the marker (not beside the epoch, as in
    /// `garbage_marker_costs_nothing_regardless_of_table_size` above) — none
    /// matches the sent `blinded`. The design promises: comparing the candidates of this
    /// epoch is a cheap SHA-256, WITHOUT unseal. The test fails if even one unseal
    /// appears on the comparison path.
    #[test]
    fn garbage_blinded_on_shared_epoch_costs_zero_unseals() {
        let (alice_session, _bob) = pair_synced_sessions();
        let shared_epoch = alice_session.state_fingerprint().epoch;
        for n in [1usize, 16, 64] {
            let mut store = Store::open_in_memory().unwrap();
            for i in 0..n {
                let mut pk = vec![0u8; 24];
                pk[0..8].copy_from_slice(&(i as u64).to_be_bytes());
                // Different fingerprints, ALL on shared_epoch — real
                // candidates that the lookup must enumerate and reject.
                store
                    .mls_state_save(
                        &pk,
                        b"unrelated-blob",
                        Some(MlsStateIndex {
                            epoch: shared_epoch,
                            fingerprint: [i as u8; 16],
                        }),
                    )
                    .unwrap();
            }
            let salt = [0x66u8; 16];
            // Belongs to no candidate (the candidates' fingerprints are
            // [0..n as u8; 16], 0xEE is outside the range for n<=64).
            let marker = RestoreMarker {
                epoch: shared_epoch,
                salt,
                blinded: blind_restore_fingerprint(&[0xEEu8; 16], &salt),
            };
            let (outcome, cost) = resolve_restore_marker(&marker, &store);
            assert!(matches!(outcome, RestoreOutcome::NoMatch));
            assert_eq!(
                cost,
                ScanCost::default(),
                "N={n} candidates on ONE epoch, none matches — zero unseal \
                    (rows_examined/blobs_unsealed/sessions_decoded all 0)"
            );
        }
    }

    // ---- A-S1-RESTORE-SCAN-PREAUTH: regression on the defect itself ----

    /// Previously this was an enumeration of the whole table with `unseal` +
    /// `Session::from_snapshot` on every row — 24 bytes from an unauthenticated neighbour
    /// cost the node O(N) decryptions synchronously in the `select!` arm. Before the fix:
    /// N=256 → 256 unseal + 256 decode, 742 ms.
    #[test]
    fn garbage_marker_costs_nothing_regardless_of_table_size() {
        let (alice_session, _bob) = pair_synced_sessions();
        for n in [1usize, 16, 256] {
            let mut store = Store::open_in_memory().unwrap();
            for i in 0..n {
                let mut pk = vec![0u8; 24];
                pk[0..8].copy_from_slice(&(i as u64).to_be_bytes());
                save_indexed(&mut store, &pk, &alice_session);
            }
            // The form changes, the meaning does not: epoch+99 matches no
            // row regardless of blinded.
            let salt = [0x44u8; 16];
            let marker = RestoreMarker {
                epoch: alice_session.state_fingerprint().epoch + 99,
                salt,
                blinded: blind_restore_fingerprint(&[0xAB; 16], &salt),
            };
            let (outcome, cost) = resolve_restore_marker(&marker, &store);
            assert!(matches!(outcome, RestoreOutcome::NoMatch));
            assert_eq!(
                cost,
                ScanCost::default(),
                "N={n}: a garbage marker must not cost a single decryption"
            );
        }
    }

    /// The second half of the same root: `DriftDetected` was issued on a match of
    /// one `epoch`. The epoch is a small integer (here 1), it is guessed by
    /// enumeration, and an ARBITRARY peer was named for it — LR carries no
    /// long-term identity of the initiator. The user got the dialog
    /// "session drifted" and `ResetRatchet` tore down a healthy session.
    #[test]
    fn guessing_the_epoch_no_longer_names_an_unrelated_peer() {
        let (alice_session, _bob) = pair_synced_sessions();
        let mut store = Store::open_in_memory().unwrap();
        save_indexed(&mut store, b"innocent-peer", &alice_session);
        let real_epoch = alice_session.state_fingerprint().epoch;
        assert!(
            real_epoch < 16,
            "epoch is trivially enumerable: {real_epoch}"
        );

        for epoch in 0..16u64 {
            for fp_byte in [0x00u8, 0xFF, 0xAB] {
                // The form changes, the meaning does not: the guessed fp_byte does not match
                // the real (MLS-derived) fingerprint of "innocent-peer" at any epoch —
                // we derive blinded correctly, to preserve the intent "the attacker honestly
                // computed blinded from a guessed fingerprint", rather than slip in
                // obvious garbage.
                let salt = [0x55u8; 16];
                let marker = RestoreMarker {
                    epoch,
                    salt,
                    blinded: blind_restore_fingerprint(&[fp_byte; 16], &salt),
                };
                let (outcome, cost) = resolve_restore_marker(&marker, &store);
                assert!(
                    matches!(outcome, RestoreOutcome::NoMatch),
                    "epoch={epoch} fp={fp_byte:#04x}: a guessed epoch must not name the peer"
                );
                assert_eq!(cost, ScanCost::default());
            }
        }
    }
}
