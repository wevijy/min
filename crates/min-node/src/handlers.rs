// SPDX-License-Identifier: Apache-2.0
//! Handlers for incoming packets and helpers for building the self-announce.
//!
//! Extracted from `min-cli/src/main.rs` when `min-node` was split out (Stage 4).
//! These functions are called from `node_loop` for every `TransportEvent::Packet`.

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, LinkRequest, RNS_MTU,
    SIGNALLING_MODE,
};
use min_packet::{AnnouncePacket, DataPacket};
use min_path::PathTable;
use min_ratchet::pair_registry::PairRegistry;
use min_transport::{Transport, TransportAddr};
use rand::Rng;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::events::{
    AnnounceOutcome, DataOutcome, LinkOutcome, LinkRole, LxmfOutcome, ProofOutcome,
};
use crate::link_state::{self, LinkRegistry};
use crate::node::ttl_deadline;
use crate::nonce_cache::NonceTracker;
use crate::pair_intake::PairCounter;

mod announce;
mod data;
mod link_data;
mod spool;

#[cfg(test)]
pub(crate) use announce::past_stamp;
#[cfg(test)]
use announce::*;
pub use announce::{
    announce_wire_observed, build_path_response_announce, build_self_announce,
    drop_unverified_slot, generate_random_hash, handle_incoming_announce, random_hash_at,
    warm_up_path_table,
};
use data::*;
pub use data::{handle_incoming_data, handle_incoming_data_paired};
pub use link_data::{handle_incoming_link_data, ingest_link_lxmf, LinkDataOutcome};
pub(crate) use spool::spool_locked_group_message;
use spool::*;

/// Responder-side LR handler: check the addressing, derive the session key, sign LP,
/// register the session, and send LP to the initiator directly (`transport.send_to`).
///
/// `Some(LinkOutcome)` — the link is registered (even if the LP send_to failed:
/// local state treats the link as active, and the watchdog will catch the mismatch).
/// `None` — LR is not addressed to our destination, skipped.
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_link_request<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    handle_incoming_link_request_for(
        clock,
        lr,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        None,
        transport,
        from,
        link_registry,
    )
    .await
}

/// [`handle_incoming_link_request`] that may also answer for a hosted channel:
/// `channel_key` is the key of the `min.channel` address `lr` names, when this
/// node hosts it (`CHANNEL-S1`).
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_link_request_for<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    channel_key: Option<&PrivateIdentity>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    // Step 4.5 Phase 2b: LR may be addressed to a delivery or propagation destination
    // (one identity keypair, different name_hash). Tag the session for dispatch of
    // link data. The same `me` for DH/LP signature — RNS allows several
    // destinations for one identity.
    // `CHANNEL-S1`: a hosted channel answers with its own key; the caller
    // passes it only for a channel address of this node.
    let (target_kind, me) = if lr.destination_hash == my_lxmf_dest.hash {
        (link_state::LinkTargetKind::Delivery, me)
    } else if my_propagation_dest.is_some_and(|d| d.hash == lr.destination_hash) {
        (link_state::LinkTargetKind::Propagation, me)
    } else if let Some(channel_key) = channel_key {
        (
            link_state::LinkTargetKind::Channel {
                dest: lr.destination_hash,
            },
            channel_key,
        )
    } else {
        tracing::debug!(
            target_hash = %hex::encode(lr.destination_hash),
            my_hash = %hex::encode(my_lxmf_dest.hash),
            "LR not to our destination — ignored"
        );
        return None;
    };

    let link_id = compute_link_id(lr);

    // SIM-FIND-4: a duplicate LR (flooding in a loop topology yields ≥2 copies) must NOT
    // re-key the session: the initiator has already committed to the key from the first
    // LP, and a fresh ephemeral = permanent key divergence. Idempotence: re-send the stored
    // byte-identical LP (which also heals a lost LP).
    if let Some(existing) = link_registry.get(&link_id) {
        if let Some(lp_wire) = existing.responder_lp_wire.clone() {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "duplicate LR — re-sending stored LP (idempotent)"
            );
            if let Err(e) = transport.send_to(from, lp_wire).await {
                warn!(error = %e, peer = ?from, "duplicate-LR LP re-send failed");
            }
        } else {
            // A session with this link_id exists, but we are the initiator (the LP was not stored):
            // a collision is impossible by construction (link_id = hash of the fields of the LR
            // from the initiator); the duplicate is simply dropped.
            tracing::debug!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "duplicate LR for non-responder session — drop"
            );
        }
        return None;
    }

    let my_ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = my_ephemeral.public().encryption_pub_bytes();
    let my_long_term_ed25519_pub = me.public().sign_pub_bytes();

    let shared = my_ephemeral.diffie_hellman(&lr.initiator_x25519_pub);
    // SEC-4: key material is wrapped at the point of computation — zeroized on any
    // exit from the function (including the early return below).
    let derived_key: Zeroizing<[u8; 64]> =
        Zeroizing::new(min_crypto::derive_session_key(&shared, &link_id));

    let signalling = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
    let signed = signed_data_for_proof(
        &link_id,
        &my_x25519_pub,
        &my_long_term_ed25519_pub,
        Some(&signalling),
    );
    let signature = me.sign(&signed);

    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub: my_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,  // S6-A4b: PQ-leg wiring in the Link SM
        responder_mldsa_sig: None, // S8c-6: ML-DSA proof only on a PQ Link (pq_link.rs)
    };

    let now = clock.now();
    let lp_wire = lp.to_bytes();
    let evicted = link_registry.insert(link_state::LinkSession {
        link_id,
        derived_key,
        role: link_state::LinkRole::Responder,
        target_kind,
        state: link_state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: Some(lp_wire.clone()),
        source: Some(from),
        // `LINK-PQ-UPGRADE` §3.3: what an upgrade of this Link binds.
        pq: link_state::LinkPq {
            tb: Some(min_ratchet::link_upgrade::Tb::new(
                &link_id,
                &lr.destination_hash,
                &lr.initiator_x25519_pub,
                &lr.initiator_ed25519_pub,
                &my_x25519_pub,
            )),
            ..Default::default()
        },
    });

    // `LINK-COUNT-UNCAPPED`: triggering the cap gives ONE line for EACH
    // foreign LR, so under a flood it is ~96 lines/s, two hex values in each.
    // Hence `debug`, not `warn`: otherwise an attack bounded in memory would
    // become unbounded in logs and on disk. Observability is provided by the
    // `responder_links_evicted` counter (which also goes into the min-sim campaign),
    // an instrument rather than a stderr line that nobody reads anyway.
    //
    // We deliberately do NOT send LINKCLOSE to an evicted peer: the teardown goes out via
    // `broadcast` (see the STALE arm of `node_loop`), so one foreign LR would
    // produce a frame to ALL neighbours — a ready-made amplifier. The peer learns of the
    // Link's death from its own watchdog, which is exactly what it is for.
    if let Some(ref v) = evicted {
        tracing::debug!(
            evicted_link_id = %hex::encode(v.link_id),
            new_link_id = %hex::encode(link_id),
            responder_links = link_registry.responder_len(),
            cap = link_state::MAX_RESPONDER_LINKS,
            "LINK-COUNT-UNCAPPED: unsolicited Link session ceiling — unconfirmed session evicted"
        );
    }

    // SEC-7: we do NOT log the session key material (not even a preview).
    info!(
        link_id = %hex::encode(link_id),
        live_links = link_registry.len(),
        peer = ?from,
        "Link established (responder side) — sending LRPROOF to initiator"
    );

    if let Err(e) = transport.send_to(from, lp_wire).await {
        warn!(error = %e, peer = ?from, "LP send failed");
    }

    Some(LinkOutcome {
        link_id,
        role: LinkRole::Responder,
        evicted_link_id: evicted.map(|v| v.link_id),
    })
}

/// PROOF receipt: lookup in proof_index, verify, mark_delivered. Returns
/// `Some(ProofOutcome)` if the PROOF was verified and the outbox row was
/// marked delivered; `None` — the PROOF was ignored (unknown
/// packet_hash, verify failure, no identity in the path table, etc.).
pub fn handle_incoming_proof(
    proof: &min_packet::ProofPacket,
    store: &min_store::Store,
    path_table: &PathTable,
) -> Option<ProofOutcome> {
    let outbox_id = match store.proof_lookup(proof.packet_hash) {
        Ok(Some(id)) => id,
        Ok(None) => {
            tracing::trace!(
                packet_hash = %hex::encode(proof.packet_hash),
                "PROOF for unknown packet_hash — ignored"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "proof_lookup failed");
            return None;
        }
    };

    let outbox = match store.outbox_get(outbox_id) {
        Ok(Some(o)) => o,
        Ok(None) => {
            tracing::warn!(outbox_id, "proof_index points at a missing outbox row");
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "outbox_get failed");
            return None;
        }
    };

    let entry = match path_table.get(&outbox.dest_hash) {
        Some(e) => e,
        None => {
            tracing::debug!(
                dest = %hex::encode(outbox.dest_hash),
                outbox_id,
                "no identity in path table for verify PROOF — ignored"
            );
            return None;
        }
    };

    if !proof.verify(&entry.public_identity) {
        tracing::warn!(
            dest = %hex::encode(outbox.dest_hash),
            outbox_id,
            kind = ?proof.kind,
            "PROOF signature invalid"
        );
        return None;
    }

    let store_kind = match proof.kind {
        min_packet::ProofKind::Packet => min_store::outbox::ProofKind::Packet,
        min_packet::ProofKind::Lxmf => min_store::outbox::ProofKind::Lxmf,
    };
    match store.outbox_mark_delivered(outbox_id, store_kind) {
        Ok(()) => {
            tracing::info!(
                outbox_id,
                kind = ?proof.kind,
                dest = %hex::encode(outbox.dest_hash),
                "PROOF verified → outbox marked delivered"
            );
            Some(ProofOutcome {
                send_id: outbox.send_id,
                kind: proof.kind,
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, outbox_id, "outbox_mark_delivered failed");
            None
        }
    }
}

/// A file store opened again after its file was made read-only: every
/// write fails with an SQLite error, which is not `Locked`. The guard
/// write proves the scene before a test leans on it.
#[cfg(test)]
pub(crate) fn read_only_store(tag: &str) -> (min_store::Store, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!(
        "min-ro-{tag}-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    drop(min_store::Store::open(&path, None).expect("a store of its own file"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    let store = min_store::Store::open(&path, None).expect("the same file, read-only");
    assert!(
        matches!(
            store.pair_seen_insert(&[0u8; 32], 0),
            Err(min_store::StoreError::Sqlite(_))
        ),
        "the scene did not assemble: a write did not fail with an SQLite error"
    );
    (store, path)
}

/// A gate for tests that are about dispatch, not about payment for entry:
/// a node WITHOUT anti-spam (`enforce_stamps = false`) is a valid production configuration,
/// not a test loophole. `PKT-F10b` itself is checked separately
/// (`crate::propagation::ingest_policy_tests`, `tests/propagation_stamp.rs`).
#[cfg(test)]
pub(crate) fn no_stamp_gate() -> crate::propagation::PropagationGate {
    crate::propagation::PropagationGate::from_config(&crate::config::PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

/// Test helper (TASK-170 §8): a single packet opens only under an inbound
/// pair, so a test that feeds `plaintext` from `sender` gets it sealed under
/// a pair `recipient` holds from `sender`, together with that registry.
/// Random bytes in the layout of the retired classic envelope around a
/// `body_len`-byte body: `eph(32) || suite(1) || nonce(24) || ct || tag(16)`.
#[cfg(test)]
pub(crate) fn classic_shaped(body_len: usize) -> Vec<u8> {
    let mut token = vec![0u8; 32 + 1 + 24 + body_len + 16];
    use rand::Rng;
    rand::rng().fill_bytes(&mut token);
    token[32] = min_crypto::suite::CryptoSuite::XChaChaPqHybrid.tag();
    token
}

#[cfg(test)]
pub(crate) fn under_test_pair(
    recipient: &PrivateIdentity,
    recipient_lxmf: [u8; ADDRESS_LEN],
    sender: [u8; ADDRESS_LEN],
    plaintext: &[u8],
) -> (DataPacket, PairRegistry) {
    use min_ratchet::pair_registry::{InboundPair, SenderTrust};
    let seed = [0x7Eu8; min_crypto::pair_envelope::PAIR_SEED_LEN];
    let mut registry = PairRegistry::default();
    registry.accept_inbound(
        InboundPair {
            sender,
            seed: Zeroizing::new(seed),
            established_at: 0,
            expires_at: u64::MAX,
            trust: SenderTrust::Contact,
            last_used: 0,
        },
        0,
    );
    let token = min_crypto::pair_envelope::seal(&recipient.public(), &seed, plaintext);
    (
        DataPacket::new(recipient_lxmf, token, min_packet::CONTEXT_NONE),
        registry,
    )
}

#[cfg(test)]
// Printing here is evidence of EXECUTION (both readings on both
// carriers, BEFORE and AFTER), not a debug trace inside the library.
// The workspace lint `print_stdout` is lifted for this module specifically — the same
// technique as in `config.rs` and `stamp.rs`.
#[allow(clippy::print_stdout)]
mod drop_unverified_slot_tests {
    //! `GROUP-FABRICATED-IN-OWNERS-NAME` §5.6, the third-round correction by the
    //! refuter.
    //!
    //! The document justifies the safety of removing a slot with the phrase 'a verified
    //! (hybrid) row is never removed by the method — the condition sits in the SQL itself'.
    //! That is true of `known_dest_forget_unverified`; it is not true of `PathTable::remove`,
    //! which is an unconditional `HashMap::remove`. For the refuter this was a reading of
    //! two functions, not a run; here it becomes a run.
    //!
    //! **Pre-registration of both outcomes.** Both readings are printed, not a
    //! verdict:
    //!
    //! | seeded | row after | path after |
    //! |---|---|---|
    //! | hybrid (`HYBRID_PUBLIC_LEN` = 2016 B) | stays | stays |
    //! | core-only (`CORE_PUBLIC_LEN` = 64 B) | removed | removed |
    //!
    //! **Evidence of execution.** Both arms read the state BEFORE and AFTER, on
    //! both carriers: 2 carriers × 2 moments × 2 arms = 8 readings, none of them 'did not fail'.
    //! The core-only arm is not 'for completeness': without it the fix 'never remove anything'
    //! would pass the hybrid arm entirely.

    use super::*;
    use min_identity::{CORE_PUBLIC_LEN, HYBRID_PUBLIC_LEN};
    use min_store::known_dest::KnownDest;

    /// Scene: a `known_destinations` row plus a `PathTable` entry for the same
    /// address. `verified` selects the width of `identity_pub`.
    fn scene(verified: bool) -> (min_store::Store, PathTable, [u8; ADDRESS_LEN]) {
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .expect("lxmf dest")
            .hash;
        let identity_pub = if verified {
            peer.public().stored_bytes()
        } else {
            peer.public().to_bytes().to_vec()
        };
        assert_eq!(
            identity_pub.len(),
            if verified {
                HYBRID_PUBLIC_LEN
            } else {
                CORE_PUBLIC_LEN
            },
            "scene not built: seeded record has the wrong verification level",
        );

        let store = min_store::Store::open_in_memory().expect("store");
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest,
                identity_pub: identity_pub.clone(),
                next_hop: Some([0x11; ADDRESS_LEN]),
                hops: 1,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .expect("known_dest_upsert");

        let mut table = PathTable::new();
        table.seed(
            dest,
            min_path::PathEntry {
                public_identity: PublicIdentity::from_stored_bytes(&identity_pub)
                    .expect("stored bytes round-trip"),
                hops: 1,
                transport_id: Some([0x11; ADDRESS_LEN]),
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        (store, table, dest)
    }

    fn row_len(store: &min_store::Store, dest: [u8; ADDRESS_LEN]) -> Option<usize> {
        store
            .known_dest_get(dest)
            .expect("known_dest_get")
            .map(|kd| kd.identity_pub.len())
    }

    #[test]
    fn an_unverified_slot_is_dropped_from_both_carriers() {
        let (store, mut table, dest) = scene(false);
        let before = (row_len(&store, dest), table.get(&dest).is_some());
        let verdict = drop_unverified_slot(&store, &mut table, dest);
        let after = (row_len(&store, dest), table.get(&dest).is_some());
        println!("core-only: before={before:?} verdict={verdict:?} after={after:?}");

        assert_eq!(
            before,
            (Some(CORE_PUBLIC_LEN), true),
            "scene not built: no unverified record on one of the carriers",
        );
        assert_eq!(verdict, (true, true));
        assert_eq!(after, (None, false), "unverified slot survived removal");
    }

    #[test]
    fn a_verified_slot_keeps_both_its_row_and_its_path() {
        let (store, mut table, dest) = scene(true);
        let before = (row_len(&store, dest), table.get(&dest).is_some());
        let verdict = drop_unverified_slot(&store, &mut table, dest);
        let after = (row_len(&store, dest), table.get(&dest).is_some());
        println!("hybrid: before={before:?} verdict={verdict:?} after={after:?}");

        assert_eq!(
            before,
            (Some(HYBRID_PUBLIC_LEN), true),
            "scene not built: no verified record on one of the carriers",
        );
        assert_eq!(verdict, (false, false));
        assert_eq!(
            after,
            (Some(HYBRID_PUBLIC_LEN), true),
            "an address bound by a PQ bundle had its carrier removed — exactly what the rule \
                promises not to do",
        );
    }
}

#[cfg(test)]
mod path_response_context_tests {
    //! `PATH-RESPONSE-CONTEXT`: the producer of context `0x0B`.
    //!
    //! Before this fix there was no producer at all: the reply to a path request was built by
    //! the same `build_self_announce`, so `path_response (0x0B)` = 0 transmissions in all 27
    //! scenes of the simulator with a live `path_request`, and the `is_path_response` field
    //! existed only on receive.

    use super::*;
    use min_identity::ADDRESS_LEN;
    use min_packet::announce::{CONTEXT_NONE, CONTEXT_PATH_RESPONSE};

    /// Offset of the context byte in a HEADER_1 announce: flags(1) + hops(1) + address.
    const CONTEXT_AT: usize = 1 + 1 + ADDRESS_LEN;

    fn me_and_dest() -> (PrivateIdentity, Destination) {
        let me = PrivateIdentity::generate();
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        (me, dest)
    }

    #[test]
    fn path_request_reply_carries_path_response_context() {
        let (me, dest) = me_and_dest();
        let answer = build_path_response_announce(&me, b"name", &dest, Clock::real());
        assert!(answer.is_path_response);
        assert_eq!(answer.to_bytes()[CONTEXT_AT], CONTEXT_PATH_RESPONSE);
    }

    /// Control arm: the tick card MUST stay `CONTEXT_NONE`.
    /// Without it, 'the context is set' would be indistinguishable from 'the context is
    /// always set', and that would mark all the node's announce traffic as replies.
    #[test]
    fn the_periodic_card_stays_context_none() {
        let (me, dest) = me_and_dest();
        let tick = build_self_announce(&me, b"name", &dest, Clock::real());
        assert!(!tick.is_path_response);
        assert_eq!(tick.to_bytes()[CONTEXT_AT], CONTEXT_NONE);
    }

    /// Marking does not touch the signature: `build_signed_data` does not cover the context
    /// byte. If that ever stops being true, the reply to a path request would stop verifying
    /// at the receiver — that is, exactly the thing it is sent for would break.
    /// it breaks exactly what it is sent for.
    #[test]
    fn marking_does_not_break_verification() {
        let (me, dest) = me_and_dest();
        let answer = build_path_response_announce(&me, b"name", &dest, Clock::real());
        answer.verify(None).expect("a marked response must verify");

        // And the bytes other than the context match an unmarked card from the same
        // build — that is, the marking changes EXACTLY one byte.
        let mut plain = answer.clone();
        plain.is_path_response = false;
        let (a, b) = (answer.to_bytes(), plain.to_bytes());
        assert_eq!(a.len(), b.len());
        let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        assert_eq!(diff, vec![CONTEXT_AT], "the mark must change one byte");
    }
}

#[cfg(test)]
mod envelope_prefix_collision_tests {
    //! The envelope marker (`0xC0`) is a hint, not a discriminator.
    //!
    //! In a classic packet, `encrypted_token` starts with an ephemeral
    //! X25519 key whose first byte is uniformly random. Previously every
    //! 256-th such packet went into SEC-3 envelope parsing, did not open,
    //! and was SILENTLY LOST, and the proof had already been sent to the sender, so the
    //! loss looked like delivery. It surfaced only as an 'intermittent' failing test
    //! (`sec5_unverified_strip`, 1 run out of 4 on a full `--workspace`).
    //! on a full `--workspace` run).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    /// Build a single packet under the pair whose first envelope byte
    /// matches the SEC-3 marker. Brute force is the only way: the byte comes from the
    /// ephemeral key, which cannot be set.
    fn paired_packet_with_envelope_prefix(
        recipient: &PrivateIdentity,
        dest_hash: [u8; ADDRESS_LEN],
        sender: [u8; ADDRESS_LEN],
        plaintext: &[u8],
    ) -> (min_packet::DataPacket, PairRegistry) {
        for _ in 0..100_000 {
            let (data, pairs) = under_test_pair(recipient, dest_hash, sender, plaintext);
            if data.encrypted_token.first()
                == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
            {
                return (data, pairs);
            }
        }
        panic!("in 100k attempts the first byte 0xC0 did not come up — this is not 1/256");
    }

    #[test]
    fn paired_packet_starting_with_envelope_prefix_is_not_lost() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let body = "не потеряйся".as_bytes();
        let wire = min_lxmf::build_with_ttl(&alice, bob_lxmf.hash, 1700.0, body, None);
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) =
            paired_packet_with_envelope_prefix(&bob, bob_lxmf.hash, alice_lxmf.hash, &wire);
        assert_eq!(
            data.encrypted_token.first(),
            Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX),
            "test fixture: the packet must look like an envelope"
        );

        // `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: Alice's card is put into the table
        // EXPLICITLY. Previously an empty `PathTable` stood here, and the test passed only
        // because a message from an unknown sender went on further (with the
        // SEC-5 body zeroed). The subject of the test is the first-byte collision, not
        // receiving from a stranger, so the scene is built the way the node
        // actually sees it: the author is known and verifiable.
        let mut table = PathTable::new();
        table.record(
            &min_packet::AnnouncePacket::build(
                &alice,
                &alice_lxmf,
                crate::handlers::past_stamp(0x11),
                b"",
            ),
            alice.public(),
        );

        let out = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        let lxmf = out
            .lxmf
            .expect("a packet under the pair must not be lost due to a first-byte match");
        assert_eq!(
            lxmf.source_hash,
            Destination::single_input(&alice.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash
        );
        assert_eq!(lxmf.timestamp, 1700.0);
    }
}

#[cfg(test)]
mod unknown_source_tests {
    //! `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: a sender we do NOT know at all (there is
    //! no entry in `path_table`) is the third receive case, and until this fix the only
    //! one with neither holding nor retry.
    //!
    //! The two neighbouring cases are covered: known and verified ⇒ accept; known
    //! only from a slim card ⇒ [`DataOutcome::needs_bundle`], the message waits for
    //! binding and is parsed again. But 'not known at all' fell into
    //! `verified = false`, where `LxmfOutcome::from_parsed` zeroes ALL fields,
    //! including `group_msg`. A group message disappeared silently, the opportunistic
    //! fan-out has no retry, and the sender had already been sent the
    //! proof, so the loss looked like delivery.
    //!
    //! The event order in the mesh makes this ordinary, not an edge case: the packet
    //! arrives over TCP/BLE from a neighbour immediately, while the sender's card comes
    //! with its own tick (up to a second later). Measured on `group_member_relay_offline_owner`:
    //! 3 failures out of 20 runs before the fix.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    #[test]
    fn group_app_msg_from_unknown_source_is_held_not_destroyed() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let group_id = [0x5au8; 16];
        let ciphertext = vec![0xC1u8; 64];
        let wire =
            min_lxmf::build_mls_app_msg(&sender, my_lxmf.hash, 1700.0, &group_id, &ciphertext);
        let sender_lxmf =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) = under_test_pair(&me, my_lxmf.hash, sender_lxmf.hash, &wire);

        // The key condition of the scene: the path table is EMPTY, the sender's card
        // has not arrived yet.
        let out = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &PathTable::new(),
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        assert!(
            out.needs_bundle.is_some(),
            "a message from an unknown sender must be held until binding, not half-parsed"
        );
        assert!(
            out.proofs.is_empty(),
            "acknowledging receipt of what we did not accept means showing the sender a delivery \
                instead of a loss"
        );
        assert!(
            out.lxmf.is_none(),
            "no empty stub goes up: all fields would be zeroed by SEC-5 anyway, and group_msg is \
                lost"
        );
    }

    /// `GROUP-SIZE-CEILING-IS-SILENT` step 2: a payload assembled by a Resource is
    /// checked against the CARRIER's ceilings.
    ///
    /// The arm takes a Welcome between two ceilings and asserts both halves at once:
    /// a single packet drops it (DoS resistance intact), while this entry point
    /// passes it byte for byte. Without the second half the first would read as
    /// 'ceiling raised everywhere'; without the first, the green result would tell nothing apart.
    #[test]
    fn resource_over_link_reads_a_welcome_past_the_single_packet_cap() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let sender_lxmf =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let welcome: Vec<u8> = (0..12_000u32).map(|i| (i ^ 0x5A) as u8).collect();
        assert!(
            (welcome.len() as u64) > min_lxmf::MAX_WELCOME_BYTES
                && (welcome.len() as u64) <= min_lxmf::MAX_WELCOME_CARRIED_BYTES,
            "scene precondition: the Welcome must lie BETWEEN the two caps"
        );
        let raw = min_lxmf::build_mls_welcome(&sender, my_lxmf.hash, 1700.0, &welcome)
            .expect("under the carried cap");
        assert!(
            min_lxmf::parse(&raw).expect("parse").mls_welcome.is_none(),
            "control: a single packet must stay at its own ceiling"
        );

        let mut table = PathTable::new();
        table.seed(
            sender_lxmf.hash,
            min_path::PathEntry {
                public_identity: sender.public(),
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &me, true, None)
            .expect("the outcome must be");
        assert!(
            out.verified,
            "execution proof: without verify, SEC-5 would cut the field for another reason"
        );
        assert_eq!(
            out.mls_welcome.as_deref(),
            Some(welcome.as_slice()),
            "the carrier payload must deliver Welcome byte-for-byte"
        );
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`, the adjacent half of the same rule.
    ///
    /// The Link is classic ⇒ a Resource can also deliver one from someone whose signature
    /// cannot be checked. Such a letter used to come up as an ordinary outcome, but with a
    /// body stripped by SEC-5: the user saw an EMPTY BUBBLE, and the message itself
    /// disappeared — the Resource arm has no retries.
    #[test]
    fn resource_over_link_from_an_unknown_sender_is_held_not_shown_empty() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let raw = min_lxmf::build(&sender, my_lxmf.hash, 1700.0, b"the body you must not show");

        // The path table is empty — we do not know the sender at all.
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &PathTable::new(),
            Some(&store),
            &me,
            true,
            None,
        )
        .expect("the outcome must be — a silent drop would hide the cause");

        assert!(
            out.needs_bundle,
            "a Resource from an unverifiable sender must be marked for holding, not handed up"
        );
        assert!(!out.verified);
        assert!(
            out.content.is_empty(),
            "the body of an unverified sender is cut by SEC-5 — precisely why such an outcome must not be shown to the user"
        );
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            0,
            "an unaccepted message must not leave rows in history"
        );
    }
}

#[cfg(test)]
mod proof_after_verify_tests {
    //! `PROOF-SENT-BEFORE-SIGNATURE-CHECK`. The transport proof was sent right
    //! after `min_crypto::decrypt`, that is, before `min_lxmf::parse` and before
    //! the signature check. Decryption by acquaintance is not that: our
    //! core public key travels in every profile card, so anyone who has heard one
    //! can seal to us and get a delivery receipt back.
    //! In RNS the proof decision belongs to the addressee's `proof_strategy`; the default
    //! `PROVE_NONE` (`Destination.py:160`).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    struct Scene {
        me: PrivateIdentity,
        my_lxmf: Destination,
        sender: PrivateIdentity,
        table: PathTable,
        store: min_store::Store,
    }

    fn scene() -> Scene {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let sender = PrivateIdentity::generate();
        let sender_dest =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let announce = min_packet::AnnouncePacket::build(
            &sender,
            &sender_dest,
            crate::handlers::past_stamp(0x51),
            b"s",
        );
        let mut table = PathTable::new();
        // The sender is known and PQ-bound — the A5 hold gate does not apply to them,
        // so the signature alone decides the question.
        assert!(table.record(&announce, sender.public()));
        assert!(table.get(&sender_dest.hash).unwrap().is_pq_bound());
        Scene {
            me,
            my_lxmf,
            sender,
            table,
            store: min_store::Store::open_in_memory().unwrap(),
        }
    }

    fn feed(scene: &Scene, plaintext: &[u8]) -> DataOutcome {
        let sender_lxmf =
            Destination::single_input(&scene.sender.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) =
            under_test_pair(&scene.me, scene.my_lxmf.hash, sender_lxmf.hash, plaintext);
        handle_incoming_data_paired(
            Clock::real(),
            &data,
            &scene.me,
            &scene.my_lxmf.hash,
            None,
            &scene.table,
            Some(&scene.store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        )
    }

    /// Positive control of the scene: a genuine message does get a proof.
    /// Without it, 'no proof' below would read as receive being broken altogether.
    #[test]
    fn verified_message_still_gets_its_proofs() {
        let s = scene();
        let wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"real body");
        let out = feed(&s, &wire);
        assert!(
            out.lxmf.as_ref().is_some_and(|m| m.verified),
            "precondition: the scene brings the message to verified"
        );
        assert!(
            !out.proofs.is_empty(),
            "a proof is sent for the accepted message"
        );
    }

    /// Anyone who has heard our card can seal junk to us.
    /// It cannot be parsed as LXMF — and a receipt cannot be sent for it either.
    #[test]
    fn undecodable_payload_gets_no_proof() {
        let s = scene();
        let out = feed(&s, b"this is not an LXMF message at all");
        assert!(out.lxmf.is_none());
        assert!(
            out.proofs.is_empty(),
            "a proof for an unparsed payload — an acknowledgement of receipt to someone who delivered nothing"
        );
    }

    /// The sharpest arm: the sender is KNOWN and bound, so the A5 hold gate lets it through,
    /// and the signature does not match. Before the fix such a packet got a transport
    /// proof.
    #[test]
    fn known_sender_with_broken_signature_gets_no_proof() {
        let s = scene();
        let mut wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"forged body");
        wire[min_lxmf::DESTINATION_LEN * 2] ^= 0xFF;
        let out = feed(&s, &wire);
        assert!(
            out.needs_bundle.is_none(),
            "precondition of the arm: the bound sender under the A5 hold does not land — otherwise the test would measure a different gate"
        );
        assert!(
            out.lxmf.as_ref().is_some_and(|m| !m.verified),
            "precondition of the arm: the path ran to the end, the signature did not match"
        );
        assert!(
            out.proofs.is_empty(),
            "acknowledging a message with a mismatched signature is not allowed"
        );
    }

    /// TASK-255: a group ack and a group-meta fragment are meta, not empty
    /// letters: neither leaves a row in the 1-1 history.
    #[test]
    fn a_group_ack_and_a_fragment_leave_no_empty_letter() {
        let s = scene();
        let ack = min_lxmf::build_group_ack(&s.sender, s.my_lxmf.hash, 1700.0, &[0xA1; 32], 3);
        let frag = min_lxmf::build_group_meta_frag(
            &s.sender,
            s.my_lxmf.hash,
            1701.0,
            &[0xF7; min_lxmf::GROUP_META_FRAG_ID_LEN],
            0,
            2,
            b"chunk",
        );
        for wire in [ack, frag] {
            let out = feed(&s, &wire);
            assert!(
                out.lxmf.as_ref().is_some_and(|m| m.verified),
                "precondition: the message was taken, signature and all"
            );
        }
        assert_eq!(
            s.store.inbox_list(10).unwrap().len(),
            0,
            "group meta is not a letter"
        );
    }
}

#[cfg(test)]
mod group_catchup_meta_tests {
    //! TASK-170 §5: a catch-up is meta, not an empty letter.
    use super::*;
    use min_identity::PrivateIdentity;
    use min_lxmf::{CatchupMessage, GroupCatchup};

    #[test]
    fn a_catchup_carries_meta() {
        let catchup = GroupCatchup {
            group_id: vec![0xE1; 32],
            messages: vec![CatchupMessage {
                msg_ts_ms: 1,
                body: b"late".to_vec(),
            }],
        };
        let me = PrivateIdentity::generate();
        let wire =
            min_lxmf::build_group_catchup(&me, [0xD0; ADDRESS_LEN], 1.0, &catchup).expect("build");
        let parsed = min_lxmf::parse(&wire).expect("parse");
        assert!(carries_meta_payload(&parsed));
    }
}

#[cfg(test)]
mod channel_post_tests {
    //! MSGR-CHANNEL C-S2 regression: a channel-post must NOT land in the subscriber's
    //! inbox (it is roster history, not a DM). Before the fix the `is_meta_msg` check in
    //! handlers.rs was duplicated: ChannelPostReceived was emitted and
    //! inbox_insert also fired ⇒ the subscriber saw the post BOTH in the roster view
    //! AND in the DM thread with the owner.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::AnnouncePacket;
    use min_store::roster::RosterPolicy;

    fn make_announce(me: &PrivateIdentity) -> AnnouncePacket {
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        AnnouncePacket {
            destination_hash: dest.hash,
            public_key: me.public().to_bytes(),
            name_hash: [0u8; 10],
            random_hash: [0u8; 10],
            signature: [0u8; 64],
            app_data: Vec::new(),
            hops: 0,
            transport_id: None,
            is_path_response: false,
        }
    }

    #[test]
    fn channel_post_does_not_get_inserted_into_inbox() {
        let alice = PrivateIdentity::generate(); // owner
        let bob = PrivateIdentity::generate(); // subscriber
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        // Bob's store: roster owned by Alice (subscribed).
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&alice.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);

        // Bob's PathTable knows Alice (needed for the verify branch).
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // Alice encodes a channel-post → Bob (DataPacket).
        let raw =
            min_lxmf::build_channel_post(&alice, bob_lxmf.hash, 1.0, b"hello channel", &rid_hex);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store not locked in the test)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        // outcome.lxmf.channel_id == Some — this is a channel-post.
        let lxmf = outcome.lxmf.expect("lxmf parsed");
        assert_eq!(
            lxmf.channel_id.as_deref(),
            Some(rid_hex.as_str()),
            "channel_id must be kept (sender-verify applies on emit)"
        );
        assert!(lxmf.verified, "Alice known via PathTable → verified");

        // Main invariant: the inbox is empty (the channel-post is NOT stored as a DM).
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "channel-post must NOT reach the inbox; got {} rows",
            inbox.len()
        );
    }

    #[test]
    fn regular_dm_still_inserted_after_fix() {
        // Regression on the other side: the is_channel_post fix must NOT break the
        // ordinary path — a DM without channel_id is still written to the inbox.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"normal dm", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );
        handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store not locked in the test)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let inbox = store.inbox_list(10).unwrap();
        assert_eq!(inbox.len(), 1, "a regular DM reaches the inbox");
        assert_eq!(inbox[0].content, b"normal dm");
    }

    /// SCRSEC-2 FT-net3 bug-3: screen policy (`min:noss`) — an empty meta LXMF.
    /// It must pass as an outcome (node.rs emits ScreenPolicyReceived), but NOT
    /// land in the inbox — otherwise an empty line on every chat open or flip.
    #[test]
    fn screen_policy_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // FWD-POLICY (unit 15): the chat policy travels in ONE packet with both
        // flags — we check exactly that form, not the old single-flag one.
        let raw = min_lxmf::build_screen_policy(&alice, bob_lxmf.hash, 1.0, true, true);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store not locked in the test)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf parsed");
        assert!(lxmf.verified, "Alice known via PathTable → verified");
        assert_eq!(lxmf.noss, Some(true), "policy saved for emit");
        assert_eq!(
            lxmf.nofwd,
            Some(true),
            "the no-export restriction arrived in the same packet"
        );
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "screen-policy must NOT reach the inbox; got {} rows",
            inbox.len()
        );
    }

    /// SCRSEC-2 FT-net3 bug-3: screenshot notify (`min:ss_taken`) — the same
    /// invariant (an empty meta LXMF does not clutter the inbox).
    #[test]
    fn screenshot_taken_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_screenshot_taken(&alice, bob_lxmf.hash, 1.0);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store not locked in the test)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf parsed");
        assert!(lxmf.verified && lxmf.ss_taken, "verified + ss_taken flag");
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "screenshot-notify must NOT reach the inbox; got {} rows",
            inbox.len()
        );
    }

    /// GROUP-ROLES FT-net regression (v11): signed `min:member_block`
    /// (admin-block fan-out, an empty meta LXMF) does not land in the inbox.
    #[test]
    fn member_block_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let group_id = [0x42u8; 16];
        let target = [0x07u8; ADDRESS_LEN];
        let raw =
            min_lxmf::build_member_block(&alice, bob_lxmf.hash, 1.0, &group_id, &target, true);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf parsed");
        assert!(lxmf.verified, "Alice known via PathTable → verified");
        assert!(
            lxmf.member_block.is_some(),
            "member_block saved for consume"
        );
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "member_block must NOT reach the inbox; got {} rows",
            inbox.len()
        );
    }

    /// FT-net4 bug-2/7: a verified DM with a locked Store (DEK collapsed, background) +
    /// background delivery ON ⇒ `inbox_insert` gives `Err(Locked)`, the message
    /// goes into the sealed spool (NOT dropped), and the inbox stays empty until unlock.
    #[test]
    fn locked_inbound_spooled_when_background_on() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw =
            min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"locked-while-bg", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock(); // background: DEK zeroed → inbox_insert returns Locked
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // background_delivery ON
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert!(
            outcome.lxmf.is_none(),
            "spooled ⇒ live outcome suppressed (LxmfReceived only on drain, no duplicate)"
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "Locked + bg ON ⇒ message in spool"
        );
        // M4: spooled_sender = the sender's delivery-dest ⇒ node.rs emits a
        // content-less BackgroundMessageSpooled (the FGS notification is still collapsed).
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        assert_eq!(
            outcome.spooled_sender,
            Some(alice_lxmf.hash),
            "spooled ⇒ spooled_sender = source_hash for the notification"
        );
    }

    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: the same message arriving
    /// twice (direct delivery + an offline envelope from a propagation node on top
    /// of it) gives EXACTLY ONE row in the inbox — and the second time honestly
    /// reports this with the `duplicate` flag.
    ///
    /// **The second half matters more than the first:** the duplicate is still returned
    /// as `Some(outcome)` with `verified = true`. That is exactly what the receipt rests on
    /// (`ingest_secure_app_body` queues `pending_acks` by `is_body && verified`), and without
    /// an ACK the sender could not tell a duplicate from a loss and would keep resending
    /// until the queue's TTL: 'dedup' would turn into
    /// an eternal storm.
    #[test]
    fn duplicate_inbound_inserts_once_but_still_acks() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // A byte-identical copy is exactly what the delivery-tick repeat and
        // the offline envelope do: the same builder, the same fixed wire-ts,
        // Ed25519 is deterministic.
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"one and only",
            None,
            None,
            None,
            &[],
        );

        let first = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("first copy parsed");
        assert!(!first.duplicate, "first delivery — not a duplicate");
        assert_eq!(store.inbox_list(10).unwrap().len(), 1);

        let second = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("the duplicate is parsed too — else there is nothing to acknowledge with");
        assert!(second.duplicate, "second copy marked as a duplicate");
        assert!(
            second.verified,
            "the duplicate stays verified ⇒ ACK goes out and the sender's retries stop"
        );
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            1,
            "no second row appeared in the chat"
        );
    }

    /// Counter-check to the test above: DIFFERENT messages from the same peer are not
    /// touched by dedup. Without it, 'dedup' could collapse the whole correspondence,
    /// and the first test would not notice.
    #[test]
    fn distinct_messages_from_same_peer_both_land() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        for (ts, body) in [
            (1750000000.5f64, &b"first"[..]),
            (1750000001.5, &b"second"[..]),
        ] {
            let raw = min_lxmf::build_with_attachments(
                &alice,
                bob_lxmf.hash,
                ts,
                body,
                None,
                None,
                None,
                &[],
            );
            let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
                .expect("parsed");
            assert!(!out.duplicate);
        }
        assert_eq!(store.inbox_list(10).unwrap().len(), 2);
    }

    /// `UX-D-3-resource-via-relay`: a large attachment that came by Resource from a peer
    /// behind relays is marked `via_relay`, just like the text from the same peer. Previously
    /// only a single packet set the flag, so the same correspondence looked 'via relay' right
    /// up to the first attachment.
    ///
    /// The distance is taken from the path table (the `hops` of the sender's announce),
    /// since a payload assembled by a Resource has no hop counter of its own.
    #[test]
    fn resource_lxmf_from_relayed_peer_is_marked_via_relay() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let mut relayed = make_announce(&alice);
        relayed.hops = 2;
        table.record(&relayed, alice.public());

        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"big attachment body",
            None,
            None,
            None,
            &[],
        );
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &table,
            Some(&store),
            &bob,
            true,
            Some("deadbeef".to_owned()),
        )
        .expect("parsed");

        assert!(out.verified, "test precondition: the sender is verifiable");
        assert!(
            out.via_relay,
            "an attachment from a peer two hops away must carry the same path label as the text \
                from that same peer"
        );
    }

    /// A control arm for the test above. Without it, 'always set `true`' would pass
    /// the check: a neighbour one hop away is not a relay, and the icon would mean
    /// nothing at all for it.
    #[test]
    fn resource_lxmf_from_direct_neighbour_is_not_via_relay() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        // `make_announce` gives `hops = 0` — the peer was heard directly.
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"big attachment body",
            None,
            None,
            None,
            &[],
        );
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &table,
            Some(&store),
            &bob,
            true,
            Some("deadbeef".to_owned()),
        )
        .expect("parsed");

        assert!(out.verified, "test precondition: the sender is verifiable");
        assert!(!out.via_relay, "direct neighbour — not via a relay");
    }

    /// FT-net4 bug-2/7 (Resource-over-Link follow-up): a large attachment that arrived
    /// over Resource-over-Link (`ingest_link_lxmf`) with a locked DEK (background) +
    /// toggle ON goes into the sealed spool (NOT dropped) and signals
    /// `spooled_sender` ⇒ node.rs sends `BackgroundMessageSpooled`. Closes the
    /// last residual of the attachment-spool track (this path used to drop).
    #[test]
    fn resource_lxmf_attachment_spooled_when_locked_bg_on() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // raw signed LXMF with a picture — the body of Resource-over-Link (already
        // Link/Resource-decrypted, WITHOUT identity-encrypt, as in production).
        let img = vec![0x89u8; 4096];
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1.0,
            b"big photo",
            None,
            None,
            Some(("png", &img)),
            &[],
        );

        store.lock(); // background: DEK zeroed → inbox_insert returns Locked
        let outcome = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("signed-LXMF parsed");
        assert_eq!(
            outcome.spooled_sender,
            Some(alice_lxmf.hash),
            "Resource-over-Link locked+bg ON ⇒ spooled_sender for the notification"
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "the large attachment went to the spool (not dropped)"
        );
        assert!(
            store.inbox_list(10).unwrap().is_empty(),
            "inbox empty until unlock (no live insert, drain will restore)"
        );
    }

    /// FT-net4 bug-2/7: the same scenario, but background delivery OFF ⇒ the current
    /// hard drop (the spool stays empty). Red line of maximum paranoia: zero in-flight
    /// buffer on disk at the cost of losing background messages.
    #[test]
    fn locked_inbound_dropped_when_background_off() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw =
            min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"locked-no-bg", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let _ = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            false, // background_delivery OFF
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            0,
            "Locked + bg OFF ⇒ drop, spool empty"
        );
    }

    /// TASK-282: a DM the store refused (an error other than `Locked`) is
    /// neither proven nor handed up. The proof told the sender it was
    /// delivered while nothing kept it; without one the sender resends. The
    /// control arm proves the same packet on a store that writes.
    #[test]
    fn a_dm_the_store_refused_is_not_proven() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"refused", None, None);
        let run = |store: &min_store::Store| {
            let (data, mut pairs) = under_test_pair(
                &bob,
                bob_lxmf.hash,
                make_announce(&alice).destination_hash,
                &raw,
            );
            handle_incoming_data_paired(
                Clock::real(),
                &data,
                &bob,
                &bob_lxmf.hash,
                None,
                &table,
                Some(store),
                true,
                &no_stamp_gate(),
                &mut NonceTracker::new(),
                Some(&mut pairs),
            )
        };

        let control = run(&min_store::Store::open_in_memory().unwrap());
        assert!(!control.proofs.is_empty(), "control: a stored DM is proven");
        assert!(control.lxmf.is_some(), "control: a stored DM goes up");

        let (store, path) = read_only_store("refused-dm");
        let refused = run(&store);
        let _ = std::fs::remove_file(&path);
        assert!(refused.proofs.is_empty(), "a DM nothing kept was proven");
        assert!(refused.lxmf.is_none(), "a DM nothing kept went up live");
        assert_eq!(store.spool_count().unwrap(), 0, "not Locked: no spool");
    }

    /// TASK-282, the Resource half: `ingest_link_lxmf` names a DM the store
    /// refused, so the caller can withhold the Resource proof.
    #[test]
    fn a_resource_dm_the_store_refused_is_named() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"refused", None, None);

        let store = min_store::Store::open_in_memory().unwrap();
        let control = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(!control.not_stored, "control: the inbox took it");

        let (store, path) = read_only_store("refused-resource");
        let refused = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        let _ = std::fs::remove_file(&path);
        assert!(refused.verified, "the scene: a verified DM");
        assert!(refused.not_stored, "a DM the store refused is not named");
    }

    /// FT-net4 bug-2/7 regression: group-meta (kp_req, empty content) with a
    /// locked Store + bg ON must NOT go into the spool (SpoolRecord does not carry
    /// group fields) AND must NOT suppress out.lxmf — otherwise node.rs would skip
    /// `handle_incoming_group_meta` (the `if let Some(lxmf)` gate), breaking the
    /// MLS handshake in the background, and an empty LxmfReceived would pop up on drain.
    #[test]
    fn locked_group_meta_not_spooled_outcome_preserved() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // kp_req: empty content/title, kp_request=true (group-meta).
        let raw = min_lxmf::build_kp_request(&alice, bob_lxmf.hash, 1.0);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // bg ON — but group-meta is still not spooled
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            0,
            "group-meta is NOT spooled (no group fields in SpoolRecord)"
        );
        assert!(
            outcome.lxmf.is_some(),
            "out.lxmf saved ⇒ node.rs will call handle_incoming_group_meta"
        );
        assert!(
            outcome.lxmf.unwrap().kp_request,
            "kp_request reached the group-meta dispatcher"
        );
    }

    /// FT-net4 bug-2/7 follow-up: an opportunistic DM with an inline attachment under
    /// a locked Store + bg ON NOW spools (`SpoolRecord` v2 carries image/files)
    /// ⇒ drain restores the photo. out.lxmf is suppressed (as for a text DM);
    /// `BackgroundMessageSpooled` is emitted by drain on unlock.
    #[test]
    fn locked_inline_attachment_spooled() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // A small attachment ⇒ opportunistic plain DataPacket (it arrives here).
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1.0,
            b"with pic",
            None,
            None,
            Some(("img.png", &[0x89, 0x50, 0x4E, 0x47])),
            &[],
        );
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // bg ON ⇒ the attachment is spooled
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "attachment DM is spooled (SpoolRecord v2 carries the image)"
        );
        assert!(
            outcome.lxmf.is_none(),
            "spooled ⇒ live outcome suppressed (drain emits on unlock)"
        );
        assert!(
            outcome.spooled_sender.is_some(),
            "signal to node.rs for the BackgroundMessageSpooled notification"
        );
    }

    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner's invite arrives over
    /// the secure session as an empty-body meta message. It must not land in
    /// the 1-1 history as an empty bubble. Proof of execution: the outcome
    /// still carries the blob, so the branch ran and only the inbox was
    /// skipped.
    #[test]
    fn roster_invite_meta_does_not_land_in_inbox() {
        let alice = PrivateIdentity::generate(); // owner
        let bob = PrivateIdentity::generate(); // invitee
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let blob =
            min_store::roster_invite::sign_invite(&alice, "ch", RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(out.verified, "scene: the owner is verified");
        assert_eq!(out.roster_invite_blob.as_deref(), Some(&blob[..]));
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            0,
            "an invite meta message must not create an inbox row",
        );
    }

    /// SEC-5: an invite field from a sender whose signature does not verify is
    /// stripped before it can reach the dispatcher. The control arm is the
    /// test above: the same wire from a correctly-bound sender keeps the blob.
    /// Here the path table binds the sender's address to a different
    /// (PQ-bound) key, so verification fails without taking the A5 hold branch.
    #[test]
    fn roster_invite_blob_is_stripped_for_unverified_sender() {
        let alice = PrivateIdentity::generate();
        let impostor = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), impostor.public());
        let blob =
            min_store::roster_invite::sign_invite(&alice, "ch", RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(!out.verified, "scene: signature must not verify");
        assert!(!out.needs_bundle, "scene: must not take the A5 hold branch");
        assert!(
            out.roster_invite_blob.is_none(),
            "SEC-5: unverified sender's invite field must be stripped",
        );
    }

    /// Wire cap guard: `min_lxmf::MAX_ROSTER_INVITE_BYTES` lives in min-lxmf,
    /// which cannot see the invite format in min-store. The largest legal
    /// invite (a name of `MAX_NAME_LEN` bytes) must survive build and ingest;
    /// the encoder silently drops an over-cap blob, so a format that outgrew
    /// the cap would otherwise ship invites that never arrive.
    #[test]
    fn roster_invite_with_longest_name_fits_the_wire_cap() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let name = "n".repeat(min_store::roster_invite::MAX_NAME_LEN);
        let blob =
            min_store::roster_invite::sign_invite(&alice, &name, RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(out.verified, "scene: the owner is verified");
        assert!(
            out.roster_invite_blob.as_deref() == Some(&blob[..]),
            "a {}-byte invite must fit MAX_ROSTER_INVITE_BYTES ({})",
            blob.len(),
            min_lxmf::MAX_ROSTER_INVITE_BYTES,
        );
    }
}

#[cfg(test)]
mod link_context_tests {
    //! G7 LINK_IDENTIFY + G8 REQUEST/RESPONSE receiver-side arms:
    //! build a packet with the right context, feed it to
    //! `handle_incoming_link_data` over a LinkRegistry with a known
    //! session key — check the behaviour of the arm (G7 = slot + outcome;
    //! G8 v1 = scope-cut log-and-drop, without mutation).
    use super::*;
    use min_identity::PrivateIdentity;
    use std::time::Instant;
    use zeroize::Zeroizing;

    fn fresh_session(link_id: [u8; 16], key: [u8; 64]) -> link_state::LinkSession {
        session_with_role(link_id, key, link_state::LinkRole::Responder)
    }

    fn session_with_role(
        link_id: [u8; 16],
        key: [u8; 64],
        role: link_state::LinkRole,
    ) -> link_state::LinkSession {
        // last_inbound in the past — so the tests can tell a refresh from a no-op.
        let then = Instant::now() - std::time::Duration::from_secs(100);
        link_state::LinkSession {
            link_id,
            derived_key: Zeroizing::new(key),
            role,
            target_kind: link_state::LinkTargetKind::Delivery,
            state: link_state::LinkState::Active,
            activated_at: then,
            last_inbound: then,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
        }
    }

    #[test]
    fn good_identify_sets_verified_identity_and_outcome() {
        let initiator = PrivateIdentity::generate();
        let link_id = [0x11u8; 16];
        let key = [0x22u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let pkt = link_state::build_identify_packet(link_id, &key, &initiator)
            .expect("build_identify_packet");
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        let expected_pub = initiator.public_bytes();
        assert_eq!(outcome.identified, Some((link_id, expected_pub)));
        assert_eq!(registry.verified_identity(&link_id), Some(expected_pub));
    }

    #[test]
    fn tampered_signature_rejected_no_outcome() {
        let initiator = PrivateIdentity::generate();
        let link_id = [0x33u8; 16];
        let key = [0x44u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // Build the proof by hand, spoil the signature, and seal it under the
        // real link AEAD so the packet reaches the signature check.
        let pubkey64 = initiator.public_bytes();
        let mut signed = [0u8; 16 + 64];
        signed[..16].copy_from_slice(&link_id);
        signed[16..].copy_from_slice(&pubkey64);
        let mut signature = initiator.sign(&signed);
        signature[0] ^= 0x01; // tamper

        let proof = min_packet::identify::IdentifyProof {
            pubkey64,
            signature,
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &proof.pack(),
            min_packet::identify::LINKIDENTIFY_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome.identified, None, "tampered sig — no identified");
        assert_eq!(
            registry.verified_identity(&link_id),
            None,
            "verified_identity stayed None after a failed verify"
        );
    }

    #[test]
    fn malformed_payload_rejected_no_panic() {
        let link_id = [0x55u8; 16];
        let key = [0x66u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // 100 bytes of junk (PROOF_DATA_LEN=128, the length will not match).
        let garbage = vec![0xCDu8; 100];
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &garbage,
            min_packet::identify::LINKIDENTIFY_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome.identified, None);
        assert_eq!(registry.verified_identity(&link_id), None);
    }

    /// WIRE-CRYPTO-2 S4: builds an incoming Link `DataPacket` via `seal_link`
    /// (XChaCha20-Poly1305). `session_role` is the SESSION role in the registry (= 'us');
    /// `handle_incoming_link_data` expects `expected_dir = session_role.rx_dir()`,
    /// so the packet, as if arriving from the PEER, is stamped with the same dir.
    fn encrypt_link_packet(
        link_id: [u8; 16],
        key: &[u8; 64],
        plain: &[u8],
        context: u8,
        session_role: link_state::LinkRole,
    ) -> min_packet::DataPacket {
        let cipher = min_crypto::seal_link(key, &link_id, session_role.rx_dir(), 0, plain);
        min_packet::DataPacket::new_for_link(link_id, cipher, context)
    }

    /// TASK-170 §3.3: a pair ack over a Link reaches the node loop as bytes;
    /// matching it against the outbound pairs is the loop's.
    #[test]
    fn pair_ack_arm_surfaces_the_ack() {
        let link_id = [0xB3u8; 16];
        let key = [0xB4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &ack,
            min_packet::CONTEXT_PAIR_ACK,
            link_state::LinkRole::Responder,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut NonceTracker::new(),
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pair_ack.as_deref(), Some(&ack[..]));
        assert_eq!(outcome.unknown_context, None);
    }

    /// ANNOUNCE-A3b: the bundle request reaches node_loop together with the address
    /// being asked for — the decision 'is this our address' is made above.
    #[test]
    fn pq_bundle_request_arm_surfaces_wanted_address() {
        let link_id = [0xB1u8; 16];
        let key = [0xB2u8; 64];
        let wanted = [0x77u8; ADDRESS_LEN];
        let challenge = [0x5Cu8; min_ratchet::pq_bundle::FRESHNESS_LEN];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_ratchet::pq_bundle::encode_split_bundle_request(
                &wanted,
                min_ratchet::pq_bundle::PqBundleWant::Verify,
                &challenge,
            ),
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(
            outcome.pq_bundle_request,
            Some((
                link_id,
                min_ratchet::pq_bundle::PqBundleRequest {
                    wanted,
                    want: min_ratchet::pq_bundle::PqBundleWant::Verify,
                    challenge,
                }
            ))
        );

        // A corrupted payload of the same context — a silent drop, the Link stays alive.
        let bad = encrypt_link_packet(
            link_id,
            &key,
            b"not-a-request",
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Responder,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &bad,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pq_bundle_request, None);
        assert!(registry.get(&link_id).is_some());
    }

    /// TASK-170 §3.0: "busy" shares the request's context and is told from
    /// it by its first byte, so it is not dropped as a malformed request.
    #[test]
    fn pq_bundle_busy_arm_surfaces_retry_after() {
        let link_id = [0xB3u8; 16];
        let key = [0xB4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_ratchet::pq_bundle::encode_bundle_busy(321),
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Initiator,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut NonceTracker::new(),
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pq_bundle_busy, Some((link_id, 321)));
        assert_eq!(outcome.pq_bundle_request, None);
    }

    #[test]
    fn keepalive_probe_on_responder_echoes_reply_and_refreshes() {
        // RNS-2: responder on probe 0xFF — note_inbound + keepalive_reply.
        let link_id = [0xD1u8; 16];
        let key = [0xD2u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_PROBE],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(
            outcome.keepalive_reply,
            Some(link_id),
            "echo-reply requested"
        );
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound refreshed by the probe"
        );
    }

    #[test]
    fn lrrtt_records_link_rtt() {
        // RNS-C2-S3b: a valid LRRTT packet → registry.rtt is filled, the link is alive.
        let link_id = [0xE1u8; 16];
        let key = [0xE2u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_packet::encode_rtt(0.0428),
            min_packet::LRRTT_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(
            registry.rtt(&link_id).map(f64::to_bits),
            Some(0.0428f64.to_bits()),
            "RTT recorded bit-exact"
        );
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound refreshed by the LRRTT packet"
        );
    }

    #[test]
    fn lrrtt_bad_decode_keeps_link() {
        // RNS-C2-S3b: a malformed LRRTT payload (not msgpack f64) → rtt stays
        // None, but the link is ALIVE (ignore + keep-link, not teardown).
        let link_id = [0xE3u8; 16];
        let key = [0xE4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[0xCA, 0x3F, 0x00, 0x00], // msgpack float32 — decode_rtt rejects it
            min_packet::LRRTT_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(registry.rtt(&link_id), None, "a bogus RTT was not recorded");
        assert!(
            registry.get(&link_id).is_some(),
            "link alive after bad-LRRTT (ignore + keep-link)"
        );
    }

    #[test]
    fn keepalive_reply_on_initiator_refreshes_no_echo() {
        // RNS-2: initiator on reply 0xFE — note_inbound, WITHOUT a new echo
        // (otherwise an endless ping-pong).
        let link_id = [0xD3u8; 16];
        let key = [0xD4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_REPLY],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Initiator,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome, opened_only(link_id), "no echo on reply");
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound refreshed by the reply"
        );
    }

    /// The outcome of a frame that opened and asked for nothing.
    fn opened_only(link_id: [u8; 16]) -> LinkDataOutcome {
        LinkDataOutcome {
            opened: Some(link_id),
            ..LinkDataOutcome::default()
        }
    }

    #[test]
    fn keepalive_probe_on_initiator_ignored_no_refresh() {
        // Mirror Link.py:974: the initiator does NOT count a foreign probe as a sign
        // of life and does not reply.
        let link_id = [0xD5u8; 16];
        let key = [0xD6u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_PROBE],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Initiator,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome, opened_only(link_id));
        assert_eq!(
            registry.get(&link_id).unwrap().last_inbound,
            inserted_inbound,
            "a probe on the initiator side does not refresh last_inbound"
        );
    }

    #[test]
    fn g8_request_decoded_logged_no_state_mutation() {
        // G8 v1 scope-cut: REQUEST arm decode + trace + drop, without mutation.
        // The test catches regressions 'crash on REQUEST' and 'outcome populated'.
        let link_id = [0x77u8; 16];
        let key = [0x88u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let req = min_packet::request::Request {
            time_s: 1700.0,
            path_hash: [0xAA; 16],
            data: Some(b"ping".to_vec()),
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &req.pack(),
            min_packet::request::REQUEST_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        // `PKT-F10d` G1: previously this held `outcome == default` ('G8 v1 does not
        // mutate the outcome, there is no consumer'). A consumer appeared —
        // the propagation sync — and the REQUEST must reach `node_loop`.
        let (out_link, request_id, out_req) =
            outcome.request.expect("REQUEST must reach node_loop");
        assert_eq!(out_link, link_id);
        assert_eq!(out_req, req);
        assert_eq!(
            request_id,
            min_packet::request::truncated_hash(&req.pack()),
            "request_id is computed over the same bytes as the sender's"
        );
        assert_eq!(
            registry.verified_identity(&link_id),
            None,
            "REQUEST must not touch the identity slot"
        );
    }

    #[test]
    fn g8_response_decoded_logged_no_state_mutation() {
        let link_id = [0x99u8; 16];
        let key = [0xAAu8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let resp = min_packet::request::Response {
            request_id: [0xBB; 16],
            response: Some(b"pong".to_vec()),
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &resp.pack(),
            min_packet::request::RESPONSE_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        let (out_link, out_resp) = outcome.response.expect("RESPONSE reaches node_loop");
        assert_eq!(out_link, link_id);
        assert_eq!(out_resp, resp);
        assert_eq!(registry.verified_identity(&link_id), None);
    }

    #[test]
    fn g8_malformed_request_dropped_no_panic() {
        let link_id = [0xBBu8; 16];
        let key = [0xCCu8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // 5 bytes of junk — not a msgpack array-3.
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[0x00, 0x01, 0x02, 0x03, 0x04],
            min_packet::request::REQUEST_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome, opened_only(link_id));
    }
}

#[cfg(test)]
mod warm_up_tests {
    //! ANNOUNCE-A2: the path to a peer must survive a restart regardless of whether
    //! its PQ bundle has already been received. Before A2, warm-up could only read hybrid
    //! (2016 B) and silently lost the path on core-only entries.
    use super::*;
    use min_identity::Destination;
    use min_store::known_dest::KnownDest;

    /// Write to `known_destinations` a row about a peer for which only
    /// the core keys are known (the PQ bundle has not been requested yet).
    fn seed_core_only(
        store: &min_store::Store,
        clock: Clock,
        peer: &PrivateIdentity,
    ) -> Destination {
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
        assert!(!core_only.is_pq_bound());
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: core_only.stored_bytes(),
                next_hop: Some([0x42; ADDRESS_LEN]),
                hops: 3,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();
        dest
    }

    /// A2 gate: a restart with a core-only entry does NOT lose the path.
    #[test]
    fn warm_up_restores_path_from_core_only_record() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = seed_core_only(&store, clock, &peer);

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let entry = table
            .get(&dest.hash)
            .expect("path raised from a core-only record");
        assert_eq!(entry.hops, 3);
        assert_eq!(entry.transport_id, Some([0x42; ADDRESS_LEN]));
        // The keys match ⇒ the classic path (encryption to the peer, signature check) is ready.
        assert_eq!(entry.public_identity.to_bytes(), peer.public().to_bytes());
        // There is no PQ key, and the table says so honestly — this is the input for A4.
        assert!(!entry.is_pq_bound());
        // The address cannot be recovered from such an identity: it commits to an ML-DSA
        // pub key that we do not have. The table key is the address from the announce, not hash().
        assert_eq!(entry.identity_hash(), None);
        assert_ne!(entry.public_identity.hash(), dest.identity_hash);
    }

    /// Regression: a bound entry is still brought up as bound, and its address
    /// is recomputed from the identity (S8c).
    #[test]
    fn warm_up_restores_bound_record_as_bound() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let entry = table.get(&dest.hash).expect("path raised");
        assert!(entry.is_pq_bound());
        assert_eq!(entry.identity_hash(), Some(dest.identity_hash));
    }
}

#[cfg(test)]
mod path_admission_tests {
    //! Path-acceptance rules we did not have, while RNS has them in one
    //! condition with the table write (`Transport.py:1731-1740`).
    use super::*;
    use min_identity::Destination;
    use min_packet::AnnouncePacket;
    use min_store::known_dest::KnownDest;

    fn announce_with_hops(id: &PrivateIdentity, hops: u8) -> (AnnouncePacket, Destination) {
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let mut a = AnnouncePacket::build(id, &dest, crate::handlers::past_stamp(0x31), b"x");
        a.hops = hops;
        (a, dest)
    }

    /// `PATH-RECORD-HAS-NO-HOPS-CEILING`: the relay dropped at `MAX_HOPS`, while path
    /// acceptance wrote the entry for any `hops` up to 255 — there was only one defence.
    ///
    /// A counter-check on the same scene (`hops` exactly at the ceiling) passes, so the red
    /// is about the ceiling, not about broken acceptance.
    #[test]
    fn announce_beyond_the_hop_ceiling_is_not_recorded() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();

        let (over, over_dest) = announce_with_hops(&peer, u8::MAX);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &over, &mut table, Some(&store)).is_none(),
            "hops = 255 beyond the ceiling — the path must not be written"
        );
        assert!(table.get(&over_dest.hash).is_none());
        assert_eq!(
            store.known_dest_load_all().unwrap().len(),
            0,
            "such a record does not go to disk either"
        );

        let other = PrivateIdentity::generate();
        let (at_limit, at_dest) = announce_with_hops(&other, crate::relay::MAX_HOPS);
        assert!(
            handle_incoming_announce(clock, &at_limit, &mut table, Some(&store)).is_some(),
            "exactly at the ceiling — accepted"
        );
        assert!(table.get(&at_dest.hash).is_some());
    }

    /// `PATH-WARMUP-UNORDERED-OVER-CAP`: when there are more rows on disk than the RAM
    /// ceiling, startup must keep the MOST RECENT ones, not arbitrary ones.
    /// Before the fix every entry got the same `last_seen`, and
    /// `min_by_key` picked among equals by the `HashMap` iteration order.
    #[test]
    fn warm_up_over_cap_keeps_the_freshest_paths() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let now_ms = clock.unix_ms_i64();
        // 6 entries, ages differ by minutes; the RAM ceiling is 4.
        let mut dests = Vec::new();
        for i in 0..6u8 {
            let peer = PrivateIdentity::generate();
            let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
            let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
            store
                .known_dest_upsert(&KnownDest {
                    dest_hash: dest.hash,
                    identity_pub: core_only.stored_bytes(),
                    next_hop: None,
                    hops: i,
                    // i = 0 is the oldest, i = 5 is the freshest.
                    last_seen_ms: now_ms - (6 - i as i64) * 60_000,
                    prekey: None,
                })
                .unwrap();
            dests.push(dest);
        }
        assert_eq!(
            store.known_dest_load_all().unwrap().len(),
            6,
            "execution proof: there really are six rows on disk"
        );

        let mut table = PathTable::with_cap(4);
        warm_up_path_table(clock, &store, &mut table);

        assert_eq!(table.len(), 4, "the ceiling is respected");
        for (i, dest) in dests.iter().enumerate() {
            let kept = table.get(&dest.hash).is_some();
            assert_eq!(
                kept,
                i >= 2,
                "record #{i} (age {} min) — kept = {kept}, but should be {}",
                6 - i,
                i >= 2
            );
        }
    }

    /// `KNOWN-DEST-NEVER-PURGED`: an expired row is now not only
    /// skipped on read, but also removed from disk.
    #[test]
    fn warm_up_prunes_expired_rows_from_disk() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let now_ms = clock.unix_ms_i64();
        let ttl_ms = min_path::DEFAULT_PATH_TTL.as_millis() as i64;
        let stale_peer = PrivateIdentity::generate();
        let live_peer = PrivateIdentity::generate();
        for (peer, last_seen_ms) in [
            (&stale_peer, now_ms - ttl_ms - 60_000),
            (&live_peer, now_ms),
        ] {
            let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
            let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
            store
                .known_dest_upsert(&KnownDest {
                    dest_hash: dest.hash,
                    identity_pub: core_only.stored_bytes(),
                    next_hop: None,
                    hops: 1,
                    last_seen_ms,
                    prekey: None,
                })
                .unwrap();
        }
        assert_eq!(store.known_dest_load_all().unwrap().len(), 2);

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let left = store.known_dest_load_all().unwrap();
        assert_eq!(left.len(), 1, "expired row deleted, not skipped");
        let live_dest =
            Destination::single_input(&live_peer.public(), "lxmf", &["delivery"]).unwrap();
        assert_eq!(left[0].dest_hash, live_dest.hash);
    }
}

#[cfg(test)]
mod slim_announce_tests {
    //! ANNOUNCE-A5: receiving slim profile cards. The codec is not checked (it lives in
    //! min-packet), but the **node's decision**: how it checks the address and what it does when
    //! there is nothing to check it with.
    use super::*;
    use min_identity::Destination;
    use min_packet::AnnouncePacket;
    use min_store::known_dest::KnownDest;

    /// TASK-262 (HND-4): a store that cannot read the slot does not free it.
    /// Read as "free", the failure would let any card bind an occupied address.
    #[test]
    fn a_failed_slot_read_is_not_a_free_slot() {
        assert!(pinned_from_lookup(Err(min_store::StoreError::Locked)).is_err());
    }

    /// TASK-262: a row whose key does not parse still occupies the slot.
    #[test]
    fn an_unparsable_pinned_key_is_not_a_free_slot() {
        let row = KnownDest {
            dest_hash: [0x5A; ADDRESS_LEN],
            identity_pub: vec![0xFF; 3],
            next_hop: None,
            hops: 0,
            last_seen_ms: 0,
            prekey: None,
        };
        assert!(pinned_from_lookup(Ok(Some(row))).is_err());
    }

    /// The control: no row is the free slot TOFU relies on.
    #[test]
    fn no_row_is_a_free_slot() {
        assert_eq!(pinned_from_lookup(Ok(None)).unwrap(), None);
    }

    /// Build a card naming a FOREIGN address and honestly sign it with our own
    /// key. Exactly what anyone can do after slimming: the address in the card is no longer
    /// recomputed from its own contents.
    fn forge_announce_for(attacker: &PrivateIdentity, victim_dest: &Destination) -> AnnouncePacket {
        let attacker_dest =
            Destination::single_input(&attacker.public(), "lxmf", &["delivery"]).unwrap();
        let mut forged = AnnouncePacket::build(
            attacker,
            &attacker_dest,
            crate::handlers::past_stamp(0x11),
            b"",
        );
        forged.destination_hash = victim_dest.hash;
        forged.name_hash = victim_dest.name_hash;
        forged.hops = 1;
        forged.transport_id = Some([0xEE; ADDRESS_LEN]);
        // Re-sign — otherwise the test would catch a broken signature, not the address.
        let rebuilt = AnnouncePacket::build(attacker, victim_dest, forged.random_hash, b"");
        forged.signature = rebuilt.signature;
        forged
    }

    /// **The A5 gate.** The path of a peer whose PQ bundle has already been fetched cannot be
    /// intercepted: the address is recomputed from the card's core keys and the KNOWN ML-DSA key,
    /// and does not match with foreign core keys.
    ///
    /// If this test starts failing, the slim announce has stopped protecting
    /// known paths, which means any neighbour could silently divert traffic to itself
    /// toward a verified contact.
    #[test]
    fn known_peer_path_survives_forged_announce() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // The victim's bundle has already been fetched (A3b/A4) — a bound entry is on disk.
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: victim_dest.hash,
                identity_pub: victim.public().stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();
        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let forged = forge_announce_for(&attacker, &victim_dest);
        // Sanity: the forgery's signature is flawless — only the address binding
        // can reject it.
        assert!(forged.verify(None).is_ok());

        assert!(
            handle_incoming_announce(clock, &forged, &mut table, Some(&store)).is_none(),
            "a card with foreign core keys for a known peer's address must be rejected"
        );
        let entry = table
            .get(&victim_dest.hash)
            .expect("the victim's path is in place");
        assert!(entry.is_pq_bound(), "the victim's PQ key was not lost");
        assert_eq!(entry.public_identity.to_bytes(), victim.public().to_bytes());
        assert_eq!(
            entry.transport_id, None,
            "next_hop not diverted to the attacker"
        );
    }

    /// The other side of the same coin, and the **accepted cost of slimming**: for an
    /// unknown address there is nothing to check, the card is accepted as a hint about the
    /// path. Identity will close with the PQ bundle (A4); until then the entry is core-only
    /// and `identity_hash` is not handed out.
    #[test]
    fn unknown_peer_announce_is_accepted_as_core_only_hint() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        let announce = AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x22), b"");

        let mut table = PathTable::new();
        let outcome = handle_incoming_announce(clock, &announce, &mut table, Some(&store))
            .expect("a stranger's card is a valid path");
        assert_eq!(outcome.destination_hash, dest.hash);
        assert_eq!(
            outcome.identity_hash, None,
            "there is no verified identity yet — we do not expose a plausible non-address outward"
        );

        let entry = table.get(&dest.hash).expect("path written");
        assert!(!entry.is_pq_bound());
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert!(!row.is_pq_bound());
    }

    /// Regression A2/A4 on the live receive path: a verified peer's card
    /// refreshes the path and does **not downgrade** its identity — otherwise the node would
    /// fetch the 6.9 KB bundle after every announce.
    #[test]
    fn known_peer_announce_refreshes_path_without_losing_pq_key() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 0,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: Some(min_store::known_dest::PeerPrekey {
                    x25519_pub: [7u8; 32],
                    mlkem_ek: vec![7u8; 1568],
                    valid_until: 1_800_000_000,
                }),
            })
            .unwrap();
        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let mut announce =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x33), b"");
        announce.hops = 2;
        let outcome = handle_incoming_announce(clock, &announce, &mut table, Some(&store))
            .expect("a genuine card from a known peer is accepted");
        assert_eq!(
            outcome.identity_hash,
            Some(dest.identity_hash),
            "a verified peer has an identity_hash and it is an address hash"
        );

        let entry = table.get(&dest.hash).expect("path");
        assert_eq!(entry.hops, 2, "path fields refreshed");
        assert!(entry.is_pq_bound(), "the PQ key survived the card");
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert!(row.is_pq_bound());
        assert_eq!(
            row.prekey.map(|p| p.mlkem_ek),
            Some(vec![7u8; 1568]),
            "the offline pre-key from the bundle was not erased by a card with prekey_len = 0"
        );
    }

    /// `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`. The remainder of the closed
    /// `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`: that one closed the KEYS on both
    /// carriers, but the ROUTE stayed replaceable. For a peer known only by its
    /// core key, `bound_identity` gives `None` ⇒ the address check in
    /// `AnnouncePacket::verify` is not run at all, and a card with foreign
    /// core keys for the same address reached `known_dest_upsert` and
    /// `PathTable::record_at`, moving `next_hop` onto the attacker.
    ///
    /// The cost is exactly that and no more: the keys are not substituted (test
    /// `core_only_announce_never_rebinds_a_known_identity` in `min-path`),
    /// so this is a route-DoS, not an identity substitution.
    #[test]
    fn core_only_peer_route_is_not_rebound_by_foreign_core_key() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // Scene: the peer is known ONLY by its core key — the PQ bundle has not been fetched yet.
        // This is the normal state after A5 slimming, not a rare corner.
        let mut honest = AnnouncePacket::build(
            &victim,
            &victim_dest,
            crate::handlers::past_stamp(0x01),
            b"honest",
        );
        honest.hops = 1;
        honest.transport_id = Some([0xAA; ADDRESS_LEN]);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_some(),
            "precondition: honest card accepted, path created"
        );
        let seeded = table.get(&victim_dest.hash).expect("path created");
        assert!(
            !seeded.is_pq_bound(),
            "scene precondition: record core-only — otherwise the test measures the already \
                closed A5 gate"
        );
        assert_eq!(
            seeded.transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "precondition: the route goes through an honest relay"
        );

        // Forgery: foreign core keys for the same address, an honest self-signature,
        // an emission stamp ABOVE the honest one — the replay rule will not filter it out,
        // so only the key-to-address binding can reject it.
        let forged = forge_announce_for(&attacker, &victim_dest);
        assert!(
            forged.verify(None).is_ok(),
            "the forgery's signature is flawless"
        );
        assert_eq!(
            forged.transport_id,
            Some([0xEE; ADDRESS_LEN]),
            "fixture: the forgery names ITS OWN next_hop"
        );

        assert!(
            handle_incoming_announce(clock, &forged, &mut table, Some(&store)).is_none(),
            "a card with a foreign core key for an occupied address must be rejected"
        );
        let entry = table
            .get(&victim_dest.hash)
            .expect("the victim's path is in place");
        assert_eq!(
            entry.transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "route in RAM diverted to the attacker"
        );
        assert_eq!(
            entry.public_identity.to_bytes(),
            victim.public().to_bytes(),
            "victim's key in place (closed earlier — scene control)"
        );
        let row = store
            .known_dest_get(victim_dest.hash)
            .unwrap()
            .expect("persist");
        assert_eq!(
            row.next_hop,
            Some([0xAA; ADDRESS_LEN]),
            "route on disk diverted to the attacker"
        );
    }

    /// **Control arm** for the test above. The routine scenario for which a core-only card
    /// is allowed to touch the path at all (`min-path/src/lib.rs`, comment
    /// `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`): after A5 slimming a card is ALWAYS
    /// core-only, so for a peer whose bundle has not been fetched it is the only source of
    /// the route. The peer moved / changed relay ⇒ `next_hop` must follow it.
    /// Without this arm, the green test above cannot tell 'the substitution was closed'
    /// from 'route updating was switched off entirely'.
    /// This arm tells the two apart.
    ///
    #[test]
    fn core_only_peer_route_still_follows_its_own_next_announce() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();

        let mut first =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x01), b"peer");
        first.hops = 1;
        first.transport_id = Some([0xAA; ADDRESS_LEN]);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &first, &mut table, Some(&store)).is_some(),
            "precondition: first card accepted"
        );
        assert!(
            !table.get(&dest.hash).unwrap().is_pq_bound(),
            "scene precondition: record core-only"
        );

        // The same peer, the same core key, an emission stamp above, a DIFFERENT relay.
        let mut moved =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x21), b"peer");
        moved.hops = 3;
        moved.transport_id = Some([0xBB; ADDRESS_LEN]);
        assert!(
            handle_incoming_announce(clock, &moved, &mut table, Some(&store)).is_some(),
            "the normal path update is broken: a peer cannot push even its own card through"
        );

        let entry = table.get(&dest.hash).expect("path");
        assert_eq!(
            entry.transport_id,
            Some([0xBB; ADDRESS_LEN]),
            "RAM: the route must follow the peer"
        );
        assert_eq!(entry.hops, 3, "RAM: hops refreshed");
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert_eq!(
            row.next_hop,
            Some([0xBB; ADDRESS_LEN]),
            "disk: the route must follow the peer"
        );
        assert_eq!(row.hops, 3, "disk: hops refreshed");
    }

    /// **Second control arm, aimed at the cure itself.** Binding a key to a slot
    /// makes an unverified entry non-replaceable, and this was already noticed:
    /// the documented way out is `ANNOUNCE-A5-COREONLY-TOFU`
    /// (`Store::known_dest_forget_unverified` + `PathTable::remove` on the evidence of
    /// `PqBundleError::AddressMismatch`, `node.rs`). While it clears BOTH carriers,
    /// the slot opens for the next card and the network
    /// converges.
    ///
    /// If this arm turns red, the cure above has locked the peer out until the TTL expires —
    /// that is, it has replaced route-DoS with address-DoS.
    #[test]
    fn route_pin_is_released_by_the_documented_tofu_forget() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let squatter = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // The slot was taken by NOT the address's owner (the TOFU pioneer).
        let squat = forge_announce_for(&squatter, &victim_dest);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &squat, &mut table, Some(&store)).is_some(),
            "precondition: nothing to check for a free address, card accepted"
        );
        assert_eq!(
            table.get(&victim_dest.hash).unwrap().transport_id,
            Some([0xEE; ADDRESS_LEN]),
            "precondition: slot occupied by the squatter"
        );

        // The real owner cannot get through at this moment — that is by design,
        // otherwise there would be no binding.
        let mut honest = AnnouncePacket::build(
            &victim,
            &victim_dest,
            crate::handlers::past_stamp(0x21),
            b"honest",
        );
        honest.transport_id = Some([0xAA; ADDRESS_LEN]);
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_none(),
            "precondition: while the slot is occupied, a foreign core key does not replace it"
        );

        // The bundle arrived and did not match the address — proof of error.
        // Exactly what `node.rs` does on `PqBundleError::AddressMismatch`.
        assert!(
            store
                .known_dest_forget_unverified(victim_dest.hash)
                .unwrap(),
            "an unverified row must be deleted — otherwise there is no convergence"
        );
        assert!(table.remove(&victim_dest.hash), "RAM mirror also cleared");

        // The slot is open: the next card registers the address anew.
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_some(),
            "after documented forgetting the slot must open"
        );
        assert_eq!(
            table.get(&victim_dest.hash).unwrap().transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "the network converged on the real owner"
        );
        let row = store
            .known_dest_get(victim_dest.hash)
            .unwrap()
            .expect("persist");
        assert_eq!(row.next_hop, Some([0xAA; ADDRESS_LEN]));
        assert_eq!(
            row.identity_pub,
            victim.public().to_bytes().to_vec(),
            "and the key in the row now belongs to the address owner"
        );
    }
}

#[cfg(test)]
mod pq_binding_gate_tests {
    //! `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: `verified` bypassed
    //! the hold gate entirely, and it could be bought without a single PQ byte.
    //!
    //! `min_lxmf::verify` checks `lxmf_source_hash(pub) == source_hash`, and
    //! `PublicIdentity::hash()` for an entry without ML-DSA is computed from the
    //! core keys alone. So an address DERIVED from the core-only form of one's own
    //! keys is self-consistent: a slim card for it is accepted (the address of a card is
    //! not checked against its own keys — `slim_announce_tests`), and an LXMF with this
    //! `source_hash` passes `verify`. Then all the verified-gated sinks opened — inbox,
    //! sealed spool, the group-meta dispatcher — and we could never reply to such an
    //! alias (the binding would fail: `AddressMismatch`).
    //! a one-way 'verified' channel inward.
    use super::*;
    use min_identity::{Destination, PrivateIdentity, PublicIdentity};

    /// The LXMF wire header: `dest ‖ src ‖ signature`. In `min-lxmf` it is
    /// `pub(crate)`, so it is assembled here from two public constants
    /// rather than written as a number.
    const LXMF_HEADER_LEN: usize = min_lxmf::DESTINATION_LEN * 2 + min_lxmf::SIGNATURE_LEN;

    /// Alias: the address = `lxmf.delivery` of the core-only form of the `att` keys.
    /// There is exactly one private key here — the same one — so the signature under such
    /// an address verifies, and the address has no PQ half by construction.
    fn core_only_alias(att: &PrivateIdentity) -> (PublicIdentity, Destination) {
        let core = att.public().to_bytes();
        let core_only = PublicIdentity::from_bytes(&core[..]).expect("core-only 64B");
        assert!(
            !core_only.is_pq_bound(),
            "scene precondition: the alias must NOT be bound"
        );
        let dest = Destination::single_input(&core_only, "lxmf", &["delivery"]).unwrap();
        (core_only, dest)
    }

    /// A signed wire whose `source_hash` is replaced with `claimed_source`, and whose
    /// signature is **honestly recomputed** with the `att` key — the same technique as
    /// `forge_announce_for`: the test must catch the address binding, not a
    /// broken signature.
    fn wire_claiming_source(
        att: &PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        claimed_source: [u8; ADDRESS_LEN],
        ts: f64,
        body: &[u8],
    ) -> Vec<u8> {
        let mut wire = min_lxmf::build(att, dest, ts, body);
        let src_at = min_lxmf::DESTINATION_LEN;
        let sig_at = min_lxmf::DESTINATION_LEN * 2;
        wire[src_at..sig_at].copy_from_slice(&claimed_source);
        let payload = min_lxmf::signed_payload(&wire[LXMF_HEADER_LEN..])
            .expect("payload parses")
            .into_owned();
        let mut hashed_part = Vec::with_capacity(sig_at + payload.len());
        hashed_part.extend_from_slice(&wire[..sig_at]);
        hashed_part.extend_from_slice(&payload);
        let message_hash = min_identity::full_hash(&hashed_part);
        let mut signed_part = hashed_part;
        signed_part.extend_from_slice(&message_hash);
        wire[sig_at..LXMF_HEADER_LEN].copy_from_slice(&att.sign(&signed_part));
        wire
    }

    /// The whole scene: the alias's card is accepted by the node, and the letter from it
    /// is self-consistent. Whether it passes is the subject of the test.
    fn feed_alias_message(hold_gate_scene: bool) -> (DataOutcome, PathTable) {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();

        let att = PrivateIdentity::generate();
        let (core_only, alias_dest) = core_only_alias(&att);
        // Bound control: the same sender, but at ITS OWN (bound) address,
        // with a full card in the table.
        let bound_dest = Destination::single_input(&att.public(), "lxmf", &["delivery"]).unwrap();

        let mut table = PathTable::new();
        let (source_dest, source_pub) = if hold_gate_scene {
            let announce = min_packet::AnnouncePacket::build(
                &att,
                &alias_dest,
                crate::handlers::past_stamp(0x44),
                b"",
            );
            assert!(
                handle_incoming_announce(clock, &announce, &mut table, Some(&store)).is_some(),
                "a self-consistent slim card is accepted as a path hint"
            );
            (alias_dest.hash, core_only)
        } else {
            let announce = min_packet::AnnouncePacket::build(
                &att,
                &bound_dest,
                crate::handlers::past_stamp(0x45),
                b"",
            );
            table.record(&announce, att.public());
            (bound_dest.hash, att.public())
        };

        let entry = table.get(&source_dest).expect("sender's path raised");
        assert_eq!(
            entry.public_identity.is_pq_bound(),
            !hold_gate_scene,
            "scene precondition: the record's binding is exactly the one the scene promises"
        );

        let wire = wire_claiming_source(&att, my_lxmf.hash, source_dest, 1700.0, b"alias body");
        // **Instrument of the send**: the letter is self-consistent — the signature and the address
        // match in a separate call. Without this the test could turn green on a
        // broken signature and say nothing about the binding.
        let parsed = min_lxmf::parse(&wire).expect("wire parses");
        min_lxmf::verify(&parsed, &source_pub, &wire)
            .expect("scene precondition: min_lxmf::verify converges on this sender");

        let (data, mut pairs) = under_test_pair(&me, my_lxmf.hash, source_dest, &wire);
        let out = handle_incoming_data_paired(
            clock,
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        (out, table)
    }

    #[test]
    fn self_consistent_core_only_alias_does_not_buy_verified() {
        let (out, _) = feed_alias_message(true);
        assert!(
            out.needs_bundle.is_some(),
            "a core-only alias must be held until binding: the signature converges, but the \
                address does not commit to the PQ key"
        );
        assert!(out.lxmf.is_none(), "an unverified alias is not handed up");
        assert!(
            out.proofs.is_empty(),
            "there can be no proof: the message was not accepted"
        );
    }

    /// A positive control on the same scene: the gate was not closed for everyone.
    /// A bound sender with the same signature passes, so the red in the
    /// test above is about the PQ binding, not about receive being broken altogether.
    #[test]
    fn pq_bound_sender_is_still_verified() {
        let (out, _) = feed_alias_message(false);
        let lxmf = out.lxmf.expect("the bound sender is accepted");
        assert!(lxmf.verified, "the bound sender's signature was verified");
        assert_eq!(lxmf.content, b"alias body");
        assert!(
            out.needs_bundle.is_none(),
            "no reason to fetch the bundle — it is already bound"
        );
        // There are TWO of them, and this is not a typo: the transport one (`ProofKind::Packet`)
        // and the LXMF one (`ProofKind::Lxmf`) go out as a pair — exactly as the
        // `PROOF-SENT-BEFORE-SIGNATURE-CHECK` fix left them, having moved both
        // behind the signature check without touching their count.
        assert_eq!(
            out.proofs.len(),
            2,
            "an accepted message gets a pair of proofs: transport and LXMF"
        );
    }
}

#[cfg(test)]
mod pair_ack_tests {
    //! TASK-170 §3.3: a single pair ack travels open — it holds no secret —
    //! and is surfaced and proved by nothing: the ack is the answer, and no
    //! sender waits for its delivery.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    #[test]
    fn a_single_pair_ack_is_surfaced_without_a_proof() {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
        let take = |token: Vec<u8>, context: u8| {
            let data = min_packet::DataPacket::new(my_lxmf.hash, token, context);
            handle_incoming_data(
                Clock::real(),
                &data,
                &me,
                &my_lxmf.hash,
                None,
                &PathTable::new(),
                None,
                true,
                &no_stamp_gate(),
                &mut NonceTracker::new(),
            )
        };
        let out = take(ack.to_vec(), min_packet::CONTEXT_PAIR_ACK);
        assert_eq!(out.pair_ack.as_deref(), Some(&ack[..]));
        assert!(out.proofs.is_empty(), "an ack is not proved");
        assert!(out.lxmf.is_none());
        // Live control: the same bytes under another context are no ack.
        assert_eq!(take(ack.to_vec(), min_packet::CONTEXT_NONE).pair_ack, None);
        // §8: an ack inside a classic-shaped envelope is not taken.
        let sealed = classic_shaped(ack.len());
        assert_ne!(
            take(sealed, min_packet::CONTEXT_PAIR_ACK)
                .pair_ack
                .as_deref(),
            Some(&ack[..])
        );
    }
}

#[cfg(test)]
mod pair_envelope_receive_tests {
    //! TASK-170 §5: a one-packet envelope under an inbound pair — opened
    //! only under a live pair, only for its sender, spent once like any
    //! single packet. A classic envelope opens nothing (§8).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_ratchet::pair_registry::{InboundPair, SenderTrust};

    const NOW_S: u64 = 1_800_000_000;
    const SEED: [u8; 32] = [0x5A; 32];

    struct Scene {
        alice: PrivateIdentity,
        alice_lxmf: Destination,
        bob: PrivateIdentity,
        bob_lxmf: Destination,
        table: PathTable,
        store: min_store::Store,
        registry: PairRegistry,
        nonces: NonceTracker,
    }

    impl Scene {
        fn new() -> Self {
            let alice = PrivateIdentity::generate();
            let alice_lxmf =
                Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
            let bob = PrivateIdentity::generate();
            let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
            let mut table = PathTable::new();
            table.record(
                &AnnouncePacket::build(&alice, &alice_lxmf, past_stamp(0x11), b""),
                alice.public(),
            );
            Self {
                alice,
                alice_lxmf,
                bob,
                bob_lxmf,
                table,
                store: min_store::Store::open_in_memory().unwrap(),
                registry: PairRegistry::default(),
                nonces: NonceTracker::new(),
            }
        }

        fn hold_pair(&mut self, seed: [u8; 32], sender: [u8; ADDRESS_LEN], expires_at: u64) {
            self.registry.accept_inbound(
                InboundPair {
                    sender,
                    seed: Zeroizing::new(seed),
                    established_at: NOW_S - 60,
                    expires_at,
                    trust: SenderTrust::Contact,
                    last_used: NOW_S - 60,
                },
                NOW_S - 60,
            );
        }

        fn message(&self, body: &str) -> Vec<u8> {
            min_lxmf::build_with_ttl(
                &self.alice,
                self.bob_lxmf.hash,
                NOW_S as f64,
                body.as_bytes(),
                None,
            )
        }

        fn under_pair(&self, seed: [u8; 32], body: &str) -> DataPacket {
            let token =
                min_crypto::pair_envelope::seal(&self.bob.public(), &seed, &self.message(body));
            DataPacket::new(self.bob_lxmf.hash, token, min_packet::CONTEXT_NONE)
        }

        /// A token in the retired classic layout (§8): an ephemeral key, the
        /// suite tag, a nonce, the body and a tag, sealed under no pair. The
        /// classic sealer is gone, so random bytes of that shape stand in.
        fn classic(&self, body: &str) -> DataPacket {
            DataPacket::new(
                self.bob_lxmf.hash,
                classic_shaped(self.message(body).len()),
                min_packet::CONTEXT_NONE,
            )
        }

        fn take(&mut self, data: &DataPacket) -> DataOutcome {
            handle_incoming_data_paired(
                Clock::virtual_paused(NOW_S * 1000),
                data,
                &self.bob,
                &self.bob_lxmf.hash,
                None,
                &self.table,
                Some(&self.store),
                true,
                &no_stamp_gate(),
                &mut self.nonces,
                Some(&mut self.registry),
            )
        }
    }

    #[test]
    fn an_envelope_under_a_live_pair_delivers_its_senders_message() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let out = scene.take(&scene.under_pair(SEED, "под парой"));
        let lxmf = out.lxmf.expect("delivered");
        assert_eq!(lxmf.content, "под парой".as_bytes());
        assert!(lxmf.verified);
        assert!(!out.proofs.is_empty(), "a verified message is proved");
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeOpened));
        let id = min_crypto::pair_envelope::pair_id(&SEED);
        assert_eq!(scene.registry.inbound(&id).unwrap().last_used, NOW_S);
    }

    #[test]
    fn an_envelope_from_a_source_other_than_the_pairs_sender_is_dropped() {
        let mut scene = Scene::new();
        scene.hold_pair(SEED, [0xCC; ADDRESS_LEN], NOW_S + 3600);
        let out = scene.take(&scene.under_pair(SEED, "чужой пары"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeSourceMismatch));
    }

    #[test]
    fn an_envelope_under_an_expired_or_unknown_pair_is_dropped_and_counted() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S);
        let expired = scene.take(&scene.under_pair(SEED, "истекла"));
        assert!(expired.lxmf.is_none());
        assert!(expired.proofs.is_empty());
        assert_eq!(
            expired.pair_envelope,
            Some(PairCounter::EnvelopeUnknownPair)
        );

        let unknown = scene.take(&scene.under_pair([0x77; 32], "не держим"));
        assert!(unknown.lxmf.is_none());
        assert_eq!(
            unknown.pair_envelope,
            Some(PairCounter::EnvelopeUnknownPair)
        );
    }

    /// TASK-231: a receiver that holds no pair at all — it restarted and
    /// lost them — still names an envelope under a pair it lost; before,
    /// such an envelope fell through as "not a pair" and the counter of
    /// lost pairs stayed at zero on exactly the node that lost them.
    #[test]
    fn an_envelope_with_no_pair_held_at_all_is_counted_as_unknown() {
        let mut scene = Scene::new();
        assert_eq!(scene.registry.inbound_len(), 0);
        let out = scene.take(&scene.under_pair(SEED, "пары нет"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeUnknownPair));
    }

    #[test]
    fn a_replayed_envelope_is_not_delivered_again_and_its_proof_is_resent() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let data = scene.under_pair(SEED, "один раз");
        assert!(scene.take(&data).lxmf.is_some());
        let again = scene.take(&data);
        assert!(again.lxmf.is_none(), "a replay delivers nothing");
        assert!(
            !again.proofs.is_empty(),
            "the proof of a proven packet is resent"
        );
    }

    /// §8: the classic envelope is retired; a packet sealed with it is
    /// dropped unproved even while the sender holds a live pair.
    #[test]
    fn a_classic_packet_is_dropped_while_pairs_are_held() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let out = scene.take(&scene.classic("классика"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        // Live control: the same message under the pair is delivered.
        assert!(scene
            .take(&scene.under_pair(SEED, "классика"))
            .lxmf
            .is_some());
    }

    /// §8, the other half: a node holding no pair at all drops a classic
    /// packet too. TASK-231: it reaches the pair open like any other node,
    /// so the packet counts as under a pair it does not hold.
    #[test]
    fn a_classic_packet_is_dropped_by_a_node_holding_no_pairs() {
        let mut scene = Scene::new();
        assert_eq!(scene.registry.inbound_len(), 0, "scene: no pair held");
        let out = scene.take(&scene.classic("классика"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeUnknownPair));
        // Live control: the scene delivers once the pair is held.
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        assert!(scene
            .take(&scene.under_pair(SEED, "классика"))
            .lxmf
            .is_some());
    }
}

#[cfg(test)]
mod spool_seal_overhead_tests {
    use super::SPOOL_SEAL_OVERHEAD;
    use min_identity::{PrivateIdentity, ADDRESS_LEN};

    /// The flood guard weighs a row by its payload plus
    /// [`SPOOL_SEAL_OVERHEAD`]: the constant is what sealing a typical row
    /// actually adds — a DM with one attachment, the shape the measurement
    /// was taken on — so the byte budget holds on disk.
    #[test]
    fn the_seal_overhead_is_what_a_sealed_row_costs() {
        let me = PrivateIdentity::generate();
        let name = "big0.bin".to_string();
        let data = vec![0x42; 512 * 1024];
        let content = b"vlozhenie".to_vec();
        let attachment = data.len();
        let rec = crate::spool::SpoolRecord {
            source_hash: [0x5A; ADDRESS_LEN],
            title: None,
            content,
            received_at: 1_700_000_000_000,
            ttl_secs: None,
            reply_quote: None,
            lxmf_timestamp: 1_700_000_000.0,
            image: None,
            file: Some((name, data)),
            msg_hash: Some([0x77; min_identity::TRUNCATED_HASH_LEN]),
        };
        let sealed = crate::spool::seal_to_self(&me, &rec).unwrap();
        // The frame of the doc comment: the sealed row less the attachment
        // alone (the rest of the payload is counted in by the guard too, so
        // the constant errs on the safe side by those few bytes).
        assert_eq!(sealed.len() - attachment, SPOOL_SEAL_OVERHEAD);
    }
}
