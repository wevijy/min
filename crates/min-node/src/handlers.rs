// SPDX-License-Identifier: Apache-2.0
//! Handlers for incoming packets and helpers for building the self-announce.
//!
//! Extracted from `min-cli/src/main.rs` when `min-node` was split out (Stage 4).
//! These functions are called from `node_loop` for every `TransportEvent::Packet`.

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, LinkRequest,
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
use crate::link::state::LinkRegistry;
use crate::node::ttl_deadline;
use crate::nonce_cache::NonceTracker;
use crate::pair::intake::PairCounter;

mod announce;
mod data;
mod link_data;
mod link_request;
mod spool;

#[cfg(test)]
pub(crate) use announce::past_stamp;
#[cfg(test)]
use announce::*;
pub use announce::{
    announce_wire_observed, build_path_response_announce, build_rendezvous_path_response,
    build_self_announce, drop_unverified_slot, generate_random_hash, handle_incoming_announce,
    random_hash_at, warm_up_path_table,
};
use data::*;
pub use data::{handle_incoming_data, handle_incoming_data_at, handle_incoming_data_paired};
pub(crate) use data::{held_chunks_open, insert_with_file_reference, transfer_holder};
pub use link_data::{
    handle_incoming_link_data, ingest_link_lxmf, ingest_link_lxmf_proved, LinkDataOutcome,
};
pub use link_request::{
    handle_incoming_link_request, handle_incoming_link_request_for, handle_incoming_proof,
    handle_incoming_restore_link_request, AnswerKey,
};
pub(crate) use spool::append_sealed_to_spool;
pub(crate) use spool::spool_locked_group_message;
use spool::*;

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
    let token = min_crypto::pair_envelope::seal(
        &recipient.public(),
        &seed,
        min_lxmf::opportunistic_body(plaintext),
    );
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
mod drop_unverified_slot_tests;

#[cfg(test)]
mod path_response_context_tests;

#[cfg(test)]
mod envelope_prefix_collision_tests;

#[cfg(test)]
mod unknown_source_tests;

#[cfg(test)]
mod proof_after_verify_tests;

#[cfg(test)]
mod group_catchup_meta_tests;

#[cfg(test)]
mod channel_post_tests;
#[cfg(test)]
mod reply_ref_tests;

#[cfg(test)]
mod link_context_tests;

#[cfg(test)]
mod warm_up_tests;

#[cfg(test)]
mod path_admission_tests;

#[cfg(test)]
mod slim_announce_tests;

#[cfg(test)]
mod pq_binding_gate_tests;

#[cfg(test)]
mod pair_ack_tests;

/// TASK-595: the address of an unused own card takes no single packet.
#[cfg(test)]
mod card_address_tests;

#[cfg(test)]
mod pair_envelope_receive_tests;

#[cfg(test)]
mod spool_seal_overhead_tests;

/// TASK-304 HND-1: a Link whose X25519 share is a low-order point has a
/// session key anyone can compute; the responder refuses it.
#[cfg(test)]
mod noncontributory_link_tests;

/// TASK-604: a Link on a pair's rendezvous address mixes the pair's secret
/// into its key.
#[cfg(test)]
mod pair_link_key_tests;

/// TASK-304 HND-6: a PROOF is checked against the peer's bound identity,
/// RAM then disk, as `prove_unproven` checks a pair proof.
#[cfg(test)]
mod proof_identity_tests;

/// TASK-490: a copy of a message erased here brings back nothing it named.
#[cfg(test)]
mod erased_redelivery_tests;
/// TASK-506: a copy of a stored DM on a locked store is a duplicate.
#[cfg(test)]
mod locked_duplicate_tests;
/// TASK-686: a message needing an unknown feature is kept as an empty row.
#[cfg(test)]
pub(crate) mod must_understand_tests;
