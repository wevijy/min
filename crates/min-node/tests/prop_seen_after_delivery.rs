// SPDX-License-Identifier: Apache-2.0
//! `PROP-SEEN-TABLE` (plan `plans/prop-peer-sync.md`, step 3): an envelope that
//! has left the queue by the end of its life is still recognised on re-upload.
//!
//! Before the seen table the only dedup was the live queue
//! (`Store::propagation_contains`), so once the recipient proved delivery and
//! the row was deleted, the same bytes uploaded again were `Stored` as new —
//! the echo a peer node would bring back. The two ways a row ends its life are
//! both covered: delete-on-proof and the queue TTL-GC.
//!
//! The third arm guards the deliberate deviation from LXMF: an envelope pushed
//! out by the queue caps (eviction) is NOT remembered, because the node does
//! not hold it; answering `Duplicate` (= accepted) there would be a lie.

use min_crypto::propagation::{
    PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_node::propagation::{
    ingest_propagation_envelope, IngestOutcome, IngestPolicy, StampWorkBudget, PROP_TTL_MS,
};
use min_node::stamp::{envelope_stamp_material, generate_envelope_stamp};
use min_store::Store;
use sha2::{Digest, Sha256};

/// Cheap stamp cost: the scene must build in milliseconds.
const PAID_COST: u32 = 4;
const T0: i64 = 1_000_000;

fn policy() -> IngestPolicy {
    IngestPolicy {
        enforce_stamps: true,
        stamp_cost: PAID_COST,
        uploader_allowed_unstamped: false,
        admitted: true,
        max_queue_bytes: 0,
        max_queue_bytes_per_dest: 0,
    }
}

fn paid_envelope(fill: u8) -> Vec<u8> {
    let mut body = vec![fill; PROPAGATION_ENVELOPE_HEADER_LEN + 64];
    body[0] = PROPAGATION_ENVELOPE_PREFIX;
    body[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    let material = envelope_stamp_material(&body);
    let stamp = generate_envelope_stamp(&material, PAID_COST);
    body.extend_from_slice(&stamp);
    body
}

/// The live ingest key: first 16 bytes of `SHA-256(envelope)`.
fn tid_of(envelope: &[u8]) -> [u8; 16] {
    let hash = Sha256::digest(envelope);
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&hash[..16]);
    tid
}

fn ingest(store: &Store, envelope: &[u8], now_ms: i64) -> IngestOutcome {
    let mut work = StampWorkBudget::unlimited();
    ingest_propagation_envelope(store, envelope, now_ms, policy(), &mut work)
}

#[test]
fn a_delivered_envelope_uploaded_again_is_a_duplicate() {
    let store = Store::open_in_memory().unwrap();
    let envelope = paid_envelope(0x31);
    let tid = tid_of(&envelope);

    assert_eq!(ingest(&store, &envelope, T0), IngestOutcome::Stored);
    // Delete-on-proof, the call the node makes on the recipient's proof.
    assert!(
        store.propagation_delete(&tid, T0 + 1).unwrap(),
        "execution proof: the row existed and was deleted"
    );
    assert!(
        !store.propagation_contains(&tid).unwrap(),
        "scene: the live queue no longer holds the envelope"
    );

    assert_eq!(
        ingest(&store, &envelope, T0 + 2),
        IngestOutcome::Duplicate,
        "a delivered envelope is an echo, not new mail"
    );
    assert!(
        !store.propagation_contains(&tid).unwrap(),
        "the echo must not land in the queue again"
    );
}

#[test]
fn an_expired_envelope_uploaded_again_is_a_duplicate() {
    let store = Store::open_in_memory().unwrap();
    let envelope = paid_envelope(0x32);
    let tid = tid_of(&envelope);

    assert_eq!(ingest(&store, &envelope, T0), IngestOutcome::Stored);
    let now = T0 + PROP_TTL_MS + 1;
    assert_eq!(
        store.propagation_gc(now, PROP_TTL_MS).unwrap(),
        1,
        "execution proof: the TTL-GC removed exactly this row"
    );
    assert!(!store.propagation_contains(&tid).unwrap());

    assert_eq!(
        ingest(&store, &envelope, now + 1),
        IngestOutcome::Duplicate,
        "an expired envelope coming back is an echo, not new mail"
    );
    assert!(!store.propagation_contains(&tid).unwrap());
}

/// Guard of the deviation from LXMF (which records on receipt): eviction by
/// the queue caps records nothing, so the same bytes are stored again.
#[test]
fn an_evicted_envelope_uploaded_again_is_stored() {
    let store = Store::open_in_memory().unwrap();
    let envelope = paid_envelope(0x33);
    let tid = tid_of(&envelope);

    assert_eq!(ingest(&store, &envelope, T0), IngestOutcome::Stored);
    assert_eq!(
        store.propagation_evict_to_fit(T0, 1, 0).unwrap(),
        1,
        "execution proof: the cap evicted exactly this row"
    );
    assert!(!store.propagation_contains(&tid).unwrap());

    assert_eq!(
        ingest(&store, &envelope, T0 + 1),
        IngestOutcome::Stored,
        "an evicted envelope is not held by the node, so it is not a duplicate"
    );
    assert!(store.propagation_contains(&tid).unwrap());
}
