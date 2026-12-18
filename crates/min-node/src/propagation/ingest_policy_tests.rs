// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::config::PropagationConfig;
use min_identity::{Destination, PrivateIdentity};
use min_store::Store;

/// A cheap cost: the test must compute in milliseconds. The production 13
/// is measured separately — this is not the place to measure the price.
const COST: u32 = 4;

fn recipient() -> (PrivateIdentity, [u8; ADDRESS_LEN], [u8; 1568]) {
    let bob = PrivateIdentity::generate();
    let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    (bob, dest, ek)
}

/// An unpaid envelope `ver=3` — exactly what a client sends with
/// `upload_auth = "identify"`.
fn unstamped_envelope(bob: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    min_ratchet::offline_envelope::seal_offline_envelope(
        &dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        body,
    )
    .expect("seal ver=3")
}

/// A paid envelope `ver=4`: body + work over its final bytes —
/// the same sequence as in production (`try_pq_offline_propagation`).
fn stamped_envelope(
    bob: &PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    body: &[u8],
    cost: u32,
) -> Vec<u8> {
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
        &dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        body,
    )
    .expect("seal ver=4 body");
    let material = crate::stamp::envelope_stamp_material(&envelope);
    envelope.extend_from_slice(&crate::stamp::generate_envelope_stamp(&material, cost));
    envelope
}

fn enforcing_config() -> PropagationConfig {
    PropagationConfig {
        enforce_stamps: true,
        stamp_cost: COST,
        ..Default::default()
    }
}

#[test]
fn unstamped_envelope_is_rejected_when_work_is_required() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = unstamped_envelope(&bob, dest, b"free ride");
    let gate = PropagationGate::from_config(&enforcing_config());

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Rejected(UploadReject::InvalidStamp),
        "ver=3 from a stranger = entry without payment, and the reason is named"
    );
    assert!(store.propagation_list_for_dest(&dest).unwrap().is_empty());
}

#[test]
fn stamped_envelope_is_accepted_and_stored_byte_identical() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = stamped_envelope(&bob, dest, b"paid up", COST);
    let gate = PropagationGate::from_config(&enforcing_config());

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Stored
    );
    let q = store.propagation_list_for_dest(&dest).unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(
        q[0].payload, envelope,
        "the envelope is stored whole, together with the stamp: the recipient must be \
                delivered exactly the bytes that arrived"
    );
}

/// `PROP-EVICT-AFTER-ACCEPT-SILENT`: eviction may carry off the envelope with the SAME
/// call that accepted it (a fresh row's age in the weight is clamped to one,
/// so the weight = size). Before the fix the function still answered `Stored`, and the
/// client — after the unit 1 — would read it as `Accepted`, that is, "lies on the node",
/// although nothing lies there.
///
/// The eviction policy is NOT changed by this: the newcomer must take part in the
/// contest of weights, otherwise a flooder would evict honest old
/// rows guaranteed. Only the truthfulness of the outcome changes.
#[test]
fn an_envelope_evicted_by_the_call_that_accepted_it_is_refused_not_stored() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = stamped_envelope(&bob, dest, &vec![b'x'; 4096], COST);
    let gate = PropagationGate::from_config(&PropagationConfig {
        // A cap certainly smaller than the envelope ⇒ eviction will carry off exactly it:
        // there are no other rows in the queue at all.
        max_queue_bytes: 512,
        ..enforcing_config()
    });

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Rejected(UploadReject::QueueFull),
        "no envelope in the queue — so `Stored` cannot be either"
    );
    assert!(
        store.propagation_list_for_dest(&dest).unwrap().is_empty(),
        "and the store confirms: it did not land"
    );
}

/// A control arm for the previous one: the same envelope, the same path, only
/// ONE lever changed — the queue cap. Without it the "answer QueueFull" change would pass
/// the test by answering a refusal always.
#[test]
fn the_same_envelope_is_stored_when_the_ceiling_fits_it() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = stamped_envelope(&bob, dest, &vec![b'x'; 4096], COST);
    let gate = PropagationGate::from_config(&PropagationConfig {
        max_queue_bytes: 1024 * 1024,
        ..enforcing_config()
    });

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Stored
    );
    assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
}

/// Paying less than requested does not count as payment — otherwise the operator's
/// cost cap would mean nothing.
#[test]
fn cheaper_stamp_is_rejected() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = stamped_envelope(&bob, dest, b"underpaid", 1);
    let gate = PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: true,
        stamp_cost: 20,
        ..Default::default()
    });

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Rejected(UploadReject::InvalidStamp)
    );
}

/// The operator admitted a specific key ⇒ its `ver=3` is accepted. This is exactly
/// what the second arm `upload_auth` pays with — metadata, not work.
#[test]
fn allow_listed_uploader_pays_with_its_name() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = unstamped_envelope(&bob, dest, b"known uploader");

    let uploader = PrivateIdentity::generate();
    let pubkey64 = uploader.public_bytes();
    let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
        .unwrap()
        .hash();
    let gate = PropagationGate::from_config(&PropagationConfig {
        allow_unstamped_from: vec![hex::encode(core_hash)],
        ..enforcing_config()
    });

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.for_uploader(Some(pubkey64)),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Stored,
        "an operator-admitted uploader uploads without work"
    );
    assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
}

/// `LINK-PQ-UPGRADE` rule E (§5.4): the listed core bound classically AND
/// being a configured peer's core loses the stamp exception — and nothing
/// else: it is still admitted. Either condition alone keeps the exception.
/// Counterfactual 10 (rule E off) turns the first arm red.
#[test]
fn rule_e_withholds_only_the_stamp_exception_of_a_classic_peer_core() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = unstamped_envelope(&bob, dest, b"peer as a client");

    let peer = PrivateIdentity::generate();
    let pubkey64 = peer.public_bytes();
    let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
        .unwrap()
        .hash();
    let gate = PropagationGate::from_config(&PropagationConfig {
        allow_unstamped_from: vec![hex::encode(core_hash)],
        ..enforcing_config()
    });

    let (policy, withheld) = gate.for_link_uploader(Some(pubkey64), true);
    assert!(withheld, "listed + classic peer core: withheld");
    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            policy,
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Rejected(UploadReject::InvalidStamp),
        "the peer core pays a stamp on a classical Link"
    );

    let (policy, withheld) = gate.for_link_uploader(Some(pubkey64), false);
    assert!(!withheld);
    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            policy,
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Stored,
        "control: not a peer core — the exception holds"
    );

    let stranger = PrivateIdentity::generate();
    let (_, withheld) = gate.for_link_uploader(Some(stranger.public_bytes()), true);
    assert!(
        !withheld,
        "not listed: nothing to withhold, nothing counted"
    );
}

/// Proving the key is not enough — one must be on the list. Otherwise `LINKIDENTIFY` would be
/// not a pass, but a way to bypass payment: anyone can claim to be someone.
#[test]
fn identified_but_unlisted_uploader_still_pays() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = unstamped_envelope(&bob, dest, b"stranger with a name");

    let stranger = PrivateIdentity::generate();
    let gate = PropagationGate::from_config(&enforcing_config());

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.for_uploader(Some(stranger.public_bytes())),
            &mut StampWorkBudget::unlimited(),
        ),
        IngestOutcome::Rejected(UploadReject::InvalidStamp)
    );
}

/// `PROP-NO-ADMISSION-NO-THROTTLE`: a private node (`AllowList`) rejects a
/// stranger BEFORE payment, while `Open` accepts the same PAID envelope —
/// the scene has exactly one lever (membership in the list), payment is taken out
/// of the equation.
#[test]
fn admission_allowlist_refuses_the_unlisted_before_payment() {
    let store_open = Store::open_in_memory().unwrap();
    let store_priv = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();

    let member = PrivateIdentity::generate();
    let member_core = hex::encode(
        min_identity::PublicIdentity::from_bytes(&member.public_bytes())
            .unwrap()
            .hash(),
    );
    let stranger = PrivateIdentity::generate();
    // The envelope is PAID: had the refusal been InvalidStamp, it would not have fired —
    // so the red "NotAdmitted" answers for admission, not for payment.
    let envelope = stamped_envelope(&bob, dest, b"paid but unlisted", COST);

    // Counterfactual — Open: the same stranger with the same envelope is accepted.
    let open = PropagationGate::from_config(&enforcing_config());
    assert_eq!(
        ingest_propagation_envelope(
            &store_open,
            &envelope,
            1000,
            open.for_uploader(Some(stranger.public_bytes())),
            &mut StampWorkBudget::unlimited(),
        ),
        IngestOutcome::Stored,
        "Open admits everyone — a stranger's paid envelope is stored"
    );

    // Product — AllowList with one member.
    let private = PropagationGate::from_config(&PropagationConfig {
        admission: crate::config::PropagationAdmission::AllowList,
        allowed_uploaders: vec![member_core],
        ..enforcing_config()
    });
    assert_eq!(
        ingest_propagation_envelope(
            &store_priv,
            &envelope,
            1000,
            private.for_uploader(Some(stranger.public_bytes())),
            &mut StampWorkBudget::unlimited(),
        ),
        IngestOutcome::Rejected(UploadReject::NotAdmitted),
        "a private node does not admit a stranger even though the envelope is paid"
    );
    // The anonymous path (there is no Link ⇒ no identity) is not admitted either.
    assert_eq!(
        ingest_propagation_envelope(
            &store_priv,
            &envelope,
            1000,
            private.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Rejected(UploadReject::NotAdmitted),
        "a private node does not admit an anonymous one"
    );
    // A list member is admitted; the paid envelope is stored.
    assert_eq!(
        ingest_propagation_envelope(
            &store_priv,
            &envelope,
            1000,
            private.for_uploader(Some(member.public_bytes())),
            &mut StampWorkBudget::unlimited(),
        ),
        IngestOutcome::Stored,
        "a list member passes admission"
    );
    assert_eq!(
        store_priv.propagation_list_for_dest(&dest).unwrap().len(),
        1
    );
}

/// `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): N refusals in a row from one
/// identity → `0xF6`, and on expiry of the window the throttle is lifted. The composition
/// is exactly the one in `node_loop`: an ingest refusal feeds the counter, the next
/// request reads it.
#[test]
fn throttle_after_n_rejects_then_clears_after_window() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let uploader = PrivateIdentity::generate();
    let vi = Some(uploader.public_bytes());
    let gate = PropagationGate::from_config(&enforcing_config());

    // after=3, window 60 s.
    let mut throttle = PropagationThrottle::new(3, 60.0);

    // Three unpaid uploads in a row: each is rejected and feeds the counter.
    for i in 0..3 {
        assert!(
            !throttle.is_throttled(vi, 0.0),
            "up to the threshold ({i}) not yet throttled"
        );
        let envelope = unstamped_envelope(&bob, dest, b"free ride");
        let ingest = ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.for_uploader(vi),
            &mut StampWorkBudget::unlimited(),
        );
        assert!(ingest.reject().is_some(), "an unpaid envelope is rejected");
        throttle.record_reject(vi, 0.0);
    }

    // The threshold is reached — the next request is throttled (both arms read this).
    assert!(
        throttle.is_throttled(vi, 0.0),
        "3 refusals in the window ⇒ 0xF6"
    );
    // The window has expired — the throttle is lifted.
    assert!(
        !throttle.is_throttled(vi, 61.0),
        "past the window the throttle is lifted (TTL)"
    );
}

/// TASK-824: a throttled identity is told how long the throttle lasts: to
/// the end of the window its first counted refusal opened.
#[test]
fn a_throttle_names_when_it_lifts() {
    let vi = Some(PrivateIdentity::generate().public_bytes());
    let mut throttle = PropagationThrottle::new(2, 60.0);
    throttle.record_reject(vi, 10.0);
    assert_eq!(
        throttle.throttled_for(vi, 10.0),
        None,
        "under the threshold"
    );
    throttle.record_reject(vi, 20.0);
    assert_eq!(throttle.throttled_for(vi, 25.0), Some(45.0));
    assert_eq!(throttle.throttled_for(vi, 71.0), None, "the window ran out");
}

/// A disabled throttle and the anonymous path are no-ops: `after = 0` never throttles,
/// and without a proven identity there is nothing to throttle (the anonymous one is held back
/// by stamps and the budget).
#[test]
fn throttle_disabled_and_anonymous_are_noops() {
    let uploader = PrivateIdentity::generate();
    let vi = Some(uploader.public_bytes());

    // Disabled (after=0): however much it is fed — it does not throttle.
    let mut off = PropagationThrottle::new(0, 60.0);
    assert!(off.is_disabled());
    for _ in 0..100 {
        off.record_reject(vi, 0.0);
    }
    assert!(!off.is_throttled(vi, 0.0), "after=0 never throttles");

    // Enabled, but there is no identity — record and is_throttled are both no-ops.
    let mut on = PropagationThrottle::new(1, 60.0);
    for _ in 0..100 {
        on.record_reject(None, 0.0);
    }
    assert!(
        !on.is_throttled(None, 0.0),
        "an anonymous one is not throttled"
    );
}

/// `enforce_stamps = false` — a node without anti-spam. A valid configuration
/// (and exactly what was before `PKT-F10b`), therefore checked explicitly.
#[test]
fn disabled_enforcement_accepts_unstamped() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = unstamped_envelope(&bob, dest, b"open node");
    let gate = PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    });

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Stored
    );
}

/// The cap is applied at the ingest itself, not only by a timer: otherwise
/// between sweeps the queue grows without bound — and the flooder needs exactly this
/// interval.
#[test]
fn per_dest_cap_is_applied_at_ingest() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    // An envelope ≈1.7 KB (ML-KEM ct) ⇒ a 4 KB cap holds two of them.
    let gate = PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        max_queue_bytes_per_dest: 4096,
        ..Default::default()
    });

    for i in 0..5u8 {
        let envelope = unstamped_envelope(&bob, dest, &[b'a' + i; 32]);
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000 + i as i64,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited(),
        );
    }

    let total: i64 = store
        .propagation_list_for_dest(&dest)
        .unwrap()
        .iter()
        .map(|e| e.payload.len() as i64)
        .sum();
    assert!(
        total <= 4096,
        "the recipient's queue held under the ceiling: {total} B"
    );
    assert!(
        !store.propagation_list_for_dest(&dest).unwrap().is_empty(),
        "eviction must not empty the queue entirely"
    );
}

/// A repeated upload of the same envelope is **not a refusal**. Before the
/// decomposition of `bool`
/// both outcomes were `false`, and the signal would reject every honest
/// retransmission of a client that simply did not wait for the proof.
#[test]
fn a_repeated_upload_is_a_duplicate_and_never_a_refusal() {
    let store = Store::open_in_memory().unwrap();
    let (bob, dest, _ek) = recipient();
    let envelope = stamped_envelope(&bob, dest, b"sent twice", COST);
    let gate = PropagationGate::from_config(&enforcing_config());

    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &envelope,
            1000,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Stored
    );
    let second = ingest_propagation_envelope(
        &store,
        &envelope,
        1001,
        gate.anonymous(),
        &mut StampWorkBudget::unlimited(),
    );
    assert_eq!(second, IngestOutcome::Duplicate);
    assert!(second.accepted(), "the duplicate is accepted, not rejected");
    assert_eq!(
        second.reject(),
        None,
        "there is no reason to refuse the duplicate"
    );
    assert_eq!(store.propagation_list_for_dest(&dest).unwrap().len(), 1);
}

/// Garbage instead of an envelope is also a named refusal, but with another code: the client
/// must distinguish "your bytes are not an envelope" from "your envelope is not paid".
#[test]
fn bytes_that_are_not_an_envelope_are_refused_as_invalid_data() {
    let store = Store::open_in_memory().unwrap();
    let gate = PropagationGate::from_config(&enforcing_config());
    assert_eq!(
        ingest_propagation_envelope(
            &store,
            &[0xC0, 0x00, 0x01],
            1000,
            gate.anonymous(),
            &mut StampWorkBudget::unlimited()
        ),
        IngestOutcome::Rejected(UploadReject::InvalidData)
    );
}
