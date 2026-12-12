// SPDX-License-Identifier: Apache-2.0
//! G7 LINK_IDENTIFY + G8 REQUEST/RESPONSE receiver-side arms:
//! build a packet with the right context, feed it to
//! `handle_incoming_link_data` over a LinkRegistry with a known
//! session key — check the behaviour of the arm (G7 = slot + outcome;
//! G8 v1 = scope-cut log-and-drop, without mutation).
use super::*;
use min_identity::PrivateIdentity;
use std::time::Instant;
use zeroize::Zeroizing;

fn fresh_session(link_id: [u8; 16], key: [u8; 64]) -> crate::link::state::LinkSession {
    session_with_role(link_id, key, crate::link::state::LinkRole::Responder)
}

fn session_with_role(
    link_id: [u8; 16],
    key: [u8; 64],
    role: crate::link::state::LinkRole,
) -> crate::link::state::LinkSession {
    // last_inbound in the past — so the tests can tell a refresh from a no-op.
    let then = Instant::now() - std::time::Duration::from_secs(100);
    crate::link::state::LinkSession {
        established_hops: None,
        link_id,
        derived_key: Zeroizing::new(key),
        role,
        target_kind: crate::link::state::LinkTargetKind::Delivery,
        state: crate::link::state::LinkState::Active,
        activated_at: then,
        last_inbound: then,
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

#[test]
fn good_identify_sets_verified_identity_and_outcome() {
    let initiator = PrivateIdentity::generate();
    let link_id = [0x11u8; 16];
    let key = [0x22u8; 64];

    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(fresh_session(link_id, key));

    let pkt = crate::link::state::build_identify_packet(link_id, &key, &initiator);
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

    let mut registry = crate::link::state::LinkRegistry::new();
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
        crate::link::state::LinkRole::Responder,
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

    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(fresh_session(link_id, key));

    // 100 bytes of junk (PROOF_DATA_LEN=128, the length will not match).
    let garbage = vec![0xCDu8; 100];
    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &garbage,
        min_packet::identify::LINKIDENTIFY_CONTEXT,
        crate::link::state::LinkRole::Responder,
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
    session_role: crate::link::state::LinkRole,
) -> min_packet::DataPacket {
    let cipher = min_crypto::seal_link(key, &link_id, session_role.rx_dir(), context, 0, plain);
    min_packet::DataPacket::new_for_link(link_id, cipher, context)
}

/// TASK-170 §3.3: a pair ack over a Link reaches the node loop as bytes;
/// matching it against the outbound pairs is the loop's.
#[test]
fn pair_ack_arm_surfaces_the_ack() {
    let link_id = [0xB3u8; 16];
    let key = [0xB4u8; 64];
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(
        link_id,
        key,
        crate::link::state::LinkRole::Responder,
    ));
    let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &ack,
        min_packet::CONTEXT_PAIR_ACK,
        crate::link::state::LinkRole::Responder,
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
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(
        link_id,
        key,
        crate::link::state::LinkRole::Responder,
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
        crate::link::state::LinkRole::Responder,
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
        crate::link::state::LinkRole::Responder,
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
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(
        link_id,
        key,
        crate::link::state::LinkRole::Initiator,
    ));
    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &min_ratchet::pq_bundle::encode_bundle_busy(321),
        min_packet::CONTEXT_PQ_BUNDLE_REQ,
        crate::link::state::LinkRole::Initiator,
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
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(
        link_id,
        key,
        crate::link::state::LinkRole::Responder,
    ));
    let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &[crate::link::state::KEEPALIVE_PROBE],
        min_packet::CONTEXT_KEEPALIVE,
        crate::link::state::LinkRole::Responder,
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
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(
        link_id,
        key,
        crate::link::state::LinkRole::Responder,
    ));
    let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &min_packet::encode_rtt(0.0428),
        min_packet::LRRTT_CONTEXT,
        crate::link::state::LinkRole::Responder,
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
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(
        link_id,
        key,
        crate::link::state::LinkRole::Responder,
    ));

    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &[0xCA, 0x3F, 0x00, 0x00], // msgpack float32 — decode_rtt rejects it
        min_packet::LRRTT_CONTEXT,
        crate::link::state::LinkRole::Responder,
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
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(
        link_id,
        key,
        crate::link::state::LinkRole::Initiator,
    ));
    let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &[crate::link::state::KEEPALIVE_REPLY],
        min_packet::CONTEXT_KEEPALIVE,
        crate::link::state::LinkRole::Initiator,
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
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(
        link_id,
        key,
        crate::link::state::LinkRole::Initiator,
    ));
    let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &[crate::link::state::KEEPALIVE_PROBE],
        min_packet::CONTEXT_KEEPALIVE,
        crate::link::state::LinkRole::Initiator,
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
    let mut registry = crate::link::state::LinkRegistry::new();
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
        crate::link::state::LinkRole::Responder,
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
    let (out_link, request_id, out_req) = outcome.request.expect("REQUEST must reach node_loop");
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
    let mut registry = crate::link::state::LinkRegistry::new();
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
        crate::link::state::LinkRole::Responder,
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
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(fresh_session(link_id, key));

    // 5 bytes of junk — not a msgpack array-3.
    let pkt = encrypt_link_packet(
        link_id,
        &key,
        &[0x00, 0x01, 0x02, 0x03, 0x04],
        min_packet::request::REQUEST_CONTEXT,
        crate::link::state::LinkRole::Responder,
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

/// TASK-679: the packet context is bound into the Link AEAD. A genuine pair
/// ack relabelled on the path as a plain payload (`CONTEXT_NONE`) must not
/// open; the same packet under its own context does.
#[test]
fn link_context_relabel_fails_open() {
    let link_id = [0xC1u8; 16];
    let key = [0xC2u8; 64];
    let role = crate::link::state::LinkRole::Responder;
    let mut registry = crate::link::state::LinkRegistry::new();
    let _ = registry.insert(session_with_role(link_id, key, role));
    let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
    let genuine = encrypt_link_packet(link_id, &key, &ack, min_packet::CONTEXT_PAIR_ACK, role);

    let mut relabelled = genuine.clone();
    relabelled.context = min_packet::CONTEXT_NONE;
    let outcome = handle_incoming_link_data(
        Clock::real(),
        &relabelled,
        &mut registry,
        None,
        &mut NonceTracker::new(),
        0,
        &no_stamp_gate(),
    );
    assert_eq!(outcome.opened, None, "a relabelled context must not open");

    // Live control: the untouched packet opens on the same scene.
    let outcome = handle_incoming_link_data(
        Clock::real(),
        &genuine,
        &mut registry,
        None,
        &mut NonceTracker::new(),
        0,
        &no_stamp_gate(),
    );
    assert_eq!(outcome.opened, Some(link_id));
    assert_eq!(outcome.pair_ack.as_deref(), Some(&ack[..]));
}
