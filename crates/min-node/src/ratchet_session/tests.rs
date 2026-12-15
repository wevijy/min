// SPDX-License-Identifier: Apache-2.0
use super::*;
use min_identity::{Destination, PrivateIdentity};

fn make(name: &str) -> (PrivateIdentity, [u8; ADDRESS_LEN], [u8; 32]) {
    let pid = PrivateIdentity::generate();
    let dest = Destination::single_input(&pid.public(), name, &["delivery"])
        .expect("dest")
        .hash;
    let pub32 = pid.public().sign_pub_bytes();
    (pid, dest, pub32)
}

/// TASK-264 p. 5: the first bytes that `recv_resource` tells an assembled
/// Resource apart by are pairwise distinct. `INTRO_CARD_MAGIC` shares
/// `0xC5` but is not here: the card is a container for a medium, not a
/// Resource.
#[test]
fn resource_demux_prefixes_are_distinct() {
    let prefixes = [
        (
            "PROPAGATION_ENVELOPE_PREFIX",
            min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX,
        ),
        ("SECURE_RESOURCE_PREFIX", SECURE_RESOURCE_PREFIX),
        ("HANDSHAKE_RESOURCE_PREFIX", HANDSHAKE_RESOURCE_PREFIX),
    ];
    for (i, (a, x)) in prefixes.iter().enumerate() {
        for (b, y) in &prefixes[i + 1..] {
            assert_ne!(x, y, "{a} and {b} share the byte {x:#04x}");
        }
    }
}

/// `PKT-F12-mtu-policy`: the wrapper survives a round-trip and is not confused with
/// its neighbours in the byte namespace.
#[test]
fn secure_resource_wrapper_roundtrips_and_rejects_neighbours() {
    let ct = vec![0x5Au8; 700];
    let wrapped = wrap_secure_resource(&ct);
    assert_eq!(wrapped.len(), ct.len() + 2);
    assert_eq!(unwrap_secure_resource(&wrapped), Some(&ct[..]));

    // Neighbours in the namespace and degenerate cases.
    assert_eq!(unwrap_secure_resource(&[]), None);
    assert_eq!(unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX]), None);
    // Empty body: an MLS ciphertext is never empty.
    assert_eq!(
        unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX, SECURE_RESOURCE_VER]),
        None
    );
    // A foreign version — not "half-parse it" but fail to recognise it.
    assert_eq!(
        unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX, SECURE_RESOURCE_VER + 1, 0xAA]),
        None
    );
    // 0xC0 — offline envelope, 0xC3/0xC4 — parts of a PQ bundle.
    for foreign in [0xC0u8, 0xC3, 0xC4] {
        assert_eq!(
            unwrap_secure_resource(&[foreign, SECURE_RESOURCE_VER, 0xAA]),
            None,
            "prefix {foreign:#04X} belongs to another payload"
        );
    }
}

/// Pins the BOUNDARY of the wrapper, not its strength:
/// the tag alone is too weak; the context discriminates.
///
/// A signed LXMF starts with a random byte of `destination_hash`,
/// so once in 65536 messages its first two bytes match ours
/// `0xC5 0x01` — and `unwrap_secure_resource` honestly says `Some`. This is not
/// a wrapper bug, but the reason demux on receive MUST first
/// look at the context (an established MLS session on this Link), and only
/// then the shape. It was exactly on sniffing by the first byte that we got burned
/// `BUG-ENVELOPE-PREFIX-COLLISION` (1/256).
#[test]
fn tag_alone_is_not_a_discriminator_context_is() {
    let alice = PrivateIdentity::generate();
    let bob_dest =
        Destination::single_input(&PrivateIdentity::generate().public(), "lxmf", &["delivery"])
            .expect("dest")
            .hash;
    let mut lxmf = min_lxmf::build(&alice, bob_dest, 1.0, b"an ordinary message");
    // The very case of "lucky with the bytes": we replace exactly the first two.
    lxmf[0] = SECURE_RESOURCE_PREFIX;
    lxmf[1] = SECURE_RESOURCE_VER;
    assert!(
        unwrap_secure_resource(&lxmf).is_some(),
        "a tag alone does not tell plain LXMF from MLS payload — demux relies on the Link \
                context"
    );
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): the same shape as
/// `secure_resource_wrapper_roundtrips_and_rejects_neighbours`, for the
/// handshake wrapper (`0xC6`, not `0xC5`).
#[test]
fn handshake_resource_wrapper_roundtrips_and_rejects_neighbours() {
    let plain = vec![HS_TYPE_BUNDLE_REQUEST; 1626];
    let wrapped = wrap_handshake_resource(&plain);
    assert_eq!(wrapped.len(), plain.len() + 2);
    assert_eq!(unwrap_handshake_resource(&wrapped), Some(&plain[..]));

    assert_eq!(unwrap_handshake_resource(&[]), None);
    assert_eq!(
        unwrap_handshake_resource(&[HANDSHAKE_RESOURCE_PREFIX]),
        None
    );
    assert_eq!(
        unwrap_handshake_resource(&[HANDSHAKE_RESOURCE_PREFIX, HANDSHAKE_RESOURCE_VER]),
        None
    );
    assert_eq!(
        unwrap_handshake_resource(&[HANDSHAKE_RESOURCE_PREFIX, HANDSHAKE_RESOURCE_VER + 1, 0xAA]),
        None
    );
    // Neighbours in the namespace, including `0xC5` (app body).
    for foreign in [0xC0u8, 0xC3, 0xC4, SECURE_RESOURCE_PREFIX] {
        assert_eq!(
            unwrap_handshake_resource(&[foreign, HANDSHAKE_RESOURCE_VER, 0xAA]),
            None,
            "prefix {foreign:#04X} belongs to another payload"
        );
    }
}

/// Only BUNDLE_REQUEST asks for the raw marker before the ADV — RESPONSE_AND_KP and
/// WELCOME answer something that already knows `dest_for_link`.
#[test]
fn handshake_stage_needs_announce_only_for_bundle_request() {
    assert!(handshake_stage_needs_announce(&[
        HS_TYPE_BUNDLE_REQUEST,
        0xAA
    ]));
    assert!(!handshake_stage_needs_announce(&[
        HS_TYPE_RESPONSE_AND_KP,
        0xAA
    ]));
    assert!(!handshake_stage_needs_announce(&[HS_TYPE_WELCOME, 0xAA]));
    assert!(!handshake_stage_needs_announce(&[]));
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): the demux gate before and after the marker, and
/// removal of the marker when the Link is closed, even when `dest_for_link` for
/// it never appeared (BUNDLE_REQUEST did not arrive at all).
#[test]
fn accepts_resource_handshake_gates_on_marker_or_dest() {
    let (_bob_pid, bob_dest, _bob_pub) = make("lxmf");
    let mut bob = RatchetRegistry::new(bob_dest);
    let link_id = [0x33u8; 16];
    let link_key = [0x44u8; 64];

    assert!(!bob.accepts_resource_handshake(&link_id));

    let marker = wrap_for_ratchet(
        &[],
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
        &link_key,
    );
    let mut store_b = min_store::Store::open_in_memory().expect("store-b");
    let acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &marker,
            None,
            &_bob_pid,
            |_| None,
            &mut store_b,
        )
        .expect("marker: an empty plain is not rejected");
    assert!(acts.is_empty(), "the marker produces no actions");
    assert!(bob.accepts_resource_handshake(&link_id));

    // the Link died before the Resource-BUNDLE_REQUEST arrived: the marker
    // is removed, although `link_to_dest` for this link_id never
    // existed (the early return of `on_link_closed` does not see it).
    assert!(bob.on_link_closed(&link_id).is_none());
    assert!(!bob.accepts_resource_handshake(&link_id));
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): a full handshake, but all three stages —
/// as Resources (`wrap_handshake_resource`/`on_resource_handshake_message`),
/// not as one raw frame. BUNDLE_REQUEST is preceded by a raw marker, as
/// `accepts_resource_handshake` on Bob's side requires.
#[test]
fn full_handshake_via_resource_round_trip() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0xEFu8; 16];
    let link_key = [0x99u8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_a = min_store::Store::open_in_memory().expect("store-a");
    let mut store_b = min_store::Store::open_in_memory().expect("store-b");

    let alice_lookup =
        |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == alice_dest).then_some(alice_pub) };
    let bob_lookup =
        |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == bob_dest).then_some(bob_pub) };

    // Alice: start + on_link_established → BUNDLE_REQUEST.
    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .expect("on_link_established");
    let RatchetAction::SendOnLink {
        plain: bundle_req, ..
    } = &acts[0]
    else {
        panic!("expected SendOnLink")
    };
    assert!(handshake_stage_needs_announce(bundle_req));

    // The marker before the ADV: without it Bob would not recognise the Resource cargo as his.
    let marker = wrap_for_ratchet(
        &[],
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
        &link_key,
    );
    bob.on_link_message(
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        &marker,
        Some(alice_dest),
        &bob_pid,
        alice_lookup,
        &mut store_b,
    )
    .expect("marker");
    assert!(bob.accepts_resource_handshake(&link_id));

    let bob_acts = bob
        .on_resource_handshake_message(
            link_id,
            &link_key,
            bundle_req,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob resource BUNDLE_REQUEST");
    // The marker is one-shot: removed inside on_resource_handshake_message.
    assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
    let RatchetAction::SendOnLink {
        plain: response_kp, ..
    } = &bob_acts[0]
    else {
        panic!("expected SendOnLink (RESPONSE_AND_KP)")
    };
    assert!(!handshake_stage_needs_announce(response_kp));

    // RESPONSE_AND_KP: Alice already knows dest_for_link (she set up the link_id
    // in on_link_established_as_initiator) — no marker needed.
    assert!(alice.accepts_resource_handshake(&link_id));
    let alice_acts = alice
        .on_resource_handshake_message(
            link_id,
            &link_key,
            response_kp,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .expect("alice resource RESPONSE_AND_KP");
    assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
    assert!(matches!(
        alice_acts[1],
        RatchetAction::Established {
            role: LinkRole::Initiator,
            ..
        }
    ));
    let RatchetAction::SendOnLink {
        plain: welcome_plain,
        ..
    } = &alice_acts[0]
    else {
        unreachable!()
    };
    assert!(!handshake_stage_needs_announce(welcome_plain));

    // WELCOME: Bob already knows dest_for_link (set up at BUNDLE_REQUEST).
    let bob_acts2 = bob
        .on_resource_handshake_message(
            link_id,
            &link_key,
            welcome_plain,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob resource WELCOME");
    assert!(matches!(
        bob_acts2[0],
        RatchetAction::Established {
            role: LinkRole::Responder,
            ..
        }
    ));

    assert!(alice.is_established(&bob_dest));
    assert!(bob.is_established(&alice_dest));
}

/// ANNOUNCE-A4 (answering side): removing `PendingResponder` does not break
/// a retry — the second BUNDLE_REQUEST is served as fresh.
///
/// This is the load-bearing property of the gate: the node does not answer an unverified
/// identity, but
/// does not refuse it forever — it just waits for a retry (SIM-FIND-6),
/// which by then finds the bundle already fetched.
#[test]
fn dropped_pending_responder_lets_the_repeat_start_over() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, _bob_pub) = make("lxmf");
    let link_id = [0x11u8; 16];
    let link_key = [0x22u8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_b = min_store::Store::open_in_memory().expect("store-b");

    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .expect("on_link_established");
    let RatchetAction::SendOnLink {
        wrapper_flags,
        plain: bundle_req,
        ..
    } = &acts[0]
    else {
        panic!("expected SendOnLink")
    };
    let wire = wrap_for_ratchet(
        bundle_req,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        *wrapper_flags,
        &link_key,
    );
    let lookup =
        |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == alice_dest).then_some(alice_pub) };

    bob.on_link_message(
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        &wire,
        Some(alice_dest),
        &bob_pid,
        lookup,
        &mut store_b,
    )
    .expect("the first BUNDLE_REQUEST");
    // The initiator's address is now known — the bundle-fetch trigger sits right here.
    assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
    assert!(bob.drop_pending_responder(&alice_dest));
    assert_eq!(
        bob.dest_for_link(&link_id),
        None,
        "link mapping removed too"
    );
    assert!(
        !bob.drop_pending_responder(&alice_dest),
        "idempotent: nothing left to remove"
    );

    // A repeat of the same request (the initiator's retransmit) is served again.
    let again = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice_dest),
            &bob_pid,
            lookup,
            &mut store_b,
        )
        .expect("BUNDLE_REQUEST repeat after pending removal");
    assert!(matches!(again[0], RatchetAction::SendOnLink { .. }));
    assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
}

/// …and the gate does not touch a live session: a missing bundle is no reason to tear down what
/// is already established and verified.
#[test]
fn drop_pending_responder_leaves_established_alone() {
    let (_alice_pid, alice_dest, _alice_pub) = make("lxmf");
    let (_bob_pid, bob_dest, _bob_pub) = make("lxmf");
    let mut bob = RatchetRegistry::new(bob_dest);
    assert!(
        !bob.drop_pending_responder(&alice_dest),
        "empty registry — no-op"
    );
}

/// A full handshake in one test without transport: we check that
/// the registry brings both sides to Established and encrypt/decrypt
/// an app round-trip works.
#[test]
fn full_handshake_via_registry_and_app_round_trip() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0xABu8; 16];
    let link_key = [0xCDu8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_a = min_store::Store::open_in_memory().expect("store-a");
    let mut store_b = min_store::Store::open_in_memory().expect("store-b");

    // Alice: start + on_link_established.
    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .expect("on_link_established");
    let RatchetAction::SendOnLink {
        wrapper_flags,
        plain: bundle_req,
        ..
    } = &acts[0]
    else {
        panic!("expected SendOnLink")
    };
    assert_eq!(*wrapper_flags, F_MLS_HANDSHAKE);

    // wrap for the wire check (used by the integ-test caller).
    let wire_bundle = wrap_for_ratchet(
        bundle_req,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        *wrapper_flags,
        &link_key,
    );

    // Bob (peer_pub_lookup returns alice_pub under alice_dest):
    let alice_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
        if *dh == alice_dest {
            Some(alice_pub)
        } else {
            None
        }
    };
    let bob_acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_bundle,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob on_link_message");
    let RatchetAction::SendOnLink {
        plain: response_kp, ..
    } = &bob_acts[0]
    else {
        panic!("expected SendOnLink (RESPONSE_AND_KP)")
    };
    let wire_response = wrap_for_ratchet(
        response_kp,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    // Alice:
    let bob_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
        if *dh == bob_dest {
            Some(bob_pub)
        } else {
            None
        }
    };
    let alice_acts = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_response,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .expect("alice on_link_message");
    // There must be 2 actions: SendOnLink(WELCOME) + Established.
    assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
    assert!(matches!(
        alice_acts[1],
        RatchetAction::Established {
            role: LinkRole::Initiator,
            ..
        }
    ));
    let RatchetAction::SendOnLink {
        plain: welcome_plain,
        ..
    } = &alice_acts[0]
    else {
        unreachable!()
    };
    let wire_welcome = wrap_for_ratchet(
        welcome_plain,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    // Bob:
    let bob_acts2 = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_welcome,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob on_welcome");
    assert!(matches!(
        bob_acts2[0],
        RatchetAction::Established {
            role: LinkRole::Responder,
            ..
        }
    ));

    // Both sides Established.
    assert!(alice.is_established(&bob_dest));
    assert!(bob.is_established(&alice_dest));

    // App round-trip.
    let RatchetAction::SendOnLink {
        plain: app_ct,
        wrapper_flags: app_flags,
        ..
    } = alice
        .encrypt_app(&bob_dest, b"hello", &mut store_a)
        .expect("alice encrypt")
    else {
        panic!()
    };
    assert_eq!(app_flags, F_MLS_APP_MESSAGE);
    let wire_app = wrap_for_ratchet(
        &app_ct,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        app_flags,
        &link_key,
    );
    let bob_app = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_app,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob app");
    let RatchetAction::DecryptedApp {
        dest_hash,
        plaintext,
    } = &bob_app[0]
    else {
        panic!()
    };
    assert_eq!(*dest_hash, alice_dest);
    assert_eq!(plaintext, b"hello");
}

/// SIM-FIND-4 (ratchet layer): a duplicate BUNDLE_REQUEST (flood copy:
/// direct + relay) does NOT rebuild the HandshakeResponder. Expectation: the second
/// call returns a byte-identical RESPONSE, and the handshake completed
/// by the FIRST RESPONSE still converges (Established on both sides).
/// TASK-772: the duplicate arrives a retransmit window after the RESPONSE;
/// one that crossed it is
/// `a_bundle_request_that_crossed_the_response_is_not_answered`.
#[tokio::test(start_paused = true)]
async fn duplicate_bundle_request_is_idempotent_and_handshake_completes() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0xABu8; 16];
    let link_key = [0xCDu8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    alice.set_clock(Clock::virtual_paused(0));
    bob.set_clock(Clock::virtual_paused(0));
    let mut store_a = min_store::Store::open_in_memory().expect("store-a");
    let mut store_b = min_store::Store::open_in_memory().expect("store-b");

    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .expect("on_link_established");
    let RatchetAction::SendOnLink {
        plain: bundle_req, ..
    } = &acts[0]
    else {
        panic!("expected SendOnLink")
    };
    let wire_bundle = wrap_for_ratchet(
        bundle_req,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    let alice_lookup =
        |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == alice_dest).then_some(alice_pub) };
    let bob_lookup =
        |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == bob_dest).then_some(bob_pub) };

    // Bob receives BUNDLE_REQUEST twice (a flood duplicate).
    let resp1 = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_bundle,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob first bundle");
    tokio::time::advance(HS_RETRANSMIT_BASE).await;
    let resp2 = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_bundle,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob dup bundle");
    let RatchetAction::SendOnLink { plain: r1, .. } = &resp1[0] else {
        panic!("expected RESPONSE #1")
    };
    let RatchetAction::SendOnLink { plain: r2, .. } = &resp2[0] else {
        panic!("expected RESPONSE #2 (idempotent re-send)")
    };
    assert_eq!(
        r1, r2,
        "a duplicate BUNDLE_REQUEST must yield an identical RESPONSE"
    );

    // Alice completes on the FIRST RESPONSE (the real arrival order).
    let wire_response = wrap_for_ratchet(
        r1,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let alice_acts = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_response,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .expect("alice on RESPONSE");
    let RatchetAction::SendOnLink {
        plain: welcome_plain,
        ..
    } = &alice_acts[0]
    else {
        panic!("expected WELCOME")
    };
    let wire_welcome = wrap_for_ratchet(
        welcome_plain,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let bob_acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_welcome,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob on WELCOME — before the fix there was state divergence here");
    assert!(matches!(
        bob_acts[0],
        RatchetAction::Established {
            role: LinkRole::Responder,
            ..
        }
    ));
    assert!(alice.is_established(&bob_dest));
    assert!(bob.is_established(&alice_dest));
}

/// SIM-FIND-6: RESPONSE lost — the responder's tick_retransmits re-sends
/// it on backoff; alice completes on the retransmit; WELCOME lost —
/// alice's tick_retransmits re-sends; bob completes. Both tails converge.
#[test]
fn tick_retransmits_recovers_lost_response_and_welcome() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0xABu8; 16];
    let link_key = [0xCDu8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_a = min_store::Store::open_in_memory().unwrap();
    let mut store_b = min_store::Store::open_in_memory().unwrap();

    let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_dest).then_some(alice_pub);
    let bob_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == bob_dest).then_some(bob_pub);

    alice.start_initiator(bob_dest, &alice_pid).unwrap();
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .unwrap();
    let RatchetAction::SendOnLink {
        plain: bundle_req, ..
    } = &acts[0]
    else {
        unreachable!()
    };
    let wire_bundle = wrap_for_ratchet(
        bundle_req,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    // Bob processed the BUNDLE; his RESPONSE is "lost" (we do not deliver it).
    let _lost = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_bundle,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();

    // Before the backoff deadline the tick stays silent; after — it re-sends the RESPONSE.
    let now = Instant::now();
    assert!(bob.tick_retransmits(now).is_empty());
    let retx = bob.tick_retransmits(now + HS_RETRANSMIT_BASE);
    assert_eq!(retx.len(), 1, "RESPONSE must be relayed");
    let RatchetAction::SendOnLink {
        plain: response_kp, ..
    } = &retx[0]
    else {
        unreachable!()
    };

    // Alice completes on the retransmit; her WELCOME is "lost".
    let wire_response = wrap_for_ratchet(
        response_kp,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let alice_acts = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_response,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .unwrap();
    assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
    assert!(alice.is_established(&bob_dest));

    // WELCOME retransmit from alice — bob completes on it. The WELCOME was
    // armed after `now`, so its deadline is taken afresh.
    let wretx = alice.tick_retransmits(Instant::now() + HS_RETRANSMIT_BASE * 2);
    assert_eq!(wretx.len(), 1, "WELCOME must be relayed");
    let RatchetAction::SendOnLink {
        plain: welcome_plain,
        ..
    } = &wretx[0]
    else {
        unreachable!()
    };
    let wire_welcome = wrap_for_ratchet(
        welcome_plain,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let bob_acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_welcome,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
    assert!(matches!(bob_acts[0], RatchetAction::Established { .. }));
    assert!(bob.is_established(&alice_dest));
}

/// SIM-FIND-6: a duplicate RESPONSE at an Established initiator with an
/// unconfirmed WELCOME → an immediate WELCOME re-send (not a stray Err).
/// TASK-772: the duplicate arrives a retransmit window after the WELCOME;
/// one that crossed it is
/// `a_response_that_crossed_the_welcome_does_not_resend_it`.
#[tokio::test(start_paused = true)]
async fn dup_response_triggers_welcome_resend() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0xABu8; 16];
    let link_key = [0xCDu8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    alice.set_clock(Clock::virtual_paused(0));
    bob.set_clock(Clock::virtual_paused(0));
    let mut store_a = min_store::Store::open_in_memory().unwrap();
    let mut store_b = min_store::Store::open_in_memory().unwrap();

    let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_dest).then_some(alice_pub);
    let bob_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == bob_dest).then_some(bob_pub);

    alice.start_initiator(bob_dest, &alice_pid).unwrap();
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .unwrap();
    let RatchetAction::SendOnLink {
        plain: bundle_req, ..
    } = &acts[0]
    else {
        unreachable!()
    };
    let wire_bundle = wrap_for_ratchet(
        bundle_req,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let bob_acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_bundle,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
    let RatchetAction::SendOnLink {
        plain: response_kp, ..
    } = &bob_acts[0]
    else {
        unreachable!()
    };
    let wire_response = wrap_for_ratchet(
        response_kp,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let first = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_response,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .unwrap();
    let RatchetAction::SendOnLink {
        plain: welcome1, ..
    } = &first[0]
    else {
        unreachable!()
    };
    let welcome1 = welcome1.clone();

    // Duplicate RESPONSE (bob retransmits, WELCOME did not arrive) → alice
    // re-sends a byte-identical WELCOME instead of an Err.
    tokio::time::advance(HS_RETRANSMIT_BASE).await;
    let dup = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_response,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .expect("a duplicate RESPONSE must not be an error");
    let RatchetAction::SendOnLink {
        plain: welcome2, ..
    } = &dup[0]
    else {
        panic!("expected a WELCOME re-send")
    };
    assert_eq!(&welcome1, welcome2, "WELCOME re-send is byte-identical");
    assert!(alice.is_established(&bob_dest), "alice's session intact");
}

/// TASK-772: a [`side`] on the paused tokio clock, so a test moves the
/// registry's own `now` with `tokio::time::advance`.
fn paused_side() -> Side {
    let mut s = side();
    s.reg.set_clock(Clock::virtual_paused(0));
    s
}

/// TASK-772: the paused clock's `now`, the one [`paused_side`] reads.
fn paused_now() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// TASK-772: a handshake stage `plain` sent by `from` (tx direction
/// `from_dir`) delivered to `to` on the Link.
fn deliver_hs(
    to: &mut Side,
    from: &Side,
    (link_id, link_key): ([u8; 16], [u8; 64]),
    from_dir: u8,
    plain: &[u8],
) -> Result<Vec<RatchetAction>, RatchetSessionError> {
    let wire = wrap_for_ratchet(plain, &link_id, from_dir, F_MLS_HANDSHAKE, &link_key);
    to.reg.on_link_message(
        link_id,
        link_key,
        from_dir,
        &wire,
        Some(from.dest),
        &to.pid,
        lookup_for(from),
        &mut to.store,
    )
}

/// TASK-772: the plain of the one `SendOnLink` among `acts`.
fn sent_plain(acts: &[RatchetAction]) -> Vec<u8> {
    let sent: Vec<_> = acts
        .iter()
        .filter_map(|a| match a {
            RatchetAction::SendOnLink { plain, .. } => Some(plain.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(sent.len(), 1, "expected one stage on the wire: {acts:?}");
    sent.into_iter().next().expect("one")
}

/// TASK-772: the handshake up to the initiator's WELCOME, returned
/// undelivered together with the responder's RESPONSE.
fn to_welcome_sent(
    init: &mut Side,
    resp: &mut Side,
    link: ([u8; 16], [u8; 64]),
) -> (Vec<u8>, Vec<u8>) {
    init.reg
        .start_initiator(resp.dest, &init.pid)
        .expect("start");
    let bundle = sent_plain(
        &init
            .reg
            .on_link_established_as_initiator(resp.dest, link.0)
            .expect("lp"),
    );
    let response = sent_plain(
        &deliver_hs(resp, init, link, min_crypto::LINK_DIR_INITIATOR, &bundle).expect("bundle"),
    );
    let iacts =
        deliver_hs(init, resp, link, min_crypto::LINK_DIR_RESPONDER, &response).expect("response");
    assert!(matches!(
        iacts[1],
        RatchetAction::Established {
            role: LinkRole::Initiator,
            ..
        }
    ));
    (response, sent_plain(&iacts))
}

/// TASK-772, the other order of cause 1: the RESPONSE is lost, and the
/// initiator's BUNDLE_REQUEST retransmit reaches the responder after its
/// own RESPONSE timer fell due but before its tick ran. Answering the
/// duplicate puts the RESPONSE on the wire, so the timer counts from that
/// answer; before the fix the tick sent a second RESPONSE right behind it.
/// (Seed 9 ran the opposite order, see
/// `a_bundle_request_that_crossed_the_response_is_not_answered`.)
#[tokio::test(start_paused = true)]
async fn answering_a_duplicate_bundle_request_restarts_the_response_timer() {
    let mut alice = paused_side();
    let mut bob = paused_side();
    let link = ([0x77u8; 16], [0x72u8; 64]);
    alice
        .reg
        .start_initiator(bob.dest, &alice.pid)
        .expect("start");
    let bundle = sent_plain(
        &alice
            .reg
            .on_link_established_as_initiator(bob.dest, link.0)
            .expect("lp"),
    );
    let lost_response = sent_plain(
        &deliver_hs(
            &mut bob,
            &alice,
            link,
            min_crypto::LINK_DIR_INITIATOR,
            &bundle,
        )
        .expect("bundle"),
    );

    tokio::time::advance(HS_RETRANSMIT_BASE).await;
    let now = paused_now();
    let bundle_again = sent_plain(&alice.reg.tick_retransmits(now));
    assert_eq!(bundle_again, bundle, "the BUNDLE_REQUEST retransmit");
    let answer = sent_plain(
        &deliver_hs(
            &mut bob,
            &alice,
            link,
            min_crypto::LINK_DIR_INITIATOR,
            &bundle_again,
        )
        .expect("duplicate bundle"),
    );
    assert_eq!(answer, lost_response, "SIM-FIND-4: the stored RESPONSE");
    assert!(
        bob.reg.tick_retransmits(now).is_empty(),
        "the answer has just sent the RESPONSE; the timer must not send it again"
    );
    // The timer lives on: an answer lost too goes again a window later.
    assert_eq!(
        sent_plain(&bob.reg.tick_retransmits(now + HS_RETRANSMIT_BASE)),
        lost_response
    );
}

/// TASK-772, cause 1 as the probe saw it (seed 9 on BLE addresses): the
/// RESPONSE is lost, the responder's timer re-sends it, and the
/// initiator's BUNDLE_REQUEST retransmit, sent before that RESPONSE could
/// arrive, lands 34 ms later. Before the fix the answer sent a second
/// RESPONSE right behind the first, and the initiator took it for a lost
/// WELCOME.
#[tokio::test(start_paused = true)]
async fn a_bundle_request_that_crossed_the_response_is_not_answered() {
    let mut alice = paused_side();
    let mut bob = paused_side();
    let link = ([0x76u8; 16], [0x62u8; 64]);
    alice
        .reg
        .start_initiator(bob.dest, &alice.pid)
        .expect("start");
    let bundle = sent_plain(
        &alice
            .reg
            .on_link_established_as_initiator(bob.dest, link.0)
            .expect("lp"),
    );
    let lost_response = sent_plain(
        &deliver_hs(
            &mut bob,
            &alice,
            link,
            min_crypto::LINK_DIR_INITIATOR,
            &bundle,
        )
        .expect("bundle"),
    );

    tokio::time::advance(HS_RETRANSMIT_BASE).await;
    let now = paused_now();
    let response_again = sent_plain(&bob.reg.tick_retransmits(now));
    assert_eq!(response_again, lost_response, "the RESPONSE retransmit");
    let bundle_again = sent_plain(&alice.reg.tick_retransmits(now));
    let crossing = deliver_hs(
        &mut bob,
        &alice,
        link,
        min_crypto::LINK_DIR_INITIATOR,
        &bundle_again,
    )
    .expect("a crossing BUNDLE_REQUEST is not an error");
    assert!(
        crossing.is_empty(),
        "the RESPONSE has just left: {} stages sent",
        crossing.len()
    );

    // Past the retransmit's window a copy is answered again, with the
    // stored RESPONSE (SIM-FIND-4).
    tokio::time::advance(HS_RETRANSMIT_BASE * 2).await;
    let answer = sent_plain(
        &deliver_hs(
            &mut bob,
            &alice,
            link,
            min_crypto::LINK_DIR_INITIATOR,
            &bundle_again,
        )
        .expect("late duplicate"),
    );
    assert_eq!(answer, lost_response);
}

/// TASK-772, cause 2: a RESPONSE reaching the initiator less than a
/// retransmit window after its WELCOME left was sent before the WELCOME
/// could arrive, so it says nothing about the WELCOME. Before the fix it
/// re-sent the WELCOME at once, a second Resource of the same size.
#[tokio::test(start_paused = true)]
async fn a_response_that_crossed_the_welcome_does_not_resend_it() {
    let mut alice = paused_side();
    let mut bob = paused_side();
    let link = ([0x78u8; 16], [0x82u8; 64]);
    let (response, welcome) = to_welcome_sent(&mut alice, &mut bob, link);

    let crossing = deliver_hs(
        &mut alice,
        &bob,
        link,
        min_crypto::LINK_DIR_RESPONDER,
        &response,
    )
    .expect("a crossing RESPONSE is not an error");
    assert!(
        crossing.is_empty(),
        "the WELCOME is still on its way: {} stages sent",
        crossing.len()
    );
    assert!(alice.reg.is_established(&bob.dest));
    let bacts = deliver_hs(
        &mut bob,
        &alice,
        link,
        min_crypto::LINK_DIR_INITIATOR,
        &welcome,
    )
    .expect("welcome");
    assert!(matches!(
        bacts[0],
        RatchetAction::Established {
            role: LinkRole::Responder,
            ..
        }
    ));
}

/// TASK-772 AC#2: ignoring a crossing RESPONSE does not strand a lost
/// WELCOME. Unproved, the initiator's timer re-sends it a window after it
/// left. Proved (TASK-370 silences that timer), only the responder's
/// RESPONSE retransmit says the WELCOME is missing, and past the window it
/// still re-sends the WELCOME.
#[tokio::test(start_paused = true)]
async fn a_lost_welcome_is_still_resent_after_a_crossing_response() {
    use sha2::Digest as _;
    for proved in [false, true] {
        let mut alice = paused_side();
        let mut bob = paused_side();
        let link = ([0x79u8; 16], [0x92u8; 64]);
        let (response, welcome) = to_welcome_sent(&mut alice, &mut bob, link);
        if proved {
            let digest = <[u8; 32]>::from(sha2::Sha256::digest(wrap_handshake_resource(&welcome)));
            alice.reg.on_stage_resource_proved(link.0, &digest);
        }
        // The WELCOME is lost; a RESPONSE that crossed it changes nothing.
        let crossing = deliver_hs(
            &mut alice,
            &bob,
            link,
            min_crypto::LINK_DIR_RESPONDER,
            &response,
        )
        .expect("crossing");
        assert!(
            crossing.is_empty(),
            "proved={proved}: {} stages sent",
            crossing.len()
        );

        tokio::time::advance(HS_RETRANSMIT_BASE).await;
        let now = paused_now();
        let timer = alice.reg.tick_retransmits(now);
        let resent = if proved {
            assert!(timer.is_empty(), "TASK-370: a proved WELCOME is not timed");
            let again = sent_plain(&bob.reg.tick_retransmits(now));
            assert_eq!(again, response, "bob still waits for the WELCOME");
            sent_plain(
                &deliver_hs(
                    &mut alice,
                    &bob,
                    link,
                    min_crypto::LINK_DIR_RESPONDER,
                    &again,
                )
                .expect("late RESPONSE"),
            )
        } else {
            sent_plain(&timer)
        };
        assert_eq!(resent, welcome, "proved={proved}: the WELCOME goes again");
        deliver_hs(
            &mut bob,
            &alice,
            link,
            min_crypto::LINK_DIR_INITIATOR,
            &resent,
        )
        .expect("welcome");
        assert!(
            bob.reg.is_established(&alice.dest),
            "proved={proved}: bob completes on the re-sent WELCOME"
        );
    }
}

/// Identity-binding MITM reject: peer_pub_lookup returns a DIFFERENT Ed25519
/// (not the one the peer declared in the MLS credential) ⇒ Failed instead of Established.
#[test]
fn identity_binding_mismatch_rejects() {
    let (alice_pid, alice_dest, _alice_pub_true) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0x11u8; 16];
    let link_key = [0x22u8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_a = min_store::Store::open_in_memory().expect("store-a");
    let mut store_b = min_store::Store::open_in_memory().expect("store-b");
    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .expect("link");
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        unreachable!()
    };
    let wire_bundle = wrap_for_ratchet(
        bundle,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    // Bob's lookup for alice = CORRECT (alice_pub_true) — bob
    // hands out RESPONSE_AND_KP without an identity check on its own
    // side (identity binding is done AFTER Established).
    // Alice's lookup for bob — we mock an ATTACKING Ed25519 (≠ bob_cred);
    // alice expects bob_pub_true, sees the attacker ⇒ Failed.
    let attacker = [0xFFu8; 32];
    let _alice_pub_used = _alice_pub_true;
    let alice_lookup_true = move |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
        if *dh == alice_dest {
            Some(_alice_pub_used)
        } else {
            None
        }
    };
    let alice_lookup_attacker = |_dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { Some(attacker) };
    let _ = bob_pub; // bob_pub is unused in this test (mock-attacker scenario)
    let bob_acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_bundle,
            Some(alice_dest),
            &bob_pid,
            alice_lookup_true,
            &mut store_b,
        )
        .expect("bob");
    let RatchetAction::SendOnLink {
        plain: response_kp, ..
    } = &bob_acts[0]
    else {
        unreachable!()
    };
    let wire_response = wrap_for_ratchet(
        response_kp,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    let alice_acts = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_response,
            Some(bob_dest),
            &alice_pid,
            alice_lookup_attacker,
            &mut store_a,
        )
        .expect("alice");
    // Must be Failed, not Established.
    assert!(
        alice_acts.iter().any(|a| matches!(
            a,
            RatchetAction::Failed { reason, .. } if reason.contains("identity-binding")
        )),
        "expected Failed(identity-binding), got {alice_acts:?}"
    );
    assert!(
        !alice_acts
            .iter()
            .any(|a| matches!(a, RatchetAction::Established { .. })),
        "Established must NOT arise on mismatch"
    );
}

/// Concurrent-init tiebreak: lower-dest_hash-wins. A symmetric
/// scenario — both EstablishSecureSession at once toward each other,
/// then each side receives the foreign BUNDLE_REQUEST.
#[test]
fn concurrent_init_lower_dest_hash_wins() {
    let pid_a = PrivateIdentity::generate();
    let dest_a_full = Destination::single_input(&pid_a.public(), "lxmf", &["delivery"])
        .expect("a")
        .hash;
    let pid_b = PrivateIdentity::generate();
    let dest_b_full = Destination::single_input(&pid_b.public(), "lxmf", &["delivery"])
        .expect("b")
        .hash;
    // Force dest_a < dest_b so the tiebreak is deterministic.
    let (mut dest_a, mut dest_b) = (dest_a_full, dest_b_full);
    if dest_a > dest_b {
        std::mem::swap(&mut dest_a, &mut dest_b);
    }
    let mut low = RatchetRegistry::new(dest_a);
    let mut high = RatchetRegistry::new(dest_b);
    let mut store_low = min_store::Store::open_in_memory().expect("store-low");
    let mut store_high = min_store::Store::open_in_memory().expect("store-high");
    low.start_initiator(dest_b, &pid_a).expect("low start");
    high.start_initiator(dest_a, &pid_b).expect("high start");

    // Simulate a bundle from the high side to the low side.
    let link_id = [0xAAu8; 16];
    let link_key = [0xBBu8; 64];
    let _ = high
        .on_link_established_as_initiator(dest_a, link_id)
        .expect("high link");
    // High built its own BUNDLE_REQUEST with initiator_dest_hash=dest_b.
    // Low receives — peer=high, my_dest=dest_a, dest_a < dest_b ⇒ keep mine,
    // ignore the foreign bundle. We simulate playing high's bundle to low.
    // Should we first take the bundle itself out of low.entries[dest_b].handshake? No —
    // we need OUR OWN handshake object, we have no access. We simulate
    // with a separate pair: high builds its own Initiator + start by hand, low
    // imitates the receive.
    let mut high_init_only =
        HandshakeInitiator::new(Identity::from_min_identity(&pid_b).expect("hi"), dest_b);
    let high_bundle_plain = high_init_only.start().expect("hb start");
    let wire = wrap_for_ratchet(
        &high_bundle_plain,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let acts = low
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(dest_b),
            &pid_a,
            |_| Some([0u8; 32]),
            &mut store_low,
        )
        .expect("low recv");
    assert!(
        acts.is_empty(),
        "low (my < peer) must ignore the foreign bundle on concurrent init, got {acts:?}"
    );

    // Symmetrically: a low bundle → high must accept it (drop its own Initiator,
    // become Responder).
    let mut low_init_only =
        HandshakeInitiator::new(Identity::from_min_identity(&pid_a).expect("lo"), dest_a);
    let low_bundle_plain = low_init_only.start().expect("lb start");
    let link_id_b = [0xCCu8; 16];
    let wire2 = wrap_for_ratchet(
        &low_bundle_plain,
        &link_id_b,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let acts2 = high
        .on_link_message(
            link_id_b,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire2,
            Some(dest_a),
            &pid_b,
            |_| Some([0u8; 32]),
            &mut store_high,
        )
        .expect("high recv");
    assert!(
        acts2.iter().any(
            |a| matches!(a, RatchetAction::SendOnLink { wrapper_flags, .. }
                              if *wrapper_flags == F_MLS_HANDSHAKE)
        ),
        "high (my > peer) must answer RESPONSE_AND_KP (transition to Responder)"
    );
}

/// `gc_expired` removes Pending entries older than the TTL.
/// A-S1-persist S3: after each MLS state-mutating operation the store
/// holds an updated (sealed) snapshot row with an incremented
/// version. Save-before-send guarantees: the action is returned to the caller
/// ONLY once the blob is written.
#[test]
fn persist_after_each_state_mutation() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0xABu8; 16];
    let link_key = [0xCDu8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_a = min_store::Store::open_in_memory().expect("store-a");
    let mut store_b = min_store::Store::open_in_memory().expect("store-b");

    // Polnyy handshake.
    alice.start_initiator(bob_dest, &alice_pid).unwrap();
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .unwrap();
    let RatchetAction::SendOnLink {
        plain: bundle_req, ..
    } = &acts[0]
    else {
        unreachable!()
    };
    let wire_bundle = wrap_for_ratchet(
        bundle_req,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
        if *dh == alice_dest {
            Some(alice_pub)
        } else {
            None
        }
    };
    let bob_lookup =
        move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

    // Before the handshake — the store is empty.
    assert!(store_a.mls_state_load(&bob_dest).unwrap().is_none());
    assert!(store_b.mls_state_load(&alice_dest).unwrap().is_none());

    let bob_acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_bundle,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
    // Bob is still a PendingResponder — the store is empty for bob.
    assert!(
        store_b.mls_state_load(&alice_dest).unwrap().is_none(),
        "bob's persist must happen ONLY on transition to Established"
    );

    let RatchetAction::SendOnLink {
        plain: response_kp, ..
    } = &bob_acts[0]
    else {
        unreachable!()
    };
    let wire_response = wrap_for_ratchet(
        response_kp,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    let alice_acts = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_response,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .unwrap();
    // Alice → Established. Persist must happen.
    let row_a = store_a
        .mls_state_load(&bob_dest)
        .unwrap()
        .expect("alice persist after Established");
    assert_eq!(row_a.version, 1);
    assert!(!row_a.blob.is_empty());

    let RatchetAction::SendOnLink {
        plain: welcome_plain,
        ..
    } = &alice_acts[0]
    else {
        unreachable!()
    };
    let wire_welcome = wrap_for_ratchet(
        welcome_plain,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    bob.on_link_message(
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        &wire_welcome,
        Some(alice_dest),
        &bob_pid,
        alice_lookup,
        &mut store_b,
    )
    .unwrap();
    // Bob → Established. Persist.
    let row_b = store_b
        .mls_state_load(&alice_dest)
        .unwrap()
        .expect("bob persist after Established");
    assert_eq!(row_b.version, 1);

    // encrypt_app → version++. The store is GUARANTEED UPDATED BEFORE the action —
    // if persist had not happened, the action would not have been returned to the caller.
    let _ = alice.encrypt_app(&bob_dest, b"hi", &mut store_a).unwrap();
    let row_a2 = store_a.mls_state_load(&bob_dest).unwrap().unwrap();
    assert_eq!(row_a2.version, 2, "encrypt must increment the version");
    assert_ne!(row_a2.blob, row_a.blob, "blob changed after encrypt");
}

/// A-S1-persist S4: e2e restart recovery.
/// Alice/Bob handshake → exchange → snapshot of Alice in the store → drop
/// Alice's registry → restore from the store → Alice continues encrypt/decrypt
/// with Bob byte-for-byte.
#[test]
fn restart_recovery_continues_exchange() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0xABu8; 16];
    let link_key = [0xCDu8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_a = min_store::Store::open_in_memory().unwrap();
    let mut store_b = min_store::Store::open_in_memory().unwrap();

    alice.start_initiator(bob_dest, &alice_pid).unwrap();
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .unwrap();
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        unreachable!()
    };
    let wire_bundle = wrap_for_ratchet(
        bundle,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
        if *dh == alice_dest {
            Some(alice_pub)
        } else {
            None
        }
    };
    let bob_lookup =
        move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

    let bob_acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_bundle,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
    let RatchetAction::SendOnLink { plain: rkp, .. } = &bob_acts[0] else {
        unreachable!()
    };
    let wire_response = wrap_for_ratchet(
        rkp,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );

    let alice_acts = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_response,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .unwrap();
    let RatchetAction::SendOnLink { plain: welcome, .. } = &alice_acts[0] else {
        unreachable!()
    };
    let wire_welcome = wrap_for_ratchet(
        welcome,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    bob.on_link_message(
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        &wire_welcome,
        Some(alice_dest),
        &bob_pid,
        alice_lookup,
        &mut store_b,
    )
    .unwrap();

    // Pre-restart exchange.
    let RatchetAction::SendOnLink { plain: ct1, .. } =
        alice.encrypt_app(&bob_dest, b"pre", &mut store_a).unwrap()
    else {
        unreachable!()
    };
    let wire_a1 = wrap_for_ratchet(
        &ct1,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_APP_MESSAGE,
        &link_key,
    );
    let bob_app = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_a1,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
    let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app[0] else {
        unreachable!()
    };
    assert_eq!(plaintext, b"pre");

    // === RESTART Alice ===
    let row = store_a
        .mls_state_load(&bob_dest)
        .unwrap()
        .expect("alice persisted");
    drop(alice); // Emulates a cold start: the registry is destroyed.

    let mut alice_resumed = RatchetRegistry::new(alice_dest);
    alice_resumed
        .restore_established(bob_dest, &row.blob, link_id, row.version)
        .expect("restore");

    // Post-restart: Alice encrypt → Bob decrypts.
    let RatchetAction::SendOnLink { plain: ct2, .. } = alice_resumed
        .encrypt_app(&bob_dest, b"post-restart", &mut store_a)
        .unwrap()
    else {
        unreachable!()
    };
    let wire_a2 = wrap_for_ratchet(
        &ct2,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_APP_MESSAGE,
        &link_key,
    );
    let bob_app2 = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_a2,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
    let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app2[0] else {
        unreachable!()
    };
    assert_eq!(plaintext, b"post-restart");

    // Bob → Alice also works (decrypt of the restored session).
    let RatchetAction::SendOnLink { plain: ct3, .. } = bob
        .encrypt_app(&alice_dest, b"bob-msg", &mut store_b)
        .unwrap()
    else {
        unreachable!()
    };
    let wire_b1 = wrap_for_ratchet(
        &ct3,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_APP_MESSAGE,
        &link_key,
    );
    let alice_app = alice_resumed
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire_b1,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .unwrap();
    let RatchetAction::DecryptedApp { plaintext, .. } = &alice_app[0] else {
        unreachable!()
    };
    assert_eq!(plaintext, b"bob-msg");

    // The version in the store grows monotonically.
    let row_final = store_a.mls_state_load(&bob_dest).unwrap().unwrap();
    assert!(
        row_final.version > row.version,
        "version should grow after post-restart ops"
    );
}

/// Contact-delete S2: remove clears the entry+link_to_dest for the peer,
/// idempotent, does not touch neighbours.
#[test]
fn remove_drops_pending_and_links_for_peer() {
    let (alice_pid, alice_dest, _) = make("lxmf");
    let (_, bob_dest, _) = make("lxmf");
    let (_, eve_dest, _) = make("lxmf");
    let mut alice = RatchetRegistry::new(alice_dest);
    alice
        .start_initiator(bob_dest, &alice_pid)
        .expect("bob-start");
    alice
        .start_initiator(eve_dest, &alice_pid)
        .expect("eve-start");
    // Simulate a link_to_dest mapping (without a full handshake).
    alice.link_to_dest.insert([0x10; LINK_ID_LEN], bob_dest);
    alice.link_to_dest.insert([0x11; LINK_ID_LEN], bob_dest);
    alice.link_to_dest.insert([0x22; LINK_ID_LEN], eve_dest);

    assert!(alice.remove(&bob_dest));
    assert!(!alice.entries.contains_key(&bob_dest));
    assert_eq!(alice.link_to_dest.len(), 1, "both bob links removed");
    assert!(alice.link_to_dest.contains_key(&[0x22; 16]));
    assert!(alice.entries.contains_key(&eve_dest), "eve untouched");
    // Idempotent.
    assert!(!alice.remove(&bob_dest));
}

#[test]
fn gc_expired_removes_old_pending() {
    let (alice_pid, alice_dest, _) = make("lxmf");
    let (_, bob_dest, _) = make("lxmf");
    let mut alice = RatchetRegistry::new(alice_dest);
    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    // With Instant::now() (fresh) GC will not clear it.
    assert!(alice.gc_expired(Instant::now()).is_empty());
    // Swap started_at by hand: simulate "long ago".
    if let Some(Entry::PendingInitiator { started_at, .. }) = alice.entries.get_mut(&bob_dest) {
        *started_at = Instant::now() - Duration::from_secs(120);
    }
    let expired = alice.gc_expired(Instant::now());
    assert_eq!(expired, vec![(bob_dest, ExpiredBy::Ttl)]);
    assert!(!alice.is_established(&bob_dest));
}

/// §16.5 D5: the pending TTL measures one phase at a time — LR, then the
/// handshake (restarted by the BUNDLE); the upgrade between them has a
/// deadline of its own and the TTL sits it out. An LR phase and an upgrade
/// that each fit their window no longer sum past it, and the sweep does
/// not overtake the upgrade's own failure.
#[test]
fn the_pending_ttl_restarts_on_the_proved_link_and_on_the_bundle() {
    let (alice_pid, alice_dest, _) = make("lxmf");
    let (_, bob_dest, _) = make("lxmf");
    let mut alice = RatchetRegistry::new(alice_dest);
    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    let age = |alice: &mut RatchetRegistry, secs: u64| {
        if let Some(Entry::PendingInitiator { started_at, .. }) = alice.entries.get_mut(&bob_dest) {
            *started_at = Instant::now() - Duration::from_secs(secs);
        }
    };
    // LR phase took 25 s, the upgrade 25 s more.
    age(&mut alice, 25);
    alice.note_link_proved(&bob_dest);
    let later = Instant::now() + Duration::from_secs(25);
    assert!(
        alice.gc_expired(later).is_empty(),
        "the upgrade was counted into the LR phase's window"
    );
    let deadline = min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE;
    assert!(
        alice
            .gc_expired(Instant::now() + deadline + Duration::from_secs(1))
            .is_empty(),
        "the sweep raced the upgrade's own deadline"
    );
    // The upgrade took its whole deadline; the BUNDLE opens a fresh window.
    age(&mut alice, 29);
    alice
        .on_link_established_as_initiator(bob_dest, [0x61; 16])
        .expect("BUNDLE");
    let later = Instant::now() + Duration::from_secs(5);
    assert!(
        alice.gc_expired(later).is_empty(),
        "the handshake inherited what the upgrade left of the window"
    );
}

/// TASK-375: an upgrade that keeps stepping forward runs until the hard cap,
/// not until one silence window. The sweep has to sit out the whole of it —
/// on the old window it removed the `PendingInitiator` 90 s after the proof,
/// and an upgrade that succeeded later found no initiator to start the
/// BUNDLE from. Past the cap and the TTL the backstop still fires.
#[test]
fn the_pending_ttl_sits_out_an_upgrade_up_to_its_hard_cap() {
    let (alice_pid, alice_dest, _) = make("lxmf");
    let (_, bob_dest, _) = make("lxmf");
    let mut alice = RatchetRegistry::new(alice_dest);
    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    let proved = Instant::now();
    alice.note_link_proved(&bob_dest);
    let cap = min_ratchet::link_upgrade::LINK_PQ_UPGRADE_HARD_CAP;
    assert!(
        alice.gc_expired(proved + cap).is_empty(),
        "the sweep overtook an upgrade still within its hard cap"
    );
    let past = proved + cap + RATCHET_PENDING_TTL + Duration::from_secs(1);
    assert_eq!(alice.gc_expired(past), vec![(bob_dest, ExpiredBy::Ttl)]);
}

/// `COLD-START-STALL-UNDER-LOSS`: a stage that exhausted its retransmits is dead —
/// and is dropped at once, instead of sitting out `RATCHET_PENDING_TTL`.
///
/// The test has two arms on purpose: with fail-fast switched off the entry must
/// remain. These exact 23 s between "the stage gave up" (7 s) and "TTL expired"
/// (30 s) were the window in which every send got `AlreadyInFlight`,
/// and the run went silent.
#[test]
fn exhausted_handshake_stage_expires_before_ttl() {
    let (alice_pid, alice_dest, _) = make("lxmf");
    let (_, bob_dest, _) = make("lxmf");
    let link_id = [0xE1u8; LINK_ID_LEN];

    let arm = |fail_fast: bool| {
        let mut alice = RatchetRegistry::new(alice_dest);
        alice.set_handshake_fail_fast(fail_fast);
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        // Post-LP initiator: Link up, BUNDLE sent, retransmits
        // exhausted, last window passed. `started_at` is FRESH — the TTL has nothing
        // to do with it, and that is exactly what distinguishes the arms.
        let now = Instant::now();
        if let Some(Entry::PendingInitiator {
            link_id: lid,
            bundle_plain,
            last_hs_sent,
            hs_attempts,
            started_at,
            ..
        }) = alice.entries.get_mut(&bob_dest)
        {
            *lid = Some(link_id);
            *bundle_plain = Some(vec![0xAA; 8]);
            *hs_attempts = HS_RETRANSMIT_MAX_ATTEMPTS;
            *last_hs_sent = now
                - HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1))
                - Duration::from_millis(1);
            *started_at = now;
        }
        alice.link_to_dest.insert(link_id, bob_dest);
        let expired = alice.gc_expired(now);
        (expired, alice.hs_exhausted(), alice)
    };

    let (expired_on, counted_on, reg_on) = arm(true);
    assert_eq!(
        expired_on,
        vec![(bob_dest, ExpiredBy::StageExhausted)],
        "a stage that exhausted its retransmits must be removed before TTL, and the reason \
                must differ from TTL — the UI decides from it whether to show an error"
    );
    assert_eq!(
        counted_on, 1,
        "the counter must distinguish the removal reason"
    );
    assert!(
        !reg_on.link_to_dest.contains_key(&link_id),
        "the mapping of a removed link must not outlive the record"
    );

    let (expired_off, counted_off, _) = arm(false);
    assert!(
        expired_off.is_empty(),
        "with fail-fast disabled the record must sit until TTL — this is the counterfactual \
                arm"
    );
    assert_eq!(counted_off, 0);

    // The third arm is the delay. It is also the fake measurement arm (dropping at roughly
    // the same time the TTL would have) and the margin for slow channels, where
    // the peer's reply physically does not make it within the stage window.
    let mut with_grace = RatchetRegistry::new(alice_dest);
    with_grace.set_handshake_stage_grace(Duration::from_secs(18));
    with_grace
        .start_initiator(bob_dest, &alice_pid)
        .expect("start");
    let now = Instant::now();
    if let Some(Entry::PendingInitiator {
        link_id: lid,
        bundle_plain,
        last_hs_sent,
        hs_attempts,
        started_at,
        ..
    }) = with_grace.entries.get_mut(&bob_dest)
    {
        *lid = Some(link_id);
        *bundle_plain = Some(vec![0xAA; 8]);
        *hs_attempts = HS_RETRANSMIT_MAX_ATTEMPTS;
        *last_hs_sent = now
            - HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1))
            - Duration::from_millis(1);
        *started_at = now;
    }
    assert!(
        with_grace.gc_expired(now).is_empty(),
        "with a delay the record must live on: the stage window is not closed yet"
    );
}

/// A-S4c2-link-reuse: the Link died during the handshake → PendingAborted,
/// entry removed (a repeat establish is possible at once, without the TTL wait).
#[test]
fn on_link_closed_pending_aborts_and_allows_restart() {
    let (alice_pid, alice_dest, _) = make("lxmf");
    let (_, bob_dest, _) = make("lxmf");
    let link_id = [0xA1u8; 16];
    let mut alice = RatchetRegistry::new(alice_dest);
    alice.start_initiator(bob_dest, &alice_pid).expect("start");
    alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .expect("link established");

    assert_eq!(
        alice.on_link_closed(&link_id),
        Some(LinkClosedOutcome::PendingAborted {
            dest_hash: bob_dest
        })
    );
    assert!(alice.dest_for_link(&link_id).is_none());
    // Idempotence.
    assert_eq!(alice.on_link_closed(&link_id), None);
    // Entry removed → a repeat start_initiator does NOT fail with "already in Pending".
    alice
        .start_initiator(bob_dest, &alice_pid)
        .expect("restart after abort");
}

/// SIM-FIND-9: a pre-LP PendingInitiator (link_id: None) — an orphan after the
/// death of its LR by TTL — is removed by clear_orphaned_initiator, and a repeat
/// start_initiator works at once (does not wait for the 30s gc). Post-LP (link_id:
/// Some) is NOT removed (BUNDLE in flight).
#[test]
fn clear_orphaned_initiator_pre_lp_only() {
    let (alice_pid, alice_dest, _) = make("lxmf");
    let (_, bob_dest, _) = make("lxmf");
    let mut alice = RatchetRegistry::new(alice_dest);

    // Pre-LP: removed, re-init works.
    assert_eq!(
        alice.start_initiator(bob_dest, &alice_pid).unwrap(),
        StartInitiator::Started
    );
    // ANNOUNCE-A5: a repeat attempt while a handshake is alive — a no-op, not a
    // refusal. After the slim-down, announce-driven resume routinely lands in the window
    // of the first contact (bundle fetch + handshake), and "already in flight"
    // means "already being done", not "broken".
    assert_eq!(
        alice.start_initiator(bob_dest, &alice_pid).unwrap(),
        StartInitiator::AlreadyInFlight
    );
    assert!(alice.clear_orphaned_initiator(&bob_dest));
    alice
        .start_initiator(bob_dest, &alice_pid)
        .expect("after clear the orphan is removed — init goes through");

    // Post-LP (link_id set, BUNDLE in flight): NOT removed.
    alice
        .on_link_established_as_initiator(bob_dest, [0x77; 16])
        .unwrap();
    assert!(!alice.clear_orphaned_initiator(&bob_dest));
    assert!(alice.dest_for_link(&[0x77; 16]).is_some());
}

/// A-S4c2-link-reuse: the Link died under an Established session → EstablishedDetached,
/// the in-memory entry removed, but the persisted snapshot stays ⇒ restore on a
/// NEW Link continues the exchange (mirror of the production restore-LR path).
#[test]
fn on_link_closed_established_detaches_then_restores_on_new_link() {
    let (alice_pid, alice_dest, alice_pub) = make("lxmf");
    let (bob_pid, bob_dest, bob_pub) = make("lxmf");
    let link_id = [0xABu8; 16];
    let link_key = [0xCDu8; 64];

    let mut alice = RatchetRegistry::new(alice_dest);
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_a = min_store::Store::open_in_memory().unwrap();
    let mut store_b = min_store::Store::open_in_memory().unwrap();

    let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
        if *dh == alice_dest {
            Some(alice_pub)
        } else {
            None
        }
    };
    let bob_lookup =
        move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

    // Full handshake (pattern persist_after_each_state_mutation).
    alice.start_initiator(bob_dest, &alice_pid).unwrap();
    let acts = alice
        .on_link_established_as_initiator(bob_dest, link_id)
        .unwrap();
    let RatchetAction::SendOnLink {
        plain: bundle_req, ..
    } = &acts[0]
    else {
        unreachable!()
    };
    let wire = wrap_for_ratchet(
        bundle_req,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let bob_acts = bob
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
    let RatchetAction::SendOnLink {
        plain: response_kp, ..
    } = &bob_acts[0]
    else {
        unreachable!()
    };
    let wire = wrap_for_ratchet(
        response_kp,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let alice_acts = alice
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire,
            Some(bob_dest),
            &alice_pid,
            bob_lookup,
            &mut store_a,
        )
        .unwrap();
    let RatchetAction::SendOnLink {
        plain: welcome_plain,
        ..
    } = &alice_acts[0]
    else {
        unreachable!()
    };
    let wire = wrap_for_ratchet(
        welcome_plain,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    bob.on_link_message(
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        &wire,
        Some(alice_dest),
        &bob_pid,
        alice_lookup,
        &mut store_b,
    )
    .unwrap();
    assert!(alice.is_established(&bob_dest));
    assert!(bob.is_established(&alice_dest));

    // The Link dies (STALE / LINKCLOSE) — both sides detach.
    assert_eq!(
        alice.on_link_closed(&link_id),
        Some(LinkClosedOutcome::EstablishedDetached {
            dest_hash: bob_dest
        })
    );
    assert_eq!(
        bob.on_link_closed(&link_id),
        Some(LinkClosedOutcome::EstablishedDetached {
            dest_hash: alice_dest
        })
    );
    assert!(!alice.is_established(&bob_dest));
    assert!(!bob.is_established(&alice_dest));
    assert!(alice.dest_for_link(&link_id).is_none());
    assert_eq!(alice.on_link_closed(&link_id), None, "idempotent");

    // The persisted snapshot survived the detach → restore on a NEW Link
    // (production: restore-LR fast path) and the exchange continues.
    let new_link_id = [0xEEu8; 16];
    let new_link_key = [0x42u8; 64];
    let row_a = store_a.mls_state_load(&bob_dest).unwrap().expect("snap-a");
    alice
        .restore_established(bob_dest, &row_a.blob, new_link_id, row_a.version)
        .expect("alice restore");
    let row_b = store_b
        .mls_state_load(&alice_dest)
        .unwrap()
        .expect("snap-b");
    bob.restore_established(alice_dest, &row_b.blob, new_link_id, row_b.version)
        .expect("bob restore");

    let RatchetAction::SendOnLink { plain: app_ct, .. } = alice
        .encrypt_app(&bob_dest, b"after-detach", &mut store_a)
        .expect("encrypt after restore")
    else {
        panic!()
    };
    let wire = wrap_for_ratchet(
        &app_ct,
        &new_link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_APP_MESSAGE,
        &new_link_key,
    );
    let bob_app = bob
        .on_link_message(
            new_link_id,
            new_link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("bob decrypt after restore");
    let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app[0] else {
        panic!()
    };
    assert_eq!(plaintext, b"after-detach");
}

/// A-S4c2-link-reuse: the death of an OLD Link does not kill an entry already
/// rebound to a newer Link (responder re-bundle rebind); only the stale
/// link_to_dest mapping is cleaned up.
#[test]
fn on_link_closed_stale_link_does_not_kill_rebound_entry() {
    let (alice_pid, alice_dest, _) = make("lxmf");
    let (bob_pid, bob_dest, _) = make("lxmf");
    let link1 = [0x01u8; 16];
    let key1 = [0x11u8; 64];
    let link2 = [0x02u8; 16];
    let key2 = [0x22u8; 64];
    let mut bob = RatchetRegistry::new(bob_dest);
    let mut store_b = min_store::Store::open_in_memory().unwrap();
    let no_lookup = |_: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { None };

    // BUNDLE_REQUEST on link1 (alice attempt #1, will die).
    let mut alice1 = RatchetRegistry::new(alice_dest);
    alice1.start_initiator(bob_dest, &alice_pid).unwrap();
    let acts = alice1
        .on_link_established_as_initiator(bob_dest, link1)
        .unwrap();
    let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
        unreachable!()
    };
    let wire1 = wrap_for_ratchet(
        plain,
        &link1,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &key1,
    );
    bob.on_link_message(
        link1,
        key1,
        min_crypto::LINK_DIR_INITIATOR,
        &wire1,
        Some(alice_dest),
        &bob_pid,
        no_lookup,
        &mut store_b,
    )
    .unwrap();

    // Re-bundle on link2 (alice after restart) — entry rebound to link2.
    let mut alice2 = RatchetRegistry::new(alice_dest);
    alice2.start_initiator(bob_dest, &alice_pid).unwrap();
    let acts = alice2
        .on_link_established_as_initiator(bob_dest, link2)
        .unwrap();
    let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
        unreachable!()
    };
    let wire2 = wrap_for_ratchet(
        plain,
        &link2,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &key2,
    );
    bob.on_link_message(
        link2,
        key2,
        min_crypto::LINK_DIR_INITIATOR,
        &wire2,
        Some(alice_dest),
        &bob_pid,
        no_lookup,
        &mut store_b,
    )
    .unwrap();

    // The old link1 dies: the entry (rebound to link2) is NOT touched.
    assert_eq!(bob.on_link_closed(&link1), None);
    assert!(
        bob.dest_for_link(&link1).is_none(),
        "stale mapping cleaned up"
    );
    assert_eq!(
        bob.dest_for_link(&link2),
        Some(alice_dest),
        "the current mapping is alive"
    );
    // The live link2 dies → PendingResponder honestly aborts.
    assert_eq!(
        bob.on_link_closed(&link2),
        Some(LinkClosedOutcome::PendingAborted {
            dest_hash: alice_dest
        })
    );
}

// ---- rotate (several sessions per peer): helpers + tests ----

/// The side of the rotate tests: registry + identity + store.
pub(crate) struct Side {
    pub(crate) reg: RatchetRegistry,
    pub(crate) pid: PrivateIdentity,
    pub(crate) dest: [u8; ADDRESS_LEN],
    pub(crate) pub32: [u8; 32],
    pub(crate) store: min_store::Store,
}

pub(crate) fn side() -> Side {
    let (pid, dest, pub32) = make("lxmf");
    Side {
        reg: RatchetRegistry::new(dest),
        pid,
        dest,
        pub32,
        store: min_store::Store::open_in_memory().expect("store"),
    }
}

fn lookup_for(s: &Side) -> impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]> {
    let (d, p) = (s.dest, s.pub32);
    move |dh: &[u8; ADDRESS_LEN]| if *dh == d { Some(p) } else { None }
}

/// Full handshake init→resp over (link_id, link_key). The wire flow
/// is identical for vanilla and rotate (resp already Established) — the difference
/// is only in the internal path (PendingResponder vs rekey slot).
pub(crate) fn run_handshake(
    init: &mut Side,
    resp: &mut Side,
    link_id: [u8; 16],
    link_key: [u8; 64],
) {
    let racts = run_handshake_to_welcome(init, resp, link_id, link_key).expect("resp welcome");
    assert!(matches!(
        racts[0],
        RatchetAction::Established {
            role: LinkRole::Responder,
            ..
        }
    ));
}

/// TASK-789: a registry whose session with a fresh peer is Established on
/// `link_id`, and that peer's address — for node tests that need a session
/// bound to a Link.
pub(crate) fn registry_established_on(
    link_id: [u8; LINK_ID_LEN],
) -> (RatchetRegistry, [u8; ADDRESS_LEN]) {
    let (mut init, mut resp) = (side(), side());
    run_handshake(&mut init, &mut resp, link_id, [0x42; 64]);
    (init.reg, resp.dest)
}

/// [`run_handshake`] up to the responder's WELCOME, whose result is
/// returned instead of asserted (TASK-261: it can fail on a locked store).
fn run_handshake_to_welcome(
    init: &mut Side,
    resp: &mut Side,
    link_id: [u8; 16],
    link_key: [u8; 64],
) -> Result<Vec<RatchetAction>, RatchetSessionError> {
    init.reg
        .start_initiator(resp.dest, &init.pid)
        .expect("start");
    let acts = init
        .reg
        .on_link_established_as_initiator(resp.dest, link_id)
        .expect("lp");
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        panic!()
    };
    let wire = wrap_for_ratchet(
        bundle,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let racts = resp
        .reg
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(init.dest),
            &resp.pid,
            lookup_for(init),
            &mut resp.store,
        )
        .expect("resp bundle");
    let RatchetAction::SendOnLink {
        plain: response, ..
    } = &racts[0]
    else {
        panic!()
    };
    let wire = wrap_for_ratchet(
        response,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let iacts = init
        .reg
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire,
            Some(resp.dest),
            &init.pid,
            lookup_for(resp),
            &mut init.store,
        )
        .expect("init response");
    let RatchetAction::SendOnLink { plain: welcome, .. } = &iacts[0] else {
        panic!()
    };
    assert!(matches!(
        iacts[1],
        RatchetAction::Established {
            role: LinkRole::Initiator,
            ..
        }
    ));
    let wire = wrap_for_ratchet(
        welcome,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    resp.reg.on_link_message(
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        &wire,
        Some(init.dest),
        &resp.pid,
        lookup_for(init),
        &mut resp.store,
    )
}

/// App message sender→receiver: encrypt → wire → decrypt, byte-assert.
pub(crate) fn exchange(
    sender: &mut Side,
    receiver: &mut Side,
    link_id: [u8; 16],
    link_key: [u8; 64],
    sender_dir: u8,
    msg: &[u8],
) {
    let RatchetAction::SendOnLink {
        plain: ct,
        link_id: lid,
        ..
    } = sender
        .reg
        .encrypt_app(&receiver.dest, msg, &mut sender.store)
        .expect("encrypt")
    else {
        panic!()
    };
    assert_eq!(lid, link_id, "encrypt must go over the expected link");
    let wire = wrap_for_ratchet(&ct, &link_id, sender_dir, F_MLS_APP_MESSAGE, &link_key);
    let acts = receiver
        .reg
        .on_link_message(
            link_id,
            link_key,
            sender_dir,
            &wire,
            Some(sender.dest),
            &receiver.pid,
            lookup_for(sender),
            &mut receiver.store,
        )
        .expect("decrypt");
    let RatchetAction::DecryptedApp {
        plaintext,
        dest_hash,
    } = &acts[0]
    else {
        panic!()
    };
    assert_eq!(*dest_hash, sender.dest);
    assert_eq!(plaintext, msg);
}

/// Opens a rekey slot on `a`: a "reinstalled" B (fresh registry,
/// same identity) sends BUNDLE_REQUEST on (link2, key2); the rotate does NOT
/// complete.
fn open_rekey_slot(a: &mut Side, b: &Side, link2: [u8; LINK_ID_LEN], key2: [u8; 64]) {
    let mut b2 = RatchetRegistry::new(b.dest);
    b2.start_initiator(a.dest, &b.pid).unwrap();
    let acts = b2.on_link_established_as_initiator(a.dest, link2).unwrap();
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        panic!()
    };
    let wire = wrap_for_ratchet(
        bundle,
        &link2,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &key2,
    );
    let racts = a
        .reg
        .on_link_message(
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(b.dest),
            &a.pid,
            lookup_for(b),
            &mut a.store,
        )
        .expect("bundle → rekey slot");
    assert!(
        matches!(racts[0], RatchetAction::SendOnLink { .. }),
        "expected RESPONSE_AND_KP"
    );
}

/// `PKT-F12`, a measurement instead of a derivation. The secure packet overhead is fixed:
/// even an empty body gives 206 B. `SECURE-BODY-GATE-PAST-RELAY-MTU`: the gate
/// `sender::SECURE_BODY_LXMF_MAX` is derived from this overhead, and a body at the gate
/// makes a packet of exactly `ORIGINATOR_WIRE_MAX`; one byte more would not cross a relay.
///
/// The test does not "check a formula", it pins the number: while it is here, the claim
/// "there is no MTU guard because the stack does not fit in the MTU" is checkable, not
/// an excuse. If the MLS version or the Link suite shifts, the test fails
/// and forces the derivation to be recomputed, not inherited.
#[test]
fn secure_path_overhead_is_measured() {
    use min_packet::mtu;

    let mut a = side();
    let mut b = side();
    let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
    run_handshake(&mut a, &mut b, link1, key1);

    let mut overheads = Vec::new();
    for body in [0usize, 1, 100, crate::sender::SECURE_BODY_LXMF_MAX] {
        let msg = vec![0x5Au8; body];
        let RatchetAction::SendOnLink { plain: ct, .. } = a
            .reg
            .encrypt_app(&b.dest, &msg, &mut a.store)
            .expect("encrypt")
        else {
            panic!()
        };
        let wire = crate::sender::build_ratchet_datapacket(
            &ct,
            &link1,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &key1,
        );
        overheads.push(wire.len() - body);
    }
    // The overhead does not depend on the body size (±1 B — the length varint in MLS).
    let min_ovh = *overheads.iter().min().unwrap();
    let max_ovh = *overheads.iter().max().unwrap();
    assert_eq!((min_ovh, max_ovh), (206, 207), "secure-path overhead");

    // What it adds up from — we do not guess, we break it down.
    let non_mls = mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD;
    assert_eq!((min_ovh - non_mls, max_ovh - non_mls), (145, 146), "MLS");
    // `PKT-F21`: the constant by which a retry tells "the frame could still have gone
    // as one packet" from "this frame was carried as a Resource" — the UPPER bound
    // of the same measurement, not a separate number.
    assert_eq!(max_ovh - non_mls, MLS_APP_OVERHEAD_MAX);

    // Verdict: the gate is the packet budget. 292 B of body with a 127-byte empty
    // LXMF — is ≈165 bytes of user text (268 and ≈141 while the relay reserve
    // stood, before TASK-636); a longer body goes as a Resource.
    let gate = crate::sender::SECURE_BODY_LXMF_MAX;
    assert_eq!(gate, 292);
    assert_eq!(gate + max_ovh, mtu::ORIGINATOR_WIRE_MAX);
    let RatchetAction::SendOnLink { plain: ct, .. } = a
        .reg
        .encrypt_app(&b.dest, &vec![0x5Au8; gate], &mut a.store)
        .expect("encrypt")
    else {
        panic!()
    };
    let at_gate = crate::sender::build_ratchet_datapacket(
        &ct,
        &link1,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_APP_MESSAGE,
        &key1,
    );
    assert!(mtu::ensure_relayable(&at_gate).is_ok(), "{}", at_gate.len());
}

/// Rotate happy path: B loses its state (reinstall, same identity) and
/// re-initiates; A (Established) opens a rekey slot, the rotate
/// completes — both sides on the new session, A's version chain
/// continued (not reset).
#[test]
fn rebundle_while_established_rotates_session() {
    let mut a = side();
    let mut b = side();
    let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
    run_handshake(&mut a, &mut b, link1, key1);
    exchange(
        &mut a,
        &mut b,
        link1,
        key1,
        min_crypto::LINK_DIR_INITIATOR,
        b"old-session",
    );
    let ver_before = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;

    // B "reinstalled": same identity, fresh registry + store.
    b.reg = RatchetRegistry::new(b.dest);
    b.store = min_store::Store::open_in_memory().unwrap();

    let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
    run_handshake(&mut b, &mut a, link2, key2);
    assert!(a.reg.is_established(&b.dest));
    assert!(b.reg.is_established(&a.dest));

    // The new session works both ways (B = Initiator on link2).
    exchange(
        &mut b,
        &mut a,
        link2,
        key2,
        min_crypto::LINK_DIR_INITIATOR,
        b"fresh-b-to-a",
    );
    exchange(
        &mut a,
        &mut b,
        link2,
        key2,
        min_crypto::LINK_DIR_RESPONDER,
        b"fresh-a-to-b",
    );

    let ver_after = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;
    assert!(
        ver_after > ver_before,
        "CAS chain continued: {ver_after} > {ver_before}"
    );
}

/// Anti-DoS: the rekey slot is open (bundle accepted), the rotate is NOT complete —
/// the old session keeps working both ways.
#[test]
fn pending_rekey_does_not_disturb_established_session() {
    let mut a = side();
    let mut b = side();
    let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
    run_handshake(&mut a, &mut b, link1, key1);
    open_rekey_slot(&mut a, &b, [0x02u8; 16], [0x22u8; 64]);

    assert!(a.reg.is_established(&b.dest), "session alive on rekey");
    exchange(
        &mut a,
        &mut b,
        link1,
        key1,
        min_crypto::LINK_DIR_INITIATOR,
        b"still-alive",
    );
    exchange(
        &mut b,
        &mut a,
        link1,
        key1,
        min_crypto::LINK_DIR_RESPONDER,
        b"reverse-ok",
    );
}

/// MITM reject on rotate: an attacker with a FOREIGN identity claims b.dest and
/// drives the handshake to WELCOME → identity binding cuts it, `Err`
/// (NOT a Failed event), the rekey slot is dropped, the old session untouched.
#[test]
fn rekey_identity_binding_mismatch_keeps_old_session() {
    let mut a = side();
    let mut b = side();
    let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
    run_handshake(&mut a, &mut b, link1, key1);

    let attacker_pid = PrivateIdentity::generate();
    let mut attacker_hs =
        HandshakeInitiator::new(Identity::from_min_identity(&attacker_pid).unwrap(), b.dest);
    let bundle = attacker_hs.start().unwrap();
    let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
    let wire = wrap_for_ratchet(
        &bundle,
        &link2,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &key2,
    );
    let racts = a
        .reg
        .on_link_message(
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(b.dest),
            &a.pid,
            lookup_for(&b),
            &mut a.store,
        )
        .expect("bundle opens the rekey slot");
    let RatchetAction::SendOnLink {
        plain: response, ..
    } = &racts[0]
    else {
        panic!()
    };
    let welcome = attacker_hs.on_response(response, &key2).unwrap();
    let wire = wrap_for_ratchet(
        &welcome,
        &link2,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &key2,
    );
    let err = a
        .reg
        .on_link_message(
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(b.dest),
            &a.pid,
            lookup_for(&b),
            &mut a.store,
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("identity-binding"),
        "expected MITM-reject, got: {err}"
    );
    assert!(
        a.reg.dest_for_link(&link2).is_none(),
        "rekey mapping removed"
    );
    assert!(a.reg.is_established(&b.dest), "the old session untouched");
    exchange(
        &mut a,
        &mut b,
        link1,
        key1,
        min_crypto::LINK_DIR_INITIATOR,
        b"survived-mitm",
    );
}

/// A stale rekey slot is gc-cleaned SILENTLY: it does not get into the returned
/// Vec (no false Failed), the session stays working.
#[test]
fn gc_clears_expired_rekey_silently() {
    let mut a = side();
    let mut b = side();
    let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
    run_handshake(&mut a, &mut b, link1, key1);
    let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
    open_rekey_slot(&mut a, &b, link2, key2);

    let Some(Entry::Established { rekey, .. }) = a.reg.entries.get_mut(&b.dest) else {
        panic!("expected Established with rekey")
    };
    rekey.as_mut().expect("slot").started_at = Instant::now() - Duration::from_secs(120);

    let expired = a.reg.gc_expired(Instant::now());
    assert!(
        expired.is_empty(),
        "silent clear, without Failed: {expired:?}"
    );
    assert!(matches!(
        a.reg.entries.get(&b.dest),
        Some(Entry::Established { rekey: None, .. })
    ));
    assert!(a.reg.dest_for_link(&link2).is_none(), "mapping cleaned up");
    exchange(
        &mut a,
        &mut b,
        link1,
        key1,
        min_crypto::LINK_DIR_INITIATOR,
        b"after-gc",
    );
}

/// The death of a rekey Link cleans ONLY the slot (silently, `None`); the death
/// of the Established Link takes the entry down together with the unfinished rekey and its
/// mapping.
#[test]
fn on_link_closed_rekey_aware() {
    // 1) the rekey link dies → slot dropped, session alive.
    let mut a = side();
    let mut b = side();
    let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
    run_handshake(&mut a, &mut b, link1, key1);
    let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
    open_rekey_slot(&mut a, &b, link2, key2);

    assert_eq!(a.reg.on_link_closed(&link2), None);
    assert!(a.reg.dest_for_link(&link2).is_none());
    assert!(matches!(
        a.reg.entries.get(&b.dest),
        Some(Entry::Established { rekey: None, .. })
    ));
    exchange(
        &mut a,
        &mut b,
        link1,
        key1,
        min_crypto::LINK_DIR_INITIATOR,
        b"rekey-link-died",
    );

    // 2) the established link dies with a pending rekey → detach, both
    // mappings cleaned up.
    open_rekey_slot(&mut a, &b, link2, key2);
    assert_eq!(
        a.reg.on_link_closed(&link1),
        Some(LinkClosedOutcome::EstablishedDetached { dest_hash: b.dest })
    );
    assert!(!a.reg.is_established(&b.dest));
    assert!(a.reg.dest_for_link(&link1).is_none());
    assert!(
        a.reg.dest_for_link(&link2).is_none(),
        "rekey mapping cleaned up together with the entry"
    );
}

/// The vanilla responder path with an ALREADY existing store row (our restart
/// before restore + peer reinstall): persist continues the version chain
/// instead of RollbackDetected(expected=0 vs stored=N).
#[test]
fn responder_with_preexisting_row_continues_version_chain() {
    let mut a = side();
    let mut b = side();
    let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
    run_handshake(&mut a, &mut b, link1, key1);
    let ver_before = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;

    // A restarts (registry empty, store has the row); B is reinstalled.
    a.reg = RatchetRegistry::new(a.dest);
    b.reg = RatchetRegistry::new(b.dest);
    b.store = min_store::Store::open_in_memory().unwrap();

    let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
    // Before the fix: A failed with RollbackDetected on persisting WELCOME-Established.
    run_handshake(&mut b, &mut a, link2, key2);
    assert!(a.reg.is_established(&b.dest));
    assert!(b.reg.is_established(&a.dest));
    let ver_after = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;
    assert!(ver_after > ver_before);
    exchange(
        &mut b,
        &mut a,
        link2,
        key2,
        min_crypto::LINK_DIR_INITIATOR,
        b"post-restart-rotate",
    );
}

/// A parseable MLS ciphertext from a FOREIGN group — exactly the shape in which
/// the divergence arrives: the peer rebuilt the session from scratch and writes from it, and
/// does not send a BUNDLE_REQUEST, because it considers itself healthy.
fn ciphertext_from_a_foreign_session() -> Vec<u8> {
    let (mut ghost, mut phantom) = (side(), side());
    let (lid, key) = ([0x77u8; 16], [0x88u8; 64]);
    run_handshake(&mut ghost, &mut phantom, lid, key);
    let RatchetAction::SendOnLink { plain: ct, .. } = ghost
        .reg
        .encrypt_app(&phantom.dest, b"from another session", &mut ghost.store)
        .expect("encrypt")
    else {
        panic!("encrypt_app must return SendOnLink")
    };
    ct
}

/// Feed `ct` to Bob as if it had arrived over Alice's link.
fn feed_as_if_from(
    bob: &mut Side,
    alice: &Side,
    link_id: [u8; 16],
    link_key: [u8; 64],
    ct: &[u8],
) -> Result<Vec<RatchetAction>, RatchetSessionError> {
    let wire = wrap_for_ratchet(
        ct,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_APP_MESSAGE,
        &link_key,
    );
    bob.reg.on_link_message(
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        &wire,
        Some(alice.dest),
        &bob.pid,
        lookup_for(alice),
        &mut bob.store,
    )
}

/// `A-S1-DRIFT-AUTHENTICATED-PATH`: a divergence on an established session
/// stopped being silent.
///
/// Before this fix NOBODY emitted `SessionDesyncDetected`: the signal from
/// restore-LR was removed deliberately (nothing to bind it to the peer's identity), and
/// no replacement appeared. The user saw exactly one thing — messages from
/// the counterpart stopped arriving, without a single word why.
#[test]
fn three_undecryptable_messages_report_desync_with_both_epochs() {
    let (mut alice, mut bob) = (side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, lid, key);
    let ct = ciphertext_from_a_foreign_session();

    // The first two misses are not yet a diagnosis: a single one can be normal.
    for i in 0..(DESYNC_DECRYPT_FAILURES - 1) {
        let r = feed_as_if_from(&mut bob, &alice, lid, key, &ct);
        assert!(r.is_err(), "miss #{i} must not emit anything");
    }

    let acts = feed_as_if_from(&mut bob, &alice, lid, key, &ct)
        .expect("at the threshold a miss stops being an error and becomes a diagnosis");
    match &acts[..] {
        [RatchetAction::DesyncDetected {
            dest_hash,
            peer_credential_pk,
            own_epoch,
            peer_epoch,
        }] => {
            assert_eq!(
                *dest_hash, alice.dest,
                "the divergence is with this very peer"
            );
            assert!(
                !peer_credential_pk.is_empty(),
                "the UI addresses the reset by credential — an empty one is useless"
            );
            // Both sides right after the handshake sit on epoch 1 (MLS
            // after add_member), so here it is exactly 1/1: the divergence
            // here is not by epoch but by state within one epoch — and
            // the event must be able to say this, not just "bad".
            assert_eq!(*own_epoch, 1, "our epoch");
            assert_eq!(*peer_epoch, 1, "the sender's epoch from the public header");
        }
        other => panic!("expected exactly DesyncDetected, got {other:?}"),
    }
}

/// Control arm: a success zeroes the suspicion. Otherwise the counter would accumulate
/// rare misses for months and one day raise a dialog on a healthy session.
#[test]
fn a_single_success_clears_the_suspicion() {
    let (mut alice, mut bob) = (side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, lid, key);
    let ct = ciphertext_from_a_foreign_session();

    for _ in 0..(DESYNC_DECRYPT_FAILURES - 1) {
        assert!(feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err());
    }
    exchange(
        &mut alice,
        &mut bob,
        lid,
        key,
        min_crypto::LINK_DIR_INITIATOR,
        b"alice is right here and audible",
    );
    for _ in 0..(DESYNC_DECRYPT_FAILURES - 1) {
        assert!(feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err());
    }
    // Total misses are already above the threshold — but never in a row.
}

/// `RELIABLE-LANE-REMOTE-SITES-REST`: one desync is one event however
/// many undecryptable messages follow it. The event rides the reliable
/// lane, so a peer sending a stream of them would otherwise raise one
/// per [`DESYNC_DECRYPT_FAILURES`] frames.
#[test]
fn a_stream_of_undecryptable_messages_reports_desync_once() {
    let (mut alice, mut bob) = (side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, lid, key);
    let ct = ciphertext_from_a_foreign_session();
    let frames = DESYNC_DECRYPT_FAILURES * 10;
    let reported = (0..frames)
        .filter_map(|_| feed_as_if_from(&mut bob, &alice, lid, key, &ct).ok())
        .filter(|acts| {
            acts.iter()
                .any(|a| matches!(a, RatchetAction::DesyncDetected { .. }))
        })
        .count();
    assert_eq!(reported, 1, "{frames} undecryptable frames");
}

/// Junk on the link is not a divergence. Only PARSEABLE
/// MLS messages are counted, otherwise a broken frame would raise a dialog about
/// resetting the session.
#[test]
fn garbage_never_counts_as_drift() {
    let (mut alice, mut bob) = (side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, lid, key);
    for _ in 0..(DESYNC_DECRYPT_FAILURES * 3) {
        assert!(feed_as_if_from(&mut bob, &alice, lid, key, &[0xABu8; 64]).is_err());
    }
    // A live session must keep working after the junk.
    exchange(
        &mut alice,
        &mut bob,
        lid,
        key,
        min_crypto::LINK_DIR_INITIATOR,
        b"session still intact",
    );
}

/// `RATCHET-LINK-BINDS-TO-CLAIMED-DEST`: the counterpart's address travels in
/// BUNDLE_REQUEST in plain text and is signed by nothing, so a third
/// node that raised ITS OWN classic Link (in Reticulum it is not
/// authenticated) can call itself Alice. The contested part was not this
/// half, but the end-to-end one: does a spoof establish the binding so that frames
/// of the stranger are parsed as Alice's frames.
///
/// Red arm on the tree BEFORE the fix: a third `feed` over Mallory's link
/// returned `Ok([DesyncDetected { dest_hash: alice.dest, .. }])` —
/// a false MITM alarm about an **innocent** counterpart, exactly the one that
/// pushes the user to tear down a working session.
#[test]
fn a_spoofed_bundle_request_does_not_let_a_stranger_speak_as_alice() {
    let (mut alice, mut bob) = (side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, lid, key);

    // Mallory: her own Link, her own honest PQXDH bundle — and Alice's address in
    // the frame body.
    let mut mallory = side();
    let (mlid, mkey) = ([0x99u8; 16], [0xAAu8; 64]);
    mallory
        .reg
        .start_initiator(bob.dest, &mallory.pid)
        .expect("start");
    let acts = mallory
        .reg
        .on_link_established_as_initiator(bob.dest, mlid)
        .expect("lp");
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        panic!("expected BUNDLE_REQUEST")
    };
    let mut spoofed = bundle.clone();
    spoofed[1..1 + INITIATOR_DEST_HASH_LEN].copy_from_slice(&alice.dest);
    let wire = wrap_for_ratchet(
        &spoofed,
        &mlid,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &mkey,
    );
    // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: Mallory's Link proved Mallory,
    // so a bundle naming Alice is refused before any slot is touched.
    let refused = bob.reg.on_link_message(
        mlid,
        mkey,
        min_crypto::LINK_DIR_INITIATOR,
        &wire,
        Some(mallory.dest),
        &bob.pid,
        lookup_for(&alice),
        &mut bob.store,
    );
    assert!(refused.is_err(), "bundle naming Alice over Mallory's Link");

    // Verdict: frames over Mallory's link do not get into Alice's session,
    // however many there are — the DESYNC_DECRYPT_FAILURES threshold is crossed
    // twice.
    let ct = ciphertext_from_a_foreign_session();
    for i in 0..(DESYNC_DECRYPT_FAILURES * 2) {
        let r = feed_as_if_from(&mut bob, &alice, mlid, mkey, &ct);
        assert!(
            r.is_err(),
            "frame #{i} from a foreign link was parsed as Alice's frame: {:?}",
            r.ok()
        );
    }

    // Control half: the real session was not harmed by the fix.
    exchange(
        &mut alice,
        &mut bob,
        lid,
        key,
        min_crypto::LINK_DIR_INITIATOR,
        b"alice is still audible",
    );
}

/// `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: a Link peer naming Alice in its
/// BUNDLE_REQUEST used to replace the PendingResponder of Alice's own
/// handshake, and Alice's WELCOME then failed on Bob. The Link's proven
/// peer is Mallory, so the claim is refused and Alice's handshake ends.
#[test]
fn a_link_peer_cannot_replace_anothers_pending_handshake() {
    let (mut alice, mut bob, mut mallory) = (side(), side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    let (mlid, mkey) = ([0x99u8; 16], [0xAAu8; 64]);
    let bundle_of = |s: &mut Side, link: [u8; 16], to: [u8; ADDRESS_LEN]| {
        s.reg.start_initiator(to, &s.pid).expect("start");
        let acts = s
            .reg
            .on_link_established_as_initiator(to, link)
            .expect("lp");
        let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
            panic!("expected BUNDLE_REQUEST")
        };
        plain.clone()
    };
    let hs = |plain: &[u8], link: &[u8; 16], dir: u8, k: &[u8; 64]| {
        wrap_for_ratchet(plain, link, dir, F_MLS_HANDSHAKE, k)
    };

    let bundle = bundle_of(&mut alice, lid, bob.dest);
    let racts = bob
        .reg
        .on_link_message(
            lid,
            key,
            min_crypto::LINK_DIR_INITIATOR,
            &hs(&bundle, &lid, min_crypto::LINK_DIR_INITIATOR, &key),
            Some(alice.dest),
            &bob.pid,
            lookup_for(&alice),
            &mut bob.store,
        )
        .expect("bob takes Alice's bundle");
    let RatchetAction::SendOnLink {
        plain: response, ..
    } = &racts[0]
    else {
        panic!("expected RESPONSE")
    };

    // Mallory, on her own Link, names Alice while Alice's handshake is
    // still pending on Bob.
    let mut spoofed = bundle_of(&mut mallory, mlid, bob.dest);
    spoofed[1..1 + INITIATOR_DEST_HASH_LEN].copy_from_slice(&alice.dest);
    let _ = bob.reg.on_link_message(
        mlid,
        mkey,
        min_crypto::LINK_DIR_INITIATOR,
        &hs(&spoofed, &mlid, min_crypto::LINK_DIR_INITIATOR, &mkey),
        Some(mallory.dest),
        &bob.pid,
        lookup_for(&alice),
        &mut bob.store,
    );

    let iacts = alice
        .reg
        .on_link_message(
            lid,
            key,
            min_crypto::LINK_DIR_RESPONDER,
            &hs(response, &lid, min_crypto::LINK_DIR_RESPONDER, &key),
            Some(bob.dest),
            &alice.pid,
            lookup_for(&bob),
            &mut alice.store,
        )
        .expect("alice takes the response");
    let RatchetAction::SendOnLink { plain: welcome, .. } = &iacts[0] else {
        panic!("expected WELCOME")
    };
    let wacts = bob
        .reg
        .on_link_message(
            lid,
            key,
            min_crypto::LINK_DIR_INITIATOR,
            &hs(welcome, &lid, min_crypto::LINK_DIR_INITIATOR, &key),
            Some(alice.dest),
            &bob.pid,
            lookup_for(&alice),
            &mut bob.store,
        )
        .expect("Alice's WELCOME lands on her own pending handshake");
    assert!(matches!(
        wacts[0],
        RatchetAction::Established {
            role: LinkRole::Responder,
            ..
        }
    ));
}

/// One app message sender→receiver; the receiver's result is returned
/// as is (TASK-261: it can fail on a locked store).
fn try_exchange(
    sender: &mut Side,
    receiver: &mut Side,
    link_id: [u8; 16],
    link_key: [u8; 64],
    msg: &[u8],
) -> Result<Vec<RatchetAction>, RatchetSessionError> {
    let RatchetAction::SendOnLink { plain: ct, .. } = sender
        .reg
        .encrypt_app(&receiver.dest, msg, &mut sender.store)
        .expect("encrypt")
    else {
        panic!()
    };
    let dir = min_crypto::LINK_DIR_INITIATOR;
    let wire = wrap_for_ratchet(&ct, &link_id, dir, F_MLS_APP_MESSAGE, &link_key);
    receiver.reg.on_link_message(
        link_id,
        link_key,
        dir,
        &wire,
        Some(sender.dest),
        &receiver.pid,
        lookup_for(sender),
        &mut receiver.store,
    )
}

fn opened(acts: &Result<Vec<RatchetAction>, RatchetSessionError>, msg: &[u8]) -> bool {
    matches!(acts.as_deref(), Ok([RatchetAction::DecryptedApp { plaintext, .. }]) if plaintext == msg)
}

/// TASK-177: `sender`'s MLS ciphertext of `msg` to `receiver`.
fn app_ct(sender: &mut Side, receiver: &Side, msg: &[u8]) -> Vec<u8> {
    let RatchetAction::SendOnLink { plain, .. } = sender
        .reg
        .encrypt_app(&receiver.dest, msg, &mut sender.store)
        .expect("encrypt")
    else {
        panic!("encrypt_app gives SendOnLink")
    };
    plain
}

/// TASK-177: `side`'s session with `peer`, as the disk would hold it.
fn session_snapshot(side: &Side, peer: &[u8; ADDRESS_LEN]) -> Vec<u8> {
    let Some(Entry::Established { session, .. }) = side.reg.entries.get(peer) else {
        panic!("established")
    };
    session.snapshot().expect("snapshot")
}

/// TASK-177: put `side`'s session with `peer` back to `snapshot`, as a
/// restored old copy of the store would.
fn roll_back(side: &mut Side, peer: &[u8; ADDRESS_LEN], snapshot: &[u8]) {
    let Some(Entry::Established { session, .. }) = side.reg.entries.get_mut(peer) else {
        panic!("established")
    };
    *session = Session::from_snapshot(snapshot).expect("from snapshot");
}

/// TASK-177: a copy of a message Bob opened (a retransmit after a lost
/// ACK) is refused as before, and the session stays.
#[test]
fn a_copy_of_an_opened_message_is_no_rollback() {
    let (mut alice, mut bob) = (side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, lid, key);
    let ct = app_ct(&mut alice, &bob, b"once");
    assert!(opened(
        &feed_as_if_from(&mut bob, &alice, lid, key, &ct),
        b"once"
    ));
    for _ in 0..DESYNC_DECRYPT_FAILURES {
        assert!(
            feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err(),
            "a copy is refused and reports nothing"
        );
    }
    assert!(bob.reg.is_established(&alice.dest));
}

/// TASK-314: a message whose session state the store refused is a
/// store error, apart from a message that does not open: the node
/// withholds the Resource proof on it, so the sender retries.
#[test]
fn a_refused_state_save_is_a_store_error() {
    let (mut alice, mut bob) = (side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, lid, key);
    let (refusing, path) = crate::handlers::read_only_store("task314-session");
    bob.store = refusing;
    let ct = app_ct(&mut alice, &bob, b"unsaved");

    let got = feed_as_if_from(&mut bob, &alice, lid, key, &ct);
    let _ = std::fs::remove_file(&path);
    assert!(
        matches!(got, Err(RatchetSessionError::Store(_))),
        "a refused save is a store error: {got:?}"
    );
}

/// TASK-177: Alice's session is rolled back two messages; her next one
/// reuses a spent message key. Bob drops the session at once rather
/// than after `DESYNC_DECRYPT_FAILURES`, and his new handshake rotates
/// Alice onto fresh keys both ways.
#[test]
fn a_rolled_back_peer_is_dropped_and_a_new_session_heals() {
    let (mut alice, mut bob) = (side(), side());
    let (link1, key1) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, link1, key1);
    let before = session_snapshot(&alice, &bob.dest);
    for msg in [&b"one"[..], b"two"] {
        let ct = app_ct(&mut alice, &bob, msg);
        assert!(opened(
            &feed_as_if_from(&mut bob, &alice, link1, key1, &ct),
            msg
        ));
    }
    roll_back(&mut alice, &bob.dest, &before);
    let ct = app_ct(&mut alice, &bob, b"after the rollback");
    let acts = feed_as_if_from(&mut bob, &alice, link1, key1, &ct);
    assert!(
        matches!(acts.as_deref(), Ok([RatchetAction::StaleSender { dest_hash }]) if *dest_hash == alice.dest),
        "a new message under a spent generation is a stale sender: {acts:?}"
    );
    assert!(!bob.reg.is_established(&alice.dest), "dropped at once");

    let (link2, key2) = ([0x33u8; 16], [0x44u8; 64]);
    run_handshake(&mut bob, &mut alice, link2, key2);
    exchange(
        &mut bob,
        &mut alice,
        link2,
        key2,
        min_crypto::LINK_DIR_INITIATOR,
        b"fresh from bob",
    );
    exchange(
        &mut alice,
        &mut bob,
        link2,
        key2,
        min_crypto::LINK_DIR_RESPONDER,
        b"fresh from alice",
    );
}

/// TASK-261, the field run of TASK-246: Bob's app restarted, so his
/// store holds the row of an earlier session with Alice (version 1)
/// and his registry is empty. Alice handshakes again while Bob's store
/// is locked, then sends one message while locked and one after the
/// unlock. Every step must succeed, and the state Bob reached while
/// locked must reach the disk.
#[test]
fn handshake_while_locked_survives_unlock() {
    const DEK: [u8; 32] = [0x61; 32];
    let mut alice = side();
    let mut bob = side();
    bob.store.unlock(DEK);
    let (link1, key1) = ([0x11; 16], [0x22; 64]);
    run_handshake(&mut alice, &mut bob, link1, key1);
    exchange(
        &mut alice,
        &mut bob,
        link1,
        key1,
        min_crypto::LINK_DIR_INITIATOR,
        b"before",
    );
    let prior = bob.store.mls_state_load(&alice.dest).unwrap().unwrap();

    // Both apps restart: registries are empty, Bob's row stays.
    alice.reg = RatchetRegistry::new(alice.dest);
    bob.reg = RatchetRegistry::new(bob.dest);
    bob.store.lock();

    let (link2, key2) = ([0x33; 16], [0x44; 64]);
    let welcome = run_handshake_to_welcome(&mut alice, &mut bob, link2, key2);
    let locked = try_exchange(&mut alice, &mut bob, link2, key2, b"locked");
    // Sending keeps save-before-send: no ciphertext leaves while locked.
    assert!(bob
        .reg
        .encrypt_app(&alice.dest, b"x", &mut bob.store)
        .is_err());
    bob.store.unlock(DEK);
    let saved = bob.reg.persist_unsaved(&mut bob.store);
    let row = bob.store.mls_state_load(&alice.dest).unwrap().unwrap();
    let after = try_exchange(&mut alice, &mut bob, link2, key2, b"after");

    let welcome_ok = matches!(
        welcome.as_deref(),
        Ok([RatchetAction::Established {
            role: LinkRole::Responder,
            ..
        }])
    );
    assert!(
        welcome_ok && opened(&locked, b"locked") && opened(&after, b"after"),
        "welcome {welcome:?}\nlocked {locked:?}\nafter {after:?}"
    );
    assert_eq!(
        saved, 1,
        "the session Bob reached while locked is written at unlock"
    );
    assert!(
        row.version > prior.version,
        "the disk moved past the earlier session"
    );
}

/// TASK-366: the initiator's first app frame overtakes its WELCOME (the
/// WELCOME is a Resource, the frame a single packet). The responder holds it
/// and opens it once the WELCOME lands, instead of refusing it as a frame on
/// a non-Established session.
#[test]
fn an_app_frame_that_overtakes_the_welcome_opens_after_it() {
    let mut a = side();
    let mut b = side();
    let (link_id, link_key) = ([0x36u8; 16], [0x66u8; 64]);
    a.reg.start_initiator(b.dest, &a.pid).expect("start");
    let acts = a
        .reg
        .on_link_established_as_initiator(b.dest, link_id)
        .expect("lp");
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        panic!()
    };
    let deliver = |to: &mut Side, from: &Side, plain: &[u8], dir: u8, flags: u8| {
        let wire = wrap_for_ratchet(plain, &link_id, dir, flags, &link_key);
        to.reg.on_link_message(
            link_id,
            link_key,
            dir,
            &wire,
            Some(from.dest),
            &to.pid,
            lookup_for(from),
            &mut to.store,
        )
    };
    let bacts = deliver(
        &mut b,
        &a,
        bundle,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
    )
    .expect("bundle");
    let RatchetAction::SendOnLink {
        plain: response, ..
    } = &bacts[0]
    else {
        panic!()
    };
    let aacts = deliver(
        &mut a,
        &b,
        response,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
    )
    .expect("response");
    let RatchetAction::SendOnLink { plain: welcome, .. } = &aacts[0] else {
        panic!()
    };
    let RatchetAction::SendOnLink { plain: ct, .. } = a
        .reg
        .encrypt_app(&b.dest, b"first", &mut a.store)
        .expect("encrypt")
    else {
        panic!()
    };

    let early = deliver(
        &mut b,
        &a,
        &ct,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_APP_MESSAGE,
    )
    .expect("the early frame is held, not refused");
    assert!(
        early.is_empty(),
        "nothing opens before the WELCOME: {early:?}"
    );

    let wacts = deliver(
        &mut b,
        &a,
        welcome,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
    )
    .expect("welcome");
    assert!(matches!(
        wacts[0],
        RatchetAction::Established {
            role: LinkRole::Responder,
            ..
        }
    ));
    let opened: Vec<&[u8]> = wacts
        .iter()
        .filter_map(|act| match act {
            RatchetAction::DecryptedApp { plaintext, .. } => Some(plaintext.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(opened, vec![&b"first"[..]], "the held frame opened once");
}

/// TASK-485: the field round 2026-10-27. The phone held an established
/// session with the PC on an old Link; the PC restarted, its restore-LR found
/// no match, so it ran a BUNDLE on a new Link and the phone opened a rekey
/// slot. The PC's first app frame overtook its WELCOME (a Resource) and was
/// refused as a frame on a Link the session is not bound to — the message was
/// lost on every attempt. Returns what the early frame and then the WELCOME
/// produced on the phone, and both sides after it.
fn frame_overtaking_a_rekey_welcome(lock: bool) -> (Acts, Acts, Side, Side) {
    let mut phone = side();
    let mut pc = side();
    phone.store.unlock(REKEY_DEK);
    let (link1, key1) = ([0x48u8; 16], [0x58u8; 64]);
    run_handshake(&mut pc, &mut phone, link1, key1);
    exchange(
        &mut pc,
        &mut phone,
        link1,
        key1,
        min_crypto::LINK_DIR_INITIATOR,
        b"before",
    );

    // The PC restarts: its registry is empty; the phone keeps the session.
    pc.reg = RatchetRegistry::new(pc.dest);
    if lock {
        phone.store.lock();
    }
    let (link2, key2) = (REKEY_LINK, REKEY_KEY);
    let deliver = |to: &mut Side, from: &Side, plain: &[u8], dir: u8, flags: u8| {
        let wire = wrap_for_ratchet(plain, &link2, dir, flags, &key2);
        to.reg.on_link_message(
            link2,
            key2,
            dir,
            &wire,
            Some(from.dest),
            &to.pid,
            lookup_for(from),
            &mut to.store,
        )
    };
    pc.reg.start_initiator(phone.dest, &pc.pid).expect("start");
    let acts = pc
        .reg
        .on_link_established_as_initiator(phone.dest, link2)
        .expect("lp");
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        panic!()
    };
    let racts = deliver(
        &mut phone,
        &pc,
        bundle,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
    )
    .expect("bundle → rekey slot");
    let RatchetAction::SendOnLink {
        plain: response, ..
    } = &racts[0]
    else {
        panic!()
    };
    let iacts = deliver(
        &mut pc,
        &phone,
        response,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
    )
    .expect("response");
    let RatchetAction::SendOnLink { plain: welcome, .. } = &iacts[0] else {
        panic!()
    };
    let RatchetAction::SendOnLink { plain: ct, .. } = pc
        .reg
        .encrypt_app(&phone.dest, b"first", &mut pc.store)
        .expect("encrypt")
    else {
        panic!()
    };

    let early = deliver(
        &mut phone,
        &pc,
        &ct,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_APP_MESSAGE,
    );
    let wacts = deliver(
        &mut phone,
        &pc,
        welcome,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
    );
    (early, wacts, phone, pc)
}

type Acts = Result<Vec<RatchetAction>, RatchetSessionError>;

const REKEY_DEK: [u8; 32] = [0x85; 32];
const REKEY_LINK: [u8; 16] = [0x49; 16];
const REKEY_KEY: [u8; 64] = [0x59; 64];

fn assert_held_then_opened(early: Acts, wacts: Acts) {
    let early = early.expect("the early frame is held, not refused");
    assert!(
        early.is_empty(),
        "nothing opens before the WELCOME: {early:?}"
    );
    let wacts = wacts.expect("welcome");
    let opened: Vec<&[u8]> = wacts
        .iter()
        .filter_map(|act| match act {
            RatchetAction::DecryptedApp { plaintext, .. } => Some(plaintext.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(
        opened,
        vec![&b"first"[..]],
        "the held frame opened once: {wacts:?}"
    );
}

#[test]
fn an_app_frame_that_overtakes_a_rekey_welcome_opens_after_it() {
    let (early, wacts, ..) = frame_overtaking_a_rekey_welcome(false);
    assert_held_then_opened(early, wacts);
}

#[test]
fn an_app_frame_that_overtakes_a_rekey_welcome_opens_while_locked() {
    let (early, wacts, mut phone, mut pc) = frame_overtaking_a_rekey_welcome(true);
    assert_held_then_opened(early, wacts);
    // The rotated session reaches the disk at unlock and goes on working.
    phone.store.unlock(REKEY_DEK);
    assert_eq!(phone.reg.persist_unsaved(&mut phone.store), 1);
    let after = try_exchange(&mut pc, &mut phone, REKEY_LINK, REKEY_KEY, b"after");
    assert!(opened(&after, b"after"), "after the unlock: {after:?}");
}

/// Feeds `b`'s delivery-ACK frame of `hashes` to `a` over (`link_id`, `link_key`).
fn deliver_acks(
    a: &mut Side,
    b: &Side,
    link_id: [u8; 16],
    link_key: [u8; 64],
    hashes: &[[u8; DELIVERY_ACK_LEN]],
) -> Result<Vec<RatchetAction>, RatchetSessionError> {
    let wire = wrap_for_ratchet(
        &encode_delivery_acks(hashes),
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_DELIVERY_ACK,
        &link_key,
    );
    a.reg.on_link_message(
        link_id,
        link_key,
        min_crypto::LINK_DIR_RESPONDER,
        &wire,
        Some(b.dest),
        &a.pid,
        lookup_for(b),
        &mut a.store,
    )
}

/// TASK-352: a delivery ACK is accepted only on the Link the peer's
/// established session is bound to, and its peer comes from that session.
/// A Link that `link_to_dest` knows from a handshake still pending — open to
/// anyone with an honest bundle — does not carry ACKs.
#[test]
fn delivery_acks_ride_the_established_link_only() {
    let (mut alice, mut bob) = (side(), side());
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    run_handshake(&mut alice, &mut bob, lid, key);
    let hashes = [[0x01u8; DELIVERY_ACK_LEN], [0x02u8; DELIVERY_ACK_LEN]];

    // Control: on the session's Link the hashes reach the node under Bob.
    let acts = deliver_acks(&mut alice, &bob, lid, key, &hashes).expect("ack");
    let [RatchetAction::DeliveryAcks {
        dest_hash,
        msg_hashes,
    }] = acts.as_slice()
    else {
        panic!("expected DeliveryAcks, got {} actions", acts.len())
    };
    assert_eq!(*dest_hash, bob.dest);
    assert_eq!(msg_hashes.as_slice(), &hashes);

    // Mallory's Link to Alice with an honest bundle: known to `link_to_dest`,
    // no established session on it.
    let mut mallory = side();
    let (mlid, mkey) = ([0x99u8; 16], [0xAAu8; 64]);
    mallory
        .reg
        .start_initiator(alice.dest, &mallory.pid)
        .expect("start");
    let acts = mallory
        .reg
        .on_link_established_as_initiator(alice.dest, mlid)
        .expect("lp");
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        panic!("expected BUNDLE_REQUEST")
    };
    let wire = wrap_for_ratchet(
        bundle,
        &mlid,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &mkey,
    );
    alice
        .reg
        .on_link_message(
            mlid,
            mkey,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(mallory.dest),
            &alice.pid,
            lookup_for(&mallory),
            &mut alice.store,
        )
        .expect("bundle");
    assert!(alice.reg.link_to_dest.contains_key(&mlid));
    let refused = deliver_acks(&mut alice, &mallory, mlid, mkey, &hashes);
    assert!(refused.is_err(), "ACK on a Link without its session");

    // A Link nobody set up.
    let stray = deliver_acks(&mut alice, &bob, [0x33u8; 16], key, &hashes);
    assert!(stray.is_err(), "ACK on an unknown Link");
}

/// TASK-352: a payload is one to [`DELIVERY_ACKS_PER_FRAME_MAX`] whole hashes.
#[test]
fn delivery_ack_payload_is_whole_hashes_within_the_cap() {
    let hash = [0x5Au8; DELIVERY_ACK_LEN];
    for good in [1, DELIVERY_ACKS_PER_FRAME_MAX] {
        let payload = encode_delivery_acks(&vec![hash; good]);
        assert_eq!(decode_delivery_acks(&payload).expect("decode").len(), good);
    }
    for bad_len in [
        0,
        DELIVERY_ACK_LEN - 1,
        DELIVERY_ACK_LEN + 1,
        DELIVERY_ACK_LEN * (DELIVERY_ACKS_PER_FRAME_MAX + 1),
    ] {
        assert!(
            decode_delivery_acks(&vec![0u8; bad_len]).is_err(),
            "{bad_len} bytes"
        );
    }
}

/// TASK-352: one ACK is 77 B on the wire, and a full frame is still one
/// relayable packet.
#[test]
fn delivery_ack_frame_at_the_cap_is_relayable() {
    use min_packet::mtu;

    let frame = |n: usize| {
        crate::sender::build_ratchet_datapacket(
            &encode_delivery_acks(&vec![[0x5Au8; DELIVERY_ACK_LEN]; n]),
            &[0x01u8; 16],
            min_crypto::LINK_DIR_RESPONDER,
            F_DELIVERY_ACK,
            &[0x11u8; 64],
        )
    };
    assert_eq!(frame(1).len(), 77);
    let full = frame(DELIVERY_ACKS_PER_FRAME_MAX);
    assert!(mtu::ensure_relayable(&full).is_ok(), "{}", full.len());
}

/// TASK-352: the peer ACKs only what it opened, so a delivery ACK on the
/// session's Link ends the initiator's WELCOME retransmit, as a decrypted
/// app message does (SIM-FIND-6). The control pair gets no ACK and resends.
#[test]
fn a_delivery_ack_ends_the_welcome_retransmit() {
    let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
    // Taken after the handshake: one slower than the base under load left
    // the control's WELCOME not yet due, and the ACK arm green for free.
    let later = || Instant::now() + HS_RETRANSMIT_BASE * 2;

    let (mut alice, mut bob) = (side(), side());
    run_handshake(&mut alice, &mut bob, lid, key);
    assert_eq!(
        alice.reg.tick_retransmits(later()).len(),
        1,
        "control resends"
    );

    let (mut alice, mut bob) = (side(), side());
    run_handshake(&mut alice, &mut bob, lid, key);
    deliver_acks(&mut alice, &bob, lid, key, &[[0x01u8; DELIVERY_ACK_LEN]]).expect("ack");
    assert!(
        alice.reg.tick_retransmits(later()).is_empty(),
        "ACK ends it"
    );
}

/// TASK-371, the mechanism of seed 24: the responder drops its handshake
/// during a cut, the WELCOME lands late, is proved and discarded. The
/// initiator's retransmits end on the proof, and before the fix the mark of
/// an unconfirmed WELCOME went with them: the session looked confirmed
/// while the peer refused every frame of it.
#[test]
fn a_proved_welcome_stays_unconfirmed_until_the_peer_answers() {
    use sha2::Digest as _;
    let mut alice = side();
    let mut bob = side();
    let (link_id, link_key) = ([0x71u8; 16], [0x17u8; 64]);
    alice
        .reg
        .start_initiator(bob.dest, &alice.pid)
        .expect("start");
    let acts = alice
        .reg
        .on_link_established_as_initiator(bob.dest, link_id)
        .expect("lp");
    let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
        panic!()
    };
    let wire = wrap_for_ratchet(
        bundle,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let racts = bob
        .reg
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice.dest),
            &bob.pid,
            lookup_for(&alice),
            &mut bob.store,
        )
        .expect("bundle");
    let RatchetAction::SendOnLink {
        plain: response, ..
    } = &racts[0]
    else {
        panic!()
    };
    let wire = wrap_for_ratchet(
        response,
        &link_id,
        min_crypto::LINK_DIR_RESPONDER,
        F_MLS_HANDSHAKE,
        &link_key,
    );
    let iacts = alice
        .reg
        .on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire,
            Some(bob.dest),
            &alice.pid,
            lookup_for(&bob),
            &mut alice.store,
        )
        .expect("response");
    let RatchetAction::SendOnLink { plain: welcome, .. } = &iacts[0] else {
        panic!()
    };
    // The responder's stage ran out during the cut.
    bob.reg.remove(&alice.dest);
    let digest = <[u8; 32]>::from(sha2::Sha256::digest(wrap_handshake_resource(welcome)));
    alice.reg.on_stage_resource_proved(link_id, &digest);
    let far = Instant::now() + Duration::from_secs(120);
    assert!(
        alice.reg.tick_retransmits(far).is_empty(),
        "a proved WELCOME is not sent again"
    );
    assert!(alice.reg.is_established(&bob.dest));
    assert!(
        alice
            .reg
            .welcome_unconfirmed_past(&bob.dest, Duration::ZERO),
        "the end of the retransmits must not read as the peer's confirmation"
    );
    assert!(
        !alice
            .reg
            .welcome_unconfirmed_past(&bob.dest, Duration::from_secs(3600)),
        "a WELCOME younger than the window is not yet suspect"
    );
}

/// TASK-371, the arm where only the ACK was lost: the responder holds the
/// session, the initiator drops its side after the ACK window and starts
/// over on the same Link. The responder takes the new BUNDLE as a rotate,
/// the pair converges, and a message on the new session opens exactly once.
#[test]
fn a_dropped_unconfirmed_session_rotates_with_a_responder_that_holds_it() {
    let mut alice = side();
    let mut bob = side();
    let (link_id, link_key) = ([0x72u8; 16], [0x27u8; 64]);
    run_handshake(&mut alice, &mut bob, link_id, link_key);
    assert!(
        alice
            .reg
            .welcome_unconfirmed_past(&bob.dest, Duration::ZERO),
        "no answer from Bob yet"
    );

    alice.reg.remove(&bob.dest);
    run_handshake(&mut alice, &mut bob, link_id, link_key);

    let RatchetAction::SendOnLink { plain: ct, .. } = alice
        .reg
        .encrypt_app(&bob.dest, b"after-rotate", &mut alice.store)
        .expect("encrypt")
    else {
        panic!()
    };
    let wire = wrap_for_ratchet(
        &ct,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        F_MLS_APP_MESSAGE,
        &link_key,
    );
    let mut opened = 0;
    for _ in 0..2 {
        let delivered = bob.reg.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice.dest),
            &bob.pid,
            lookup_for(&alice),
            &mut bob.store,
        );
        if let Ok(acts) = delivered {
            opened += acts
                .iter()
                .filter(|a| {
                    matches!(a, RatchetAction::DecryptedApp { plaintext, .. }
                        if plaintext.as_slice() == b"after-rotate")
                })
                .count();
        }
    }
    assert_eq!(opened, 1, "the copy must not open a second time");

    exchange(
        &mut bob,
        &mut alice,
        link_id,
        link_key,
        min_crypto::LINK_DIR_RESPONDER,
        b"bob-answers",
    );
    assert!(
        !alice
            .reg
            .welcome_unconfirmed_past(&bob.dest, Duration::ZERO),
        "the peer's app message confirms the session"
    );
}

/// TASK-448: Bob's store in its own file. He reaches a session with Alice
/// while it is locked and takes one message under it, then unlocks: the
/// session is in RAM only and owed to the disk.
fn unsaved_session_on_file(tag: &str) -> (Side, Side, std::path::PathBuf) {
    const DEK: [u8; 32] = [0x61; 32];
    let path = std::env::temp_dir().join(format!(
        "min-t448-{tag}-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut alice = side();
    let mut bob = side();
    bob.store = min_store::Store::open(&path, None).expect("file store");
    bob.store.lock();
    let (link, key) = ([0x33; 16], [0x44; 64]);
    let welcome = run_handshake_to_welcome(&mut alice, &mut bob, link, key);
    let locked = try_exchange(&mut alice, &mut bob, link, key, b"locked");
    assert!(
        welcome.is_ok() && opened(&locked, b"locked"),
        "the scene: welcome {welcome:?}, locked {locked:?}"
    );
    bob.store.unlock(DEK);
    (alice, bob, path)
}

/// TASK-448, the Pixel log of 2026-10-21: at unlock a second connection to
/// the same file (an FFI call beside the node) holds a write and commits a
/// moment later. The unlock waits it out and writes the session; it used to
/// lose it at once with "database is locked".
#[test]
fn unlock_beside_a_held_write_keeps_the_session() {
    let (alice, mut bob, path) = unsaved_session_on_file("held");
    let holder = min_store::Store::open(&path, None).expect("second connection");
    holder
        .test_execute_batch("BEGIN IMMEDIATE; UPDATE schema_version SET version = version;")
        .expect("the second connection holds the write");
    let release = std::thread::spawn(move || {
        // A plain OS thread, no runtime to block: it only holds the lock a while.
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(200));
        holder.test_execute_batch("COMMIT;").expect("commit");
    });
    let saved = bob.reg.persist_unsaved(&mut bob.store);
    release.join().unwrap();
    let row = bob.store.mls_state_load(&alice.dest).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(saved, 1, "the unlock wrote the session");
    assert!(row.is_some(), "the session is on disk");
}

/// TASK-448: a session the unlocked store refused all the same (here a
/// trigger stands for a hold past `busy_timeout`) stays owed and is written
/// on a later persist tick, not kept in memory only. A locked store is not
/// tried: unlock writes it.
#[test]
fn a_session_the_unlock_could_not_write_lands_on_a_later_tick() {
    let (alice, mut bob, path) = unsaved_session_on_file("tick");
    bob.store
        .test_execute_batch(
            "CREATE TRIGGER t448 BEFORE INSERT ON mls_state \
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )
        .unwrap();
    let at_unlock = bob.reg.persist_unsaved(&mut bob.store);
    bob.store.test_execute_batch("DROP TRIGGER t448;").unwrap();
    bob.store.lock();
    let while_locked = bob.reg.persist_unsaved_on_tick(&mut bob.store);
    bob.store.unlock([0x61; 32]);
    let next_tick = bob.reg.persist_unsaved_on_tick(&mut bob.store);
    let after = bob.reg.persist_unsaved_on_tick(&mut bob.store);
    let row = bob.store.mls_state_load(&alice.dest).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(
        (at_unlock, while_locked, next_tick, after),
        (0, 0, 1, 0),
        "refused at unlock, not tried while locked, written once on the next tick"
    );
    assert!(row.is_some(), "the session is on disk");
}
