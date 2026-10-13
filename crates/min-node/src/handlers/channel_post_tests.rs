// SPDX-License-Identifier: Apache-2.0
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
    let raw = min_lxmf::build_channel_post(&alice, bob_lxmf.hash, 1.0, b"hello channel", &rid_hex);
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
    let raw = min_lxmf::build_member_block(&alice, bob_lxmf.hash, 1.0, &group_id, &target, true);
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

    let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"locked-no-bg", None, None);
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
    let blob = min_store::roster_invite::sign_invite(&alice, "ch", RosterPolicy::Group, 1).unwrap();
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
    let blob = min_store::roster_invite::sign_invite(&alice, "ch", RosterPolicy::Group, 1).unwrap();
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
