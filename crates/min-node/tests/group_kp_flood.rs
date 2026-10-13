// SPDX-License-Identifier: Apache-2.0
//! `KP-MINT-UNBOUNDED` at the node level: a stream of foreign `min:kp_req` has no
//! right to grow the node's memory without limit, and a legitimate invitation under this
//! stream must still get through.
//!
//! Entry into `handle_kp_request` is filtered by only two conditions (`node.rs`:
//! "a path exists" and "not blocked in our groups"), so any peer that announced itself
//! serves as the source of the stream. Each issue put a private init key into the
//! singleton `Identity` and never removed it: a measurement on the parent
//! — 1996 B per request, 200 requests = 404 KB, and this is exactly a line with no ceiling.
//!
//! The unit of observation here is the registry counters; the byte measurement lives in
//! `min-ratchet/tests/keypackage_cap.rs` (there it is expressed via
//! `serialize_state`, which existed before the fix too, and fails on the parent).

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::GroupRegistry;
use min_ratchet::MAX_PENDING_KEY_PACKAGES;

/// Different source addresses for the stream: the `i`-th request comes from the `i`-th peer.
/// Distinguishability is enough — the content of the address affects nothing here.
fn distinct_source(i: usize) -> [u8; ADDRESS_LEN] {
    let mut out = [0u8; ADDRESS_LEN];
    out[..8].copy_from_slice(&(i as u64).to_be_bytes());
    out
}

/// The inviter creates the group, the invitee hands over a KeyPackage, the inviter
/// returns the Welcome. `spam_before_welcome` — how many FOREIGN `kp_req`s
/// the invitee serves between issuing its KeyPackage and the arrival of the
/// Welcome (exactly the window in which the stream can evict it).
fn invite_under_flood(
    inviter: &PrivateIdentity,
    inviter_reg: &mut GroupRegistry,
    inviter_store: &mut min_store::Store,
    invitee: &PrivateIdentity,
    invitee_reg: &mut GroupRegistry,
    spam_before_welcome: usize,
) -> (Vec<u8>, Vec<u8>) {
    let invitee_source: [u8; ADDRESS_LEN] = invitee.public().hash();
    let gid = inviter_reg
        .create_group(inviter, &[invitee_source], inviter_store, 1_000)
        .expect("create_group");
    let kp = invitee_reg
        .handle_kp_request(invitee, inviter.public().hash(), 1_000)
        .expect("kp_req");
    // `KP-REQ-NO-RATE-LIMIT`: the sources of the stream must be DIFFERENT. A repeat from
    // one source has since become free (the same KeyPackage is returned,
    // nothing is minted), and a "stream" from one address would stop
    // measuring anything — see `a_retry_storm_from_one_source_mints_once` below.
    // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: part of the stream now gets a
    // refusal (the minting budget per window), and that is a legitimate outcome — we count it,
    // we do not panic.
    for i in 0..spam_before_welcome {
        let _ = invitee_reg.handle_kp_request(invitee, distinct_source(i), 1_000);
    }
    let out = inviter_reg
        .handle_kp_response(invitee_source, &kp, inviter_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    (gid, out.welcome_bytes)
}

#[test]
fn kp_request_flood_is_capped() {
    let me = PrivateIdentity::generate();
    let mut reg = GroupRegistry::new();
    assert_eq!(
        reg.pending_keypackage_count(),
        0,
        "identity is created lazily — before the first kp_req there is nothing to hold"
    );

    let flood = MAX_PENDING_KEY_PACKAGES * 4;
    let mut minted = 0usize;
    let mut refused = 0usize;
    for i in 0..flood {
        match reg.handle_kp_request(&me, distinct_source(i), 1_000) {
            Ok(_) => minted += 1,
            Err(_) => refused += 1,
        }
    }
    assert_eq!(minted + refused, flood, "all requests reached the path");

    assert_eq!(
        reg.pending_keypackage_count(),
        MAX_PENDING_KEY_PACKAGES,
        "the flood must hit the cap, not the memory volume"
    );
    // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: the stream now hits the
    // minting budget per window BEFORE eviction. Previously this stood as
    // `evicted == flood - cap` (192 evictions) — that is, the cap held the memory,
    // but paid for it with other people's private init keys, among which was
    // the one with which the victim would decrypt its own Welcome. Now the price is paid by
    // source 65 in the window: it is refused.
    assert_eq!(
        reg.evicted_keypackage_count(),
        0,
        "there is nothing left to evict someone else's live init-key with — the budget does not allow it"
    );
    assert_eq!(
        minted, MAX_PENDING_KEY_PACKAGES,
        "minted exactly up to the budget"
    );
    assert_eq!(
        refused,
        flood - MAX_PENDING_KEY_PACKAGES,
        "the rest were refused — the refusal counter is the signal that \
         'there are more requests than the node holds'"
    );
}

#[test]
fn a_retry_storm_from_one_source_mints_once() {
    // `KP-REQ-NO-RATE-LIMIT`. It was recorded as being about a spammer, but the mechanism
    // turned out to be ROUTINE: `KP_REQ_RETRY_INTERVAL` = 5 s, the inviter repeats
    // kp_req until it gets a reply, and one stuck invite produces 12 requests per
    // minute. Before the fix this was enough to cycle through the whole pool of
    // 64 in ~5 minutes — by its own invitation, without a single foreign packet.
    // The private init key of the issued KeyPackage was evicted, the arriving Welcome
    // did not decode, and the invitation died silently.
    let inviter = PrivateIdentity::generate();
    let invitee = PrivateIdentity::generate();
    let mut reg = GroupRegistry::new();
    let src = inviter.public().hash();

    let first = reg.handle_kp_request(&invitee, src, 1_000).expect("kp_req");
    // An hour of retries every 5 seconds — far more than the cap.
    for i in 1..=(MAX_PENDING_KEY_PACKAGES * 3) {
        let again = reg
            .handle_kp_request(&invitee, src, 1_000 + (i as i64) * 5_000)
            .expect("retry");
        assert_eq!(again, first, "a repeat must return THE SAME KeyPackage");
    }

    assert_eq!(
        reg.pending_keypackage_count(),
        1,
        "the pool must not grow from repeats of one source"
    );
    assert_eq!(
        reg.evicted_keypackage_count(),
        0,
        "and evicting is even less of an option: there is nothing to evict here"
    );
}

#[test]
fn legitimate_invite_survives_flood_below_the_cap() {
    // The cap has no right to break the standard scenario: issue a KeyPackage → the
    // Welcome arrives → join. We check with the queue filled to the brim
    // (one request below the cap — the legitimate record is still alive).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        MAX_PENDING_KEY_PACKAGES - 1,
    );
    assert_eq!(bob_reg.evicted_keypackage_count(), 0, "cap not reached");

    let joined = bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("under the cap the invite must get through");
    assert_eq!(joined.group_id, gid);

    // And the joiner must read — "a member who decrypts nothing"
    // here would be the same silent outcome as in F4.
    let ct = alice_reg
        .session_mut(&gid)
        .expect("Alice's session")
        .encrypt(b"hello")
        .expect("encrypt");
    assert_eq!(
        bob_reg
            .session_mut(&gid)
            .expect("Bob's session")
            .decrypt(&ct)
            .expect("decrypt"),
        b"hello"
    );
}

#[test]
fn flood_past_the_cap_costs_the_stranger_not_the_invite() {
    // `KP-POOL-EVICTION-KILLS-PENDING-INVITE`. Previously this test was called
    // `flood_past_the_cap_kills_the_pending_invite` and recorded the price of the cap as
    // ACCEPTED: the distributed stream evicted the victim's private init key, its
    // Welcome did not decode, the invitation died silently, and the inviter had already
    // advanced the epoch. The price moved: the minting budget per window refuses the
    // source 65, and there is nothing left to evict a live invitation with.
    //
    // The sources here are DIFFERENT, and this matters: a repeat from one source
    // mints nothing (`KP-REQ-NO-RATE-LIMIT`), so exactly the distributed form was measured.
    // A per-source limit did not remove it by construction:
    // each address is under its own cap.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (_gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        MAX_PENDING_KEY_PACKAGES,
    );
    assert_eq!(
        bob_reg.evicted_keypackage_count(),
        0,
        "the flood must hit the budget, not someone else's init-key"
    );

    bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("the invite must survive the flood");
    assert_eq!(bob_reg.group_count(), 1);
}

#[test]
fn joining_returns_the_slot() {
    // Joining must free the slot: otherwise every group a node has ever joined would
    // consume space from LIVE invitations, and the effective capacity of the cap
    // would fall with each join.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let (gid, welcome) = invite_under_flood(
        &alice,
        &mut alice_reg,
        &mut alice_store,
        &bob,
        &mut bob_reg,
        0,
    );
    assert_eq!(bob_reg.pending_keypackage_count(), 1);

    bob_reg
        .handle_welcome(&bob, &welcome, None, &mut bob_store)
        .expect("join");
    assert_eq!(bob_reg.group_count(), 1);
    assert_eq!(
        bob_reg.pending_keypackage_count(),
        0,
        "a spent init-key must not occupy a slot after the join"
    );
    let _ = gid;
}
