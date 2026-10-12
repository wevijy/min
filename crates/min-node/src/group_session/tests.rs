// SPDX-License-Identifier: Apache-2.0
//! Tests of the group registry.

use super::*;

#[test]
fn create_group_persists_and_registers_pending_invites() {
    let me = PrivateIdentity::generate();
    let bob_dest = [1u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().expect("open store");
    let mut reg = GroupRegistry::new();
    let group_id = reg
        .create_group(&me, &[bob_dest], &mut store, 1_000)
        .expect("create_group");
    assert_eq!(reg.group_count(), 1);
    assert_eq!(reg.pending_count(), 1);
    let loaded = store.mls_group_load(&group_id).expect("load");
    assert!(loaded.is_some(), "group persisted to mls_groups");
}

// ---- GROUP-ROLES accessors ----

/// Setup: the owner creates a group; `member_dest` is a dest the group
/// has never seen, so its role is the default.
#[allow(clippy::type_complexity)]
fn roles_setup() -> (
    PrivateIdentity,
    GroupRegistry,
    min_store::Store,
    Vec<u8>,
    [u8; ADDRESS_LEN],
    [u8; ADDRESS_LEN],
) {
    let owner = PrivateIdentity::generate();
    let member_dest = [0x11u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().expect("store");
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&owner, &[], &mut store, 1_000)
        .expect("create_group");
    let owner_dest = reg.group_owner_dest_hash(&gid).expect("owner pin");
    (owner, reg, store, gid, owner_dest, member_dest)
}

#[test]
fn role_of_owner_member_unknown() {
    // S4 accessor: owner-pin → Owner; a dest with no registry entry →
    // the default Member; unknown group → None. Promotion is covered by
    // `change_role` in `tests/group_roles_are_state.rs`.
    let (_o, reg, _store, gid, owner_dest, member_dest) = roles_setup();
    assert_eq!(reg.role_of(&gid, &owner_dest), Some(Role::Owner));
    assert_eq!(reg.role_of(&gid, &member_dest), Some(Role::Member));
    assert_eq!(
        reg.role_of(&gid, &[0xEEu8; ADDRESS_LEN]),
        Some(Role::Member)
    );
    assert_eq!(reg.role_of(b"nope", &owner_dest), None);
}

#[test]
fn openness_of_known_closed_unknown_none() {
    // S7 accessor: a known group → the default openness (Closed on create);
    // an unknown group → None. Comparison via to_u8 (no dependency on
    // derive PartialEq on Openness).
    let (_o, reg, _store, gid, _owner_dest, _member_dest) = roles_setup();
    assert_eq!(
        reg.openness_of(&gid).map(|o| o.to_u8()),
        Some(Openness::Closed.to_u8()),
        "known group reports its openness",
    );
    assert_eq!(
        reg.openness_of(b"nope").map(|o| o.to_u8()),
        None,
        "unknown group ⇒ None",
    );
}

#[test]
fn other_members_credentials_unknown_group_empty() {
    // S4 fan-out accessor: an unknown group ⇒ an empty vector (the caller is a no-op).
    let (_o, reg, _store, _gid, _owner_dest, _member_dest) = roles_setup();
    assert!(reg.other_members_credentials(b"nope").is_empty());
}

#[test]
fn handle_kp_request_returns_keypackage() {
    let me = PrivateIdentity::generate();
    let mut reg = GroupRegistry::new();
    let kp = reg
        .handle_kp_request(&me, [0x1a; ADDRESS_LEN], 1_000)
        .expect("kp_req");
    assert!(!kp.is_empty(), "non-empty KP bytes");
}

#[test]
fn kp_response_without_pending_returns_none() {
    // Forge protection: an attacker sends a kp_resp without an existing
    // pending invite — we do NOT call add_member.
    let bob_dest = [2u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().expect("open store");
    let mut reg = GroupRegistry::new();
    let out = reg
        .handle_kp_response(bob_dest, b"opaque-kp-bytes", &mut store)
        .expect("handle kp_resp");
    assert!(out.is_none(), "silent drop without pending");
}

#[test]
fn full_2node_create_kp_welcome_flow() {
    // Alice creates a group with Bob as initial_member; they exchange
    // kp_req/kp_resp; Bob runs join_from_welcome; both sides have a group
    // with the same group_id and can encrypt/decrypt application messages.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_source: [u8; ADDRESS_LEN] = bob.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    // 1. Alice: create_group → group_id, a pending invite for bob.
    let gid = alice_reg
        .create_group(&alice, &[bob_source], &mut alice_store, 1_000)
        .expect("create_group");
    assert_eq!(alice_reg.pending_count(), 1);

    // 2. Bob: handle_kp_request → a fresh KP.
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");

    // 3. Alice: handle_kp_response → add_member + save + Welcome.
    let out = alice_reg
        .handle_kp_response(bob_source, &bob_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    assert_eq!(out.group_id, gid, "the same group_id that Alice created");
    assert_eq!(alice_reg.pending_count(), 0, "pending consumed");
    assert!(!out.welcome_bytes.is_empty());

    // 4. Bob: handle_welcome → join + save → the same group_id.
    let welc = bob_reg
        .handle_welcome(&bob, &out.welcome_bytes, None, &mut bob_store)
        .expect("handle_welcome");
    assert_eq!(welc.group_id, gid, "byte-equal group_id");

    // 5. Capability proof: Alice.encrypt → Bob.decrypt (direct Session
    // API, no LXMF wire — that is F5 scope).
    let alice_session = alice_reg.session_mut(&gid).expect("alice session");
    let ct = alice_session.encrypt(b"hello, bob").expect("encrypt");
    let bob_session = bob_reg.session_mut(&gid).expect("bob session");
    let pt = bob_session.decrypt(&ct).expect("decrypt");
    assert_eq!(pt, b"hello, bob");
}

// ===== GROUP-FS F6 S3 unit tests =====

fn dummy_outstanding_kind() -> FanoutKind {
    FanoutKind::Welcome(b"opaque-welcome-bytes".as_slice().into())
}

#[test]
fn record_outstanding_accumulates_per_group() {
    let mut reg = GroupRegistry::new();
    let g1 = vec![0xAA; 8];
    let g2 = vec![0xBB; 8];
    reg.record_outstanding(g1.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
    reg.record_outstanding(g1.clone(), vec![2; 32], dummy_outstanding_kind(), 1, 1_000);
    reg.record_outstanding(g2.clone(), vec![3; 32], dummy_outstanding_kind(), 1, 1_000);
    assert_eq!(reg.outstanding_count(), 3);
}

#[test]
fn tick_outstanding_returns_retries_after_60s() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xAA; 8];
    reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
    // Up to 60s — no retry.
    let (retries, expired) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS - 1);
    assert!(retries.is_empty(), "no retry up to 60s");
    assert!(expired.is_empty());
    // At 60s — retry.
    let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS);
    assert_eq!(retries.len(), 1, "exactly one retry");
    assert_eq!(retries[0].group_id, g);
    // last_sent_ms updated ⇒ the next retry only after another 60s.
    let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS + 1);
    assert!(retries.is_empty(), "no immediate repeat");
}

/// `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`: a retry carries the epoch of its
/// invite — `node_loop` uses it to assemble the Welcome and Commit into one packet.
#[test]
fn tick_outstanding_carries_each_entry_target_epoch() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xAA; 8];
    reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
    reg.record_outstanding(g.clone(), vec![2; 32], dummy_outstanding_kind(), 2, 1_000);
    let (retries, _) = reg.tick_outstanding(1_000 + OUTSTANDING_RETRY_MIN_MS);
    let mut epochs: Vec<(Vec<u8>, u64)> = retries
        .into_iter()
        .map(|r| (r.target_cred, r.target_epoch))
        .collect();
    epochs.sort();
    assert_eq!(epochs, vec![(vec![1; 32], 1), (vec![2; 32], 2)]);
}

#[test]
fn tick_outstanding_expires_after_ttl() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xAA; 8];
    reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
    let (_, expired) = reg.tick_outstanding(1_000 + OUTSTANDING_EXPIRE_MS);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].group_id, g);
    assert_eq!(
        reg.outstanding_count(),
        0,
        "expired removed from the registry"
    );
}

/// `ROLE-CHANGE-FANOUT-NO-RESYNC`: the single add packet is assembled by
/// group_id, so the classification must live next to the variant, not in
/// `node_loop`, where only the group_id is at hand.
#[test]
fn only_an_invitation_rides_the_add_burst() {
    assert!(FanoutKind::Welcome(vec![1].into()).rides_the_add_burst());
    assert!(FanoutKind::Commit(vec![2].into()).rides_the_add_burst());
}

#[test]
fn ack_outstanding_for_group_removes_at_or_below_epoch() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xAA; 8];
    // 2 outstanding on epoch=1, 1 on epoch=2.
    reg.record_outstanding(g.clone(), vec![1; 32], dummy_outstanding_kind(), 1, 1_000);
    reg.record_outstanding(g.clone(), vec![2; 32], dummy_outstanding_kind(), 1, 1_000);
    reg.record_outstanding(g.clone(), vec![3; 32], dummy_outstanding_kind(), 2, 1_000);
    let removed = reg.ack_outstanding_for_group(&g, 1);
    assert_eq!(removed, 2, "epoch=1 outstandings cleared");
    assert_eq!(reg.outstanding_count(), 1, "epoch=2 remained");
    let removed = reg.ack_outstanding_for_group(&g, 2);
    assert_eq!(removed, 1);
    assert_eq!(reg.outstanding_count(), 0);
}

#[test]
fn ack_outstanding_for_unknown_group_returns_zero() {
    let mut reg = GroupRegistry::new();
    let removed = reg.ack_outstanding_for_group(b"unknown", 1);
    assert_eq!(removed, 0);
}

/// `GROUP-CONTROL-NO-APPLY-ACK`: the bug `ack_outstanding_for_group`
/// has — a message from ANY member clears retries for EVERY member of
/// the group, even one who never received their own Commit (maintainer
/// diagnosis 2026-09-14). `ack_outstanding_for_target` is the fix:
/// acking cred A at epoch=1 must leave cred B's still-outstanding
/// epoch=1 entry alone.
#[test]
fn ack_outstanding_for_target_clears_only_matching_cred() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xAA; 8];
    let cred_a = vec![1u8; 32];
    let cred_b = vec![2u8; 32];
    reg.record_outstanding(
        g.clone(),
        cred_a.clone(),
        dummy_outstanding_kind(),
        1,
        1_000,
    );
    reg.record_outstanding(
        g.clone(),
        cred_b.clone(),
        dummy_outstanding_kind(),
        1,
        1_000,
    );
    let removed = reg.ack_outstanding_for_target(&g, &cred_a, 1);
    assert_eq!(removed, 1, "only cred_a cleared");
    assert_eq!(reg.outstanding_count(), 1, "cred_b still queued");
    // cred_b's own ack clears the remaining entry.
    let removed = reg.ack_outstanding_for_target(&g, &cred_b, 1);
    assert_eq!(removed, 1);
    assert_eq!(reg.outstanding_count(), 0);
}

#[test]
fn ack_outstanding_for_target_respects_epoch_and_unknown_group() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xBB; 8];
    let cred = vec![9u8; 32];
    reg.record_outstanding(g.clone(), cred.clone(), dummy_outstanding_kind(), 2, 1_000);
    // Observed epoch below target_epoch ⇒ not yet caught up, entry stays.
    assert_eq!(reg.ack_outstanding_for_target(&g, &cred, 1), 0);
    assert_eq!(reg.outstanding_count(), 1);
    // Unknown group ⇒ 0, mirror `ack_outstanding_for_unknown_group_returns_zero`.
    assert_eq!(reg.ack_outstanding_for_target(b"unknown", &cred, 5), 0);
    // Matching cred at/after target_epoch ⇒ cleared.
    assert_eq!(reg.ack_outstanding_for_target(&g, &cred, 2), 1);
    assert_eq!(reg.outstanding_count(), 0);
}

#[test]
fn buffer_app_msg_caps_at_max() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xCC; 8];
    for i in 0..(BUFFER_PER_GROUP_MAX + 5) {
        reg.buffer_app_msg(
            g.clone(),
            vec![i as u8],
            [0u8; ADDRESS_LEN],
            1_000 + i as i64,
        );
    }
    assert_eq!(reg.buffered_count(), BUFFER_PER_GROUP_MAX, "the cap holds");
    assert_eq!(
        reg.nacks_waiting(),
        5,
        "TASK-220: each evicted one is named"
    );
    let flushed = reg.flush_buffered_for_group(&g);
    assert_eq!(flushed.len(), BUFFER_PER_GROUP_MAX);
    // FIFO drop — the first 5 cts fell out, the tail remained.
    assert_eq!(flushed.first().unwrap().ciphertext, vec![5u8]);
    assert_eq!(
        flushed.last().unwrap().ciphertext,
        vec![(BUFFER_PER_GROUP_MAX + 4) as u8]
    );
}

#[test]
fn flush_buffered_for_unknown_group_returns_empty() {
    let mut reg = GroupRegistry::new();
    let flushed = reg.flush_buffered_for_group(b"unknown");
    assert!(flushed.is_empty());
}

#[test]
fn flush_clears_queue() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xCC; 8];
    reg.buffer_app_msg(g.clone(), b"ct-1".to_vec(), [1u8; ADDRESS_LEN], 1_000);
    reg.buffer_app_msg(g.clone(), b"ct-2".to_vec(), [2u8; ADDRESS_LEN], 1_001);
    let flushed = reg.flush_buffered_for_group(&g);
    assert_eq!(flushed.len(), 2);
    assert_eq!(reg.buffered_count(), 0, "queue cleared after flush");
    // sender_hint is kept for diagnostics.
    assert_eq!(flushed[0].sender_hint, [1u8; ADDRESS_LEN]);
    assert_eq!(flushed[1].sender_hint, [2u8; ADDRESS_LEN]);
}

// ===== GROUP-FS F6 S4 unit tests =====

#[test]
fn welcome_dedup_first_hit_returns_false_second_returns_true() {
    let mut reg = GroupRegistry::new();
    let w = b"opaque-welcome-bytes-stub";
    assert!(
        !reg.is_welcome_duplicate(w, 1_000),
        "first time — not a dup"
    );
    assert!(reg.is_welcome_duplicate(w, 1_001), "second time — dup");
    assert_eq!(reg.welcome_dedup_count(), 1);
}

#[test]
fn welcome_dedup_distinct_bytes_distinct_entries() {
    let mut reg = GroupRegistry::new();
    assert!(!reg.is_welcome_duplicate(b"welcome-A", 1_000));
    assert!(!reg.is_welcome_duplicate(b"welcome-B", 1_001));
    assert_eq!(reg.welcome_dedup_count(), 2);
    assert!(reg.is_welcome_duplicate(b"welcome-A", 1_002), "A → dup");
    assert!(reg.is_welcome_duplicate(b"welcome-B", 1_003), "B → dup");
}

#[test]
fn welcome_dedup_expires_after_ttl() {
    let mut reg = GroupRegistry::new();
    assert!(!reg.is_welcome_duplicate(b"old", 1_000));
    assert!(
        reg.is_welcome_duplicate(b"old", 1_500),
        "within the window — dup"
    );
    // At TTL+ — NOT a dup (the entry is not gc'd, but the check still works).
    assert!(
        !reg.is_welcome_duplicate(b"old", 1_000 + WELCOME_DEDUP_TTL_MS),
        "after TTL — NOT a dup (the entry is refreshed to the new now_ms)"
    );
}

#[test]
fn gc_expired_welcome_dedup_drops_stale() {
    let mut reg = GroupRegistry::new();
    reg.is_welcome_duplicate(b"old", 1_000);
    reg.is_welcome_duplicate(b"new", 1_000 + WELCOME_DEDUP_TTL_MS / 2);
    assert_eq!(reg.welcome_dedup_count(), 2);
    let dropped = reg.gc_expired_welcome_dedup(1_000 + WELCOME_DEDUP_TTL_MS);
    assert_eq!(
        dropped, 1,
        "old (TTL expired) dropped, new (in window) kept"
    );
    assert_eq!(reg.welcome_dedup_count(), 1);
}

#[test]
fn sign_pub_tiebreak_lex_compare() {
    use std::cmp::Ordering;
    assert_eq!(sign_pub_tiebreak(&[1, 2, 3], &[1, 2, 4]), Ordering::Less);
    assert_eq!(sign_pub_tiebreak(&[1, 2, 4], &[1, 2, 3]), Ordering::Greater);
    assert_eq!(sign_pub_tiebreak(&[1, 2, 3], &[1, 2, 3]), Ordering::Equal);
    // Short vs long: short is Less when it's a prefix of long.
    assert_eq!(sign_pub_tiebreak(&[1, 2], &[1, 2, 3]), Ordering::Less);
}

#[test]
fn am_member_of_true_only_for_known_group_id() {
    let me = PrivateIdentity::generate();
    let bob_dest = [4u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&me, &[bob_dest], &mut store, 1_000)
        .unwrap();
    assert!(reg.am_member_of(&gid), "our group");
    assert!(!reg.am_member_of(b"unknown-group-id"), "foreign → false");
}

#[test]
fn gc_expired_buffered_drops_stale() {
    let mut reg = GroupRegistry::new();
    let g = vec![0xCC; 8];
    reg.buffer_app_msg(g.clone(), b"old".to_vec(), [1u8; ADDRESS_LEN], 1_000);
    reg.buffer_app_msg(
        g.clone(),
        b"new".to_vec(),
        [2u8; ADDRESS_LEN],
        1_000 + BUFFER_TTL_MS,
    );
    let dropped = reg.gc_expired_buffered(1_000 + BUFFER_TTL_MS);
    assert_eq!(dropped, 1, "old dropped (exactly TTL = expired)");
    assert_eq!(reg.buffered_count(), 1);
    let (nacks, refused) = reg.take_nacks();
    assert_eq!(refused, 0);
    let [(carrier, nack)] = &nacks[..] else {
        panic!("TASK-220: the expired one is named, {}", nacks.len())
    };
    assert_eq!(*carrier, [1u8; ADDRESS_LEN], "to its carrier");
    assert_eq!(nack.hashes, [min_lxmf::group_msg_hash(b"old")]);
    let flushed = reg.flush_buffered_for_group(&g);
    assert_eq!(flushed[0].ciphertext, b"new");
}

#[test]
fn gc_expired_frag_bufs_drops_stale() {
    let mut reg = GroupRegistry::new();
    let source = [9u8; ADDRESS_LEN];
    let old_blob = [1u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    let new_blob = [2u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    reg.record_fragment(
        source,
        &min_lxmf::GroupMetaFragRef {
            blob_id: old_blob,
            index: 0,
            total: 2,
            chunk: vec![1],
        },
        1_000,
    );
    reg.record_fragment(
        source,
        &min_lxmf::GroupMetaFragRef {
            blob_id: new_blob,
            index: 0,
            total: 2,
            chunk: vec![2],
        },
        1_000 + FRAG_BUF_TTL_MS,
    );
    let dropped = reg.gc_expired_frag_bufs(1_000 + FRAG_BUF_TTL_MS);
    assert_eq!(dropped, 1, "old dropped (exactly TTL = expired)");
    assert_eq!(reg.frag_bufs_count(), 1);
}

/// `GROUP-META-FRAG-BUFS-NEVER-EXPIRE`: before the fix — 64/64 unfinished
/// slicings rejected ANY new pair `(source_hash, blob_id)`, including the
/// honest single-part one, FOREVER (the buffer is freed only by a full
/// assembly). Execution proof: `record_fragment` for all 64 filling calls really
/// returned `None` (incomplete, not rejection for another reason) — checked by
/// `assert!` in a loop, not by the fact of the counter filling up.
#[test]
fn record_fragment_evicts_stale_bufs_on_overflow() {
    // `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: all senders here are
    // unknown, so the scene's ceiling is their share of the pool, one
    // buffer per sender.
    let mut reg = GroupRegistry::new();
    let source = [7u8; ADDRESS_LEN];
    for i in 0..MAX_STRANGER_FRAG_BUFS {
        let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        blob_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let frag = min_lxmf::GroupMetaFragRef {
            blob_id,
            index: 0,
            total: 2,
            chunk: vec![0xAA],
        };
        let mut filler = [0u8; ADDRESS_LEN];
        filler[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let out = reg.record_fragment(filler, &frag, 1_000);
        assert!(
            out.is_none(),
            "buf #{i} incomplete — waiting for the second chunk"
        );
    }
    assert_eq!(reg.frag_bufs_count(), MAX_STRANGER_FRAG_BUFS);

    // Beyond the ceiling, before the TTL — an honest slicing is still rejected
    // (the old buffers are still alive).
    let mut too_soon_blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    too_soon_blob_id[0] = 0xEE;
    let too_soon = min_lxmf::GroupMetaFragRef {
        blob_id: too_soon_blob_id,
        index: 0,
        total: 1,
        chunk: b"too-soon".to_vec(),
    };
    assert_eq!(
        reg.record_fragment(source, &too_soon, 1_000 + FRAG_BUF_TTL_MS - 1),
        None,
        "buffer still full, TTL not yet reached",
    );
    assert_eq!(reg.frag_refused_full(), 1, "the refusal is counted");

    // After the TTL: 64 stale buffers free the space; the honest
    // single-part slicing is assembled at once by this same call.
    let mut honest_blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    honest_blob_id[0] = 0xFF;
    let honest = min_lxmf::GroupMetaFragRef {
        blob_id: honest_blob_id,
        index: 0,
        total: 1,
        chunk: b"honest-reassembly".to_vec(),
    };
    let out = reg.record_fragment(source, &honest, 1_000 + FRAG_BUF_TTL_MS);
    assert_eq!(
        out,
        Some(b"honest-reassembly".to_vec()),
        "GROUP-META-FRAG-BUFS-NEVER-EXPIRE: TTL freed the space",
    );
    // 64 expired ones are dropped by the gc inside record_fragment; the new buffer
    // was assembled and at once removed (one-shot) — the map is empty again.
    assert_eq!(reg.frag_bufs_count(), 0);
}

/// `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`: long slicings hit
/// the sum of declared parts before the number of buffers — the memory
/// of the assembler did not grow along with the index.
#[test]
fn record_fragment_refuses_past_the_declared_parts_budget() {
    // All senders here are strangers, one cut each, so the budget in
    // play is the strangers' share (`GROUP-FRAGMENT-BUFFER-EXHAUSTION`).
    let max_total = min_lxmf::MAX_GROUP_META_FRAG_PARTS;
    let fit = MAX_STRANGER_FRAG_PARTS / usize::from(max_total);
    assert!(
        fit < MAX_STRANGER_FRAG_BUFS,
        "the scene must hit parts, not buffers"
    );
    let mut reg = GroupRegistry::new();
    let source = |i: usize| {
        let mut source = [0u8; ADDRESS_LEN];
        source[..8].copy_from_slice(&(i as u64).to_be_bytes());
        source
    };
    let cut = |i: usize, total: u16| {
        let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
        blob_id.copy_from_slice(&(i as u64).to_be_bytes());
        min_lxmf::GroupMetaFragRef {
            blob_id,
            index: 0,
            total,
            chunk: vec![0xAA],
        }
    };
    for i in 0..fit {
        assert!(reg
            .record_fragment(source(i), &cut(i, max_total), 1_000)
            .is_none());
    }
    // Execution proof: every long cut above was admitted, not refused.
    assert_eq!(reg.frag_bufs_count(), fit);

    reg.record_fragment(source(fit), &cut(fit, max_total), 1_000);
    assert_eq!(reg.frag_bufs_count(), fit, "one more long cut is refused");

    // Control: the refusal is the parts budget, not the buffer count — a
    // short cut still fits in what is left.
    let left = MAX_STRANGER_FRAG_PARTS - fit * usize::from(max_total);
    assert!(left >= 2);
    reg.record_fragment(source(fit + 1), &cut(fit + 1, 2), 1_000);
    assert_eq!(reg.frag_bufs_count(), fit + 1);

    // After the TTL the stale cuts make room again.
    reg.record_fragment(
        source(fit + 2),
        &cut(fit + 2, max_total),
        1_000 + FRAG_BUF_TTL_MS,
    );
    assert_eq!(reg.frag_bufs_count(), 1);
}

/// A cut longer than 255 parts reassembles, and its parity still repairs
/// one lost data part — the path the `u8` index made unreachable.
#[test]
fn a_cut_past_255_parts_reassembles_with_one_part_lost() {
    let n_data: u16 = 400;
    let total = n_data + 1;
    let chunks: Vec<Vec<u8>> = (0..n_data)
        .map(|i| vec![(i % 251) as u8, (i / 251) as u8, 0x5A])
        .collect();
    let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
    let parity = parity_of(&refs, 3);
    let mut reg = GroupRegistry::new();
    let source = [3u8; ADDRESS_LEN];
    let lost = 300u16;
    for i in (0..n_data).filter(|i| *i != lost) {
        let out = reg.record_fragment(source, &frag(i, total, &chunks[usize::from(i)]), 1_000);
        assert!(out.is_none(), "part {i} alone does not complete the cut");
    }
    let out = reg.record_fragment(source, &frag(n_data, total, &parity), 1_000);
    assert_eq!(out, Some(chunks.concat()), "parity repaired part {lost}");
}

/// Helper for parity tests: one slicing fragment.
fn frag(index: u16, total: u16, chunk: &[u8]) -> min_lxmf::GroupMetaFragRef {
    min_lxmf::GroupMetaFragRef {
        blob_id: [0x5Au8; min_lxmf::GROUP_META_FRAG_ID_LEN],
        index,
        total,
        chunk: chunk.to_vec(),
    }
}

/// XOR of the chunks padded with zeros to `width` — the same as the sender computes.
fn parity_of(chunks: &[&[u8]], width: usize) -> Vec<u8> {
    let mut out = vec![0u8; width];
    for c in chunks {
        for (o, b) in out.iter_mut().zip(c.iter()) {
            *o ^= *b;
        }
    }
    out
}

#[test]
fn parity_recovers_a_lost_middle_chunk() {
    let mut reg = GroupRegistry::new();
    let source = [7u8; ADDRESS_LEN];
    let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
    let par = parity_of(&[a, b, c], 4);
    // total = 3 data + 1 parity. The middle chunk is lost on the air.
    assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
    assert_eq!(reg.record_fragment(source, &frag(2, 4, c), 1_000), None);
    let out = reg.record_fragment(source, &frag(3, 4, &par), 1_000);
    assert_eq!(
        out,
        Some(b"AAAABBBBCC".to_vec()),
        "parity must restore one erased part",
    );
    assert_eq!(reg.frag_bufs_count(), 0, "buffer one-shot");
}

#[test]
fn parity_recovers_a_lost_last_chunk_by_trimming_zero_padding() {
    // The last chunk is shorter than the others, and the receiver knows its true length
    // only from the trailing zeros. A wrong guess does not spoil the
    // message: the assembled slicing is then verified by the signature.
    let mut reg = GroupRegistry::new();
    let source = [7u8; ADDRESS_LEN];
    let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
    let par = parity_of(&[a, b, c], 4);
    assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
    assert_eq!(reg.record_fragment(source, &frag(1, 4, b), 1_000), None);
    let out = reg.record_fragment(source, &frag(3, 4, &par), 1_000);
    assert_eq!(out, Some(b"AAAABBBBCC".to_vec()));
}

#[test]
fn parity_is_never_concatenated_into_the_output() {
    let mut reg = GroupRegistry::new();
    let source = [7u8; ADDRESS_LEN];
    let (a, b) = (&b"AAAA"[..], &b"BB"[..]);
    // Both data parts are in place — no parity is needed and none is awaited: the slicing
    // of `total = 3` is assembled from TWO fragments, not three.
    assert_eq!(reg.record_fragment(source, &frag(0, 3, a), 1_000), None);
    let out = reg.record_fragment(source, &frag(1, 3, b), 1_000);
    assert_eq!(
        out,
        Some(b"AAAABB".to_vec()),
        "parity is redundancy, not data; it does not reach the output",
    );
    assert_eq!(reg.frag_bufs_count(), 0, "buffer closed without parity");
}

#[test]
fn parity_repairs_as_soon_as_it_can_not_only_at_the_end() {
    // Arrival order is arbitrary: if one part is erased and the parity has already
    // arrived, repair must happen at once — there is nothing to wait for ('all total'), since
    // this part will never arrive.
    let mut reg = GroupRegistry::new();
    let source = [7u8; ADDRESS_LEN];
    let (a, b) = (&b"AAAA"[..], &b"BB"[..]);
    let par = parity_of(&[a, b], 4);
    assert_eq!(reg.record_fragment(source, &frag(0, 3, a), 1_000), None);
    let out = reg.record_fragment(source, &frag(2, 3, &par), 1_000);
    assert_eq!(out, Some(b"AAAABB".to_vec()));
}

#[test]
fn two_lost_data_chunks_stay_unreassembled() {
    // The parity repairs exactly one erased part. Two — that is already the work of
    // requesting the missing ones, and silently returning garbage here is not allowed.
    let mut reg = GroupRegistry::new();
    let source = [7u8; ADDRESS_LEN];
    let (a, b, c) = (&b"AAAA"[..], &b"BBBB"[..], &b"CC"[..]);
    let par = parity_of(&[a, b, c], 4);
    assert_eq!(reg.record_fragment(source, &frag(0, 4, a), 1_000), None);
    assert_eq!(
        reg.record_fragment(source, &frag(3, 4, &par), 1_000),
        None,
        "parity does not cover two erased parts",
    );
    assert_eq!(
        reg.frag_bufs_count(),
        1,
        "buffer alive, waiting for the rest"
    );
}

#[test]
fn a_total_of_two_is_read_as_two_data_chunks() {
    // The sender sends parity only with two or more parts, so it NEVER produces
    // `total == 2`: one part gives total = 1, two give total = 3. So total == 2 can
    // only come from a sender without parity, and it must be read the old way — otherwise
    // half of someone else's message would silently go into 'redundancy'.
    let mut reg = GroupRegistry::new();
    let source = [7u8; ADDRESS_LEN];
    assert_eq!(
        reg.record_fragment(source, &frag(0, 2, b"AAAA"), 1_000),
        None
    );
    let out = reg.record_fragment(source, &frag(1, 2, b"BB"), 1_000);
    assert_eq!(out, Some(b"AAAABB".to_vec()));
}

#[test]
fn a_single_chunk_message_carries_no_parity() {
    let mut reg = GroupRegistry::new();
    let source = [7u8; ADDRESS_LEN];
    let out = reg.record_fragment(source, &frag(0, 1, b"whole"), 1_000);
    assert_eq!(out, Some(b"whole".to_vec()));
}

#[test]
fn gc_expired_pending_returns_expired_entries() {
    let me = PrivateIdentity::generate();
    let bob_dest = [3u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().expect("open store");
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&me, &[bob_dest], &mut store, 1_000)
        .expect("create_group");
    // Before the TTL expires — the pending entry is present.
    let expired = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS - 1);
    assert!(expired.is_empty());
    assert_eq!(reg.pending_count(), 1);
    // After the TTL expires — the pending entry is removed and returned.
    let expired = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].0, bob_dest);
    assert_eq!(expired[0].1, gid);
    assert_eq!(reg.pending_count(), 0);
}

// ===== GROUP-FS F8 S1 unit tests =====

#[test]
fn encode_decode_entry_blob_roundtrip_with_map() {
    let mut map = HashMap::new();
    map.insert([1u8; ADDRESS_LEN], vec![0xAA; 32]);
    map.insert([2u8; ADDRESS_LEN], vec![0xBB; 32]);
    let session_stub = b"opaque-session-snapshot-bytes";
    let blob = encode_entry_blob(
        session_stub,
        &map,
        &BlockTable::new(),
        None,
        Openness::Closed,
        None,
    );
    let (sb, m, b, o, _op, _) = decode_entry_blob(&blob).expect("decode");
    assert_eq!(sb, session_stub);
    assert_eq!(m.len(), 2);
    assert_eq!(m.get(&[1u8; ADDRESS_LEN]), Some(&vec![0xAA; 32]));
    assert_eq!(m.get(&[2u8; ADDRESS_LEN]), Some(&vec![0xBB; 32]));
    assert!(b.is_empty(), "no F10 blocked entries");
    assert!(o.is_none(), "owner_dest_hash=None when not supplied");
}

#[test]
fn encode_decode_entry_blob_roundtrip_empty_map() {
    let session_stub = b"empty-map-snapshot";
    let blob = encode_entry_blob(
        session_stub,
        &HashMap::new(),
        &BlockTable::new(),
        None,
        Openness::Closed,
        None,
    );
    let (sb, m, b, o, _op, _) = decode_entry_blob(&blob).expect("decode");
    assert_eq!(sb, session_stub);
    assert!(m.is_empty());
    assert!(b.is_empty());
    assert!(o.is_none());
}

#[test]
fn decode_entry_blob_falls_back_to_legacy_raw_snapshot() {
    // Legacy F4–F6 format: raw bytes without a header. The decoder must
    // return the raw bytes as session_blob, map=empty (carry-friendly, without a
    // forced migration of dev states).
    let legacy = b"legacy-raw-session-without-magic";
    let (sb, m, b, o, _op, _) = decode_entry_blob(legacy).expect("legacy fallback");
    assert_eq!(sb, legacy);
    assert!(m.is_empty());
    assert!(b.is_empty());
    assert!(o.is_none(), "legacy raw blob ⇒ owner=None");
}

#[test]
fn decode_entry_blob_rejects_truncated_v1() {
    // Magic is present, but the payload is truncated → Err.
    let mut bad = ENTRY_BLOB_MAGIC_V1.to_vec();
    bad.extend_from_slice(&[0u8; 2]); // n: only 2 bytes instead of 4
    let res = decode_entry_blob(&bad);
    assert!(res.is_err(), "truncated v1 → Err");
}

// ===== F10 S1 entry_blob v2 + block/unblock unit tests =====

#[test]
fn f10_encode_decode_entry_blob_v2_roundtrip_with_blocked() {
    let mut map = HashMap::new();
    map.insert([1u8; ADDRESS_LEN], vec![0xAA; 32]);
    // S6c: blocked = BlockTable (LWW); here both are blocked with ts.
    let mut blocked = BlockTable::new();
    blocked.insert([9u8; ADDRESS_LEN], (true, 5.0));
    blocked.insert([3u8; ADDRESS_LEN], (true, 7.0));
    let session_stub = b"v4-snapshot";
    let blob = encode_entry_blob(session_stub, &map, &blocked, None, Openness::Closed, None);
    assert!(
        blob.starts_with(ENTRY_BLOB_MAGIC_V9),
        "encode writes the V9 magic (TASK-3)"
    );
    let (sb, m, b, _o, _op, _) = decode_entry_blob(&blob).expect("decode");
    assert_eq!(sb, session_stub);
    assert_eq!(m.len(), 1);
    assert_eq!(b.len(), 2);
    assert_eq!(
        b.get(&[3u8; ADDRESS_LEN]),
        Some(&(true, 7.0)),
        "blocked+ts round-trip"
    );
    assert_eq!(b.get(&[9u8; ADDRESS_LEN]), Some(&(true, 5.0)));
}

#[test]
fn f10_decode_v1_blob_has_empty_blocked() {
    // Forward compat: a V1 blob without the F10 section is read as blocked=empty.
    let mut map = HashMap::new();
    map.insert([5u8; ADDRESS_LEN], vec![0xCC; 16]);
    // Build a v1 blob by hand (encode writes V2, to emulate legacy).
    let mut v1 = ENTRY_BLOB_MAGIC_V1.to_vec();
    v1.extend_from_slice(&1u32.to_be_bytes()); // n_map=1
    v1.extend_from_slice(&[5u8; ADDRESS_LEN]);
    v1.extend_from_slice(&16u32.to_be_bytes());
    v1.extend_from_slice(&[0xCC; 16]);
    let session_stub = b"v1-snapshot-bytes";
    v1.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
    v1.extend_from_slice(session_stub);
    let (sb, m, b, o, _op, _) = decode_entry_blob(&v1).expect("decode v1");
    assert_eq!(sb, session_stub);
    assert_eq!(m.len(), 1);
    assert!(b.is_empty(), "v1 blocked = empty by definition");
    assert!(o.is_none(), "v1 ⇒ owner=None (legacy)");
    let _ = map;
}

// ===== SEC-1 P1 entry_blob V3 + owner_dest_hash unit tests =====

#[test]
fn sec1_encode_decode_entry_blob_v3_roundtrip_with_owner() {
    let session_stub = b"v4-with-owner";
    let owner = Some([0x7Fu8; ADDRESS_LEN]);
    let blob = encode_entry_blob(
        session_stub,
        &HashMap::new(),
        &BlockTable::new(),
        owner,
        Openness::Closed,
        None,
    );
    assert!(blob.starts_with(ENTRY_BLOB_MAGIC_V9));
    let (sb, _m, _b, o, _op, _) = decode_entry_blob(&blob).expect("decode v9");
    assert_eq!(sb, session_stub);
    assert_eq!(o, owner, "owner_dest_hash round-trip");
}

#[test]
fn sec1_decode_v2_blob_has_owner_none() {
    // V2 blob (pre-SEC-1) — the decoder returns owner=None for fail-closed.
    let mut v2 = ENTRY_BLOB_MAGIC_V2.to_vec();
    v2.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
    v2.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
    let session_stub = b"v2-snapshot";
    v2.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
    v2.extend_from_slice(session_stub);
    let (sb, _m, _b, o, _op, _) = decode_entry_blob(&v2).expect("decode v2");
    assert_eq!(sb, session_stub);
    assert!(o.is_none(), "V2 ⇒ owner=None (legacy fail-closed)");
}

// ===== GROUP-ROLES entry_blob: openness (V8) and legacy role sections =====

#[test]
fn entry_blob_v8_round_trips_owner_and_openness() {
    let mut map = HashMap::new();
    map.insert([0x20; ADDRESS_LEN], vec![0xAB; 8]);
    let session_stub = b"v8-snapshot";
    let blob = encode_entry_blob(
        session_stub,
        &map,
        &BlockTable::new(),
        Some([0x10; ADDRESS_LEN]),
        Openness::Open,
        None,
    );
    assert!(blob.starts_with(ENTRY_BLOB_MAGIC_V9));
    let (sb, m, _b, o, op, _) = decode_entry_blob(&blob).expect("decode v9");
    assert_eq!(sb, session_stub);
    assert_eq!(m, map);
    assert_eq!(o, Some([0x10; ADDRESS_LEN]));
    assert_eq!(op, Openness::Open, "openness round-trip");
}

/// The sole voucher round-trips through V9, a V8 blob decodes
/// without one, and no strict prefix of a V9 blob decodes.
#[test]
fn entry_blob_v9_carries_the_sole_voucher() {
    let session_stub = b"v9-snapshot";
    let voucher = [0x44u8; 32];
    let v9 = encode_entry_blob(
        session_stub,
        &HashMap::new(),
        &BlockTable::new(),
        Some([0x10; ADDRESS_LEN]),
        Openness::Closed,
        Some(&voucher),
    );
    let (sb, _m, _b, o, _op, sole) = decode_entry_blob(&v9).expect("decode v9");
    assert_eq!(sb, session_stub);
    assert_eq!(o, Some([0x10; ADDRESS_LEN]));
    assert_eq!(
        sole.as_deref(),
        Some(voucher.as_slice()),
        "voucher round-trip"
    );

    let decoded_truncations: Vec<usize> = (ENTRY_BLOB_MAGIC_V9.len()..v9.len())
        .filter(|len| decode_entry_blob(&v9[..*len]).is_ok())
        .collect();
    assert!(
        decoded_truncations.is_empty(),
        "v9 blob prefixes of these lengths decoded: {decoded_truncations:?}",
    );

    // A V8 blob is the V9 layout with no voucher byte.
    let none = encode_entry_blob(
        session_stub,
        &HashMap::new(),
        &BlockTable::new(),
        Some([0x10; ADDRESS_LEN]),
        Openness::Closed,
        None,
    );
    let tail = 4 + session_stub.len();
    let mut v8 = ENTRY_BLOB_MAGIC_V8.to_vec();
    v8.extend_from_slice(&none[ENTRY_BLOB_MAGIC_V9.len()..none.len() - tail - 1]);
    v8.extend_from_slice(&none[none.len() - tail..]);
    let (sb, _m, _b, o, _op, sole) = decode_entry_blob(&v8).expect("decode v8");
    assert_eq!(sb, session_stub);
    assert_eq!(o, Some([0x10; ADDRESS_LEN]));
    assert!(sole.is_none(), "V8 carries no voucher");
}

/// A V7 blob decodes with its role table and certificate state
/// stepped over, and no strict prefix of it decodes.
#[test]
fn entry_blob_v7_decodes_past_the_role_and_certificate_state() {
    let session_stub = b"v7-certs-snapshot";
    let v8 = encode_entry_blob(
        session_stub,
        &HashMap::new(),
        &BlockTable::new(),
        Some([0x10; ADDRESS_LEN]),
        Openness::Open,
        None,
    );
    // The encoder writes V9: drop its empty voucher byte to get the V8
    // prefix V7 shares.
    let tail = 4 + session_stub.len();
    let mut v7 = ENTRY_BLOB_MAGIC_V7.to_vec();
    v7.extend_from_slice(&v8[ENTRY_BLOB_MAGIC_V9.len()..v8.len() - tail - 1]);
    v7.extend_from_slice(&1u32.to_be_bytes()); // n_roles=1
    v7.extend_from_slice(&[0x21; ADDRESS_LEN]);
    v7.push(Role::Admin.to_u8());
    v7.extend_from_slice(&1_700_000_000.5f64.to_bits().to_le_bytes());
    v7.push(1); // own certificate present
    v7.extend_from_slice(&[0x5A; V7_ROLE_CERT_LEN]);
    v7.extend_from_slice(&2u32.to_be_bytes()); // n_pending=2
    v7.extend_from_slice(&[0x31; ADDRESS_LEN]);
    v7.extend_from_slice(&[0x32; ADDRESS_LEN]);
    v7.extend_from_slice(&v8[v8.len() - tail..]);

    let (sb, _m, _b, o, op, _) = decode_entry_blob(&v7).expect("decode v7");
    assert_eq!(sb, session_stub);
    assert_eq!(o, Some([0x10; ADDRESS_LEN]));
    assert_eq!(op, Openness::Open);

    let decoded_truncations: Vec<usize> = (ENTRY_BLOB_MAGIC_V7.len()..v7.len())
        .filter(|len| decode_entry_blob(&v7[..*len]).is_ok())
        .collect();
    assert!(
        decoded_truncations.is_empty(),
        "v7 blob prefixes of these lengths decoded: {decoded_truncations:?}",
    );
}

#[test]
fn roles_s1_v3_blob_decodes_as_closed() {
    // A hand-built V3 blob: owner=X, map={A,B}. It decodes with
    // openness=Closed; roles are no longer synthesized.
    let owner = [0x7A; ADDRESS_LEN];
    let a = [0x01; ADDRESS_LEN];
    let b = [0x02; ADDRESS_LEN];
    let mut v3 = ENTRY_BLOB_MAGIC_V3.to_vec();
    v3.extend_from_slice(&2u32.to_be_bytes()); // n_map=2
    for dh in [a, b] {
        v3.extend_from_slice(&dh);
        v3.extend_from_slice(&4u32.to_be_bytes());
        v3.extend_from_slice(&[0xCC; 4]);
    }
    v3.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
    v3.push(1u8); // owner_present=1
    v3.extend_from_slice(&owner);
    let session_stub = b"v3-migrate-snapshot";
    v3.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
    v3.extend_from_slice(session_stub);

    let (sb, m, _b, o, op, _) = decode_entry_blob(&v3).expect("decode v3");
    assert_eq!(sb, session_stub);
    assert_eq!(m.len(), 2);
    assert_eq!(o, Some(owner));
    assert_eq!(op, Openness::Closed, "migration ⇒ Closed by default");
}

#[test]
fn roles_s1_v4_role_section_is_stepped_over() {
    // A V4 role section, reserved role byte included, is read past and
    // discarded: the blob still decodes to its session.
    let mut v4 = ENTRY_BLOB_MAGIC_V4.to_vec();
    v4.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
    v4.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
    v4.push(0u8); // owner_present=0
    v4.push(Openness::Closed.to_u8()); // openness
    v4.extend_from_slice(&2u32.to_be_bytes()); // n_roles=2
    v4.extend_from_slice(&[0x55; ADDRESS_LEN]);
    v4.push(3u8); // reserved/unknown → skip
    v4.extend_from_slice(&[0x66; ADDRESS_LEN]);
    v4.push(Role::Admin.to_u8()); // known → kept
    let session_stub = b"fwd-compat";
    v4.extend_from_slice(&(session_stub.len() as u32).to_be_bytes());
    v4.extend_from_slice(session_stub);

    let (sb, _m, _b, _o, _op, _) = decode_entry_blob(&v4).expect("decode v4 fwd");
    assert_eq!(sb, session_stub);
}

#[test]
fn roles_s1_v4_rejects_truncated_role_entry() {
    // n_roles=1, but the record is truncated (no role byte) → Err.
    let mut bad = ENTRY_BLOB_MAGIC_V4.to_vec();
    bad.extend_from_slice(&0u32.to_be_bytes()); // n_map=0
    bad.extend_from_slice(&0u32.to_be_bytes()); // n_blocked=0
    bad.push(0u8); // owner_present=0
    bad.push(0u8); // openness=Closed
    bad.extend_from_slice(&1u32.to_be_bytes()); // n_roles=1
    bad.extend_from_slice(&[0x55; 16]); // dest_hash, but the role byte is missing
    assert!(
        decode_entry_blob(&bad).is_err(),
        "truncated role entry → Err"
    );
}

#[test]
fn f10_block_unblock_persists_through_save_cas() {
    // E2E (S6c): owner block(X) → reload row → blob V6 carries (X→true).
    // unblock(X, ts>) → reload → (X→false) tombstone (NOT empty). Via the blob.
    let alice = PrivateIdentity::generate();
    let target = [42u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&alice, &[], &mut store, 1_000)
        .expect("create_group");
    let owner_dest = reg.group_owner_dest_hash(&gid).expect("owner pin");

    assert!(!reg.is_blocked(&gid, &target));
    let added = reg
        .apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            true,
            1_000.0,
            &mut store,
        )
        .expect("block ok");
    assert_eq!(added, Some(true), "first block ⇒ Some(true)");
    assert!(reg.is_blocked(&gid, &target));

    // Idempotent repeat of the same state at a newer ts ⇒ ts bump without an event (None).
    let added2 = reg
        .apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            true,
            1_001.0,
            &mut store,
        )
        .expect("block ok 2");
    assert_eq!(
        added2, None,
        "repeated block (same state) ⇒ None (no event)"
    );
    assert!(reg.is_blocked(&gid, &target), "still blocked");

    // Reload via decode_entry_blob — we check the persist (blob V6 byte-level).
    let row = store
        .mls_group_load(&gid)
        .expect("load")
        .expect("row exists");
    let (_, _, blocked, _, _, _) = decode_entry_blob(&row.blob).expect("decode row");
    assert_eq!(
        blocked.get(&target).map(|(b, _)| *b),
        Some(true),
        "blocked=true persisted in blob V6"
    );

    // Unblock (newer ts ⇒ dominates).
    let removed = reg
        .apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            false,
            2_000.0,
            &mut store,
        )
        .expect("unblock ok");
    assert_eq!(removed, Some(false), "unblock state change ⇒ Some(false)");
    assert!(!reg.is_blocked(&gid, &target));

    let row2 = store.mls_group_load(&gid).unwrap().unwrap();
    let (_, _, blocked2, _, _, _) = decode_entry_blob(&row2.blob).expect("decode row2");
    assert_eq!(
        blocked2.get(&target).map(|(b, _)| *b),
        Some(false),
        "unblock = (false, ts) tombstone, NOT a deletion (needed for LWW)"
    );
}

#[test]
fn f10_block_unknown_group_errors() {
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let res = reg.apply_member_block(
        b"never-exists",
        &[0u8; ADDRESS_LEN],
        &[0u8; ADDRESS_LEN],
        &[1u8; ADDRESS_LEN],
        true,
        1.0,
        &mut store,
    );
    assert!(matches!(res, Err(MemberBlockReject::UnknownGroup)));
}

// ---- GROUP-ROLES S6c: apply_member_block authz + LWW convergence ----

#[test]
fn member_block_forge_by_member_fail_closed() {
    // A non-owner/non-admin (default Member) is NOT allowed to block (can(Kick) false).
    let (_o, mut reg, mut store, gid, _owner_dest, _member_dest) = roles_setup();
    let forger = [0x99u8; ADDRESS_LEN]; // not in role_table ⇒ Member
    let victim = [0x55u8; ADDRESS_LEN];
    let res = reg.apply_member_block(&gid, &forger, &forger, &victim, true, 1_000.0, &mut store);
    assert!(matches!(res, Err(MemberBlockReject::NotAuthorized)));
    assert!(!reg.is_blocked(&gid, &victim), "forgery not applied");
}

#[test]
fn member_block_replay_and_stale_dropped() {
    // S6c LWW: block@1000 applies; replay@1000 (≤ stored) → None without a
    // change; unblock@999 (stale, < stored) → None, stays blocked.
    let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
    let target = [0x77u8; ADDRESS_LEN];
    assert_eq!(
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            true,
            1_000.0,
            &mut store
        )
        .unwrap(),
        Some(true)
    );
    // Replay of the same block@1000: equal ts, same state ⇒ does not dominate
    // (the tiebreak requires block && !stored_blocked — here stored is already true).
    assert_eq!(
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            true,
            1_000.0,
            &mut store
        )
        .unwrap(),
        None,
        "replay block@equal-ts ⇒ None"
    );
    // Stale unblock@999 (< stored 1000) ⇒ dropped, stays blocked.
    assert_eq!(
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            false,
            999.0,
            &mut store
        )
        .unwrap(),
        None,
        "stale unblock ⇒ None"
    );
    assert!(
        reg.is_blocked(&gid, &target),
        "stale unblock did not unblock"
    );
}

#[test]
fn own_unblock_in_the_same_millisecond_as_the_block_takes_effect() {
    // `GROUP-BLOCK-SAME-MS-UNBLOCK-LOST`: the local admin blocks and then
    // unblocks within one clock millisecond. On an equal ts the tiebreak
    // keeps the block, so the unblock must be stamped past the stored ts.
    let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
    let target = [0x72u8; ADDRESS_LEN];
    let now = 1_000.0;
    let block_ts = reg.own_member_block_ts(&gid, &target, now);
    reg.apply_member_block(
        &gid,
        &owner_dest,
        &owner_dest,
        &target,
        true,
        block_ts,
        &mut store,
    )
    .unwrap();
    let unblock_ts = reg.own_member_block_ts(&gid, &target, now);
    assert!(unblock_ts > block_ts, "the next own action must dominate");
    assert_eq!(
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            false,
            unblock_ts,
            &mut store
        )
        .unwrap(),
        Some(false),
        "the own unblock in the same millisecond must apply"
    );
    assert!(!reg.is_blocked(&gid, &target));
}

#[test]
fn member_block_converges_regardless_of_arrival_order() {
    // Two nodes apply block@1000 and unblock@2000 in a DIFFERENT order —
    // the final state is identical (LWW: unblock@2000 dominates).
    let target = [0x33u8; ADDRESS_LEN];
    let mk = || {
        let (_o, reg, store, gid, owner_dest, _m) = roles_setup();
        (reg, store, gid, owner_dest)
    };
    // Node A: block then unblock.
    let (mut ra, mut sa, ga, oda) = mk();
    ra.apply_member_block(&ga, &oda, &oda, &target, true, 1_000.0, &mut sa)
        .unwrap();
    ra.apply_member_block(&ga, &oda, &oda, &target, false, 2_000.0, &mut sa)
        .unwrap();
    // Node B: unblock then block (reverse arrival order).
    let (mut rb, mut sb, gb, odb) = mk();
    rb.apply_member_block(&gb, &odb, &odb, &target, false, 2_000.0, &mut sb)
        .unwrap();
    rb.apply_member_block(&gb, &odb, &odb, &target, true, 1_000.0, &mut sb)
        .unwrap();
    // Convergence: both unblocked (unblock@2000 won).
    assert!(!ra.is_blocked(&ga, &target));
    assert!(!rb.is_blocked(&gb, &target));
}

#[test]
fn member_block_equal_ts_block_wins_tiebreak() {
    // Fail-secure tiebreak: at equal ts, block (true) overrides unblock.
    let (_o, mut reg, mut store, gid, owner_dest, _m) = roles_setup();
    let target = [0x44u8; ADDRESS_LEN];
    // First unblock@1500 (dominates the baseline 0.0 ⇒ tombstone false).
    reg.apply_member_block(
        &gid,
        &owner_dest,
        &owner_dest,
        &target,
        false,
        1_500.0,
        &mut store,
    )
    .unwrap();
    assert!(!reg.is_blocked(&gid, &target));
    // block@1500 (equal ts) ⇒ block overrides (true && !stored_false).
    assert_eq!(
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_dest,
            &target,
            true,
            1_500.0,
            &mut store
        )
        .unwrap(),
        Some(true),
        "equal-ts block wins"
    );
    assert!(reg.is_blocked(&gid, &target));
}

#[test]
fn f10_is_blocked_unknown_group_false() {
    let reg = GroupRegistry::new();
    assert!(!reg.is_blocked(b"missing", &[0u8; ADDRESS_LEN]));
}

#[test]
fn remove_member_unknown_dest_hash_errors() {
    // The owner creates a group with a pending invite for bob, but handle_kp_response
    // has not been called yet ⇒ dest_hash_map is empty ⇒ remove_member(bob) =
    // Err(NotInMap). This is the owner-only restriction: the map is filled
    // only when the KP exchange has actually happened.
    let me = PrivateIdentity::generate();
    let bob_dest = [7u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().expect("open store");
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&me, &[bob_dest], &mut store, 1_000)
        .expect("create_group");
    let res = reg.remove_member(&me, &gid, bob_dest, &mut store);
    assert!(res.is_err(), "not yet an added member (only pending) → Err");
}

#[test]
fn remove_member_unknown_group_errors() {
    let me = PrivateIdentity::generate();
    let mut store = min_store::Store::open_in_memory().expect("open store");
    let mut reg = GroupRegistry::new();
    let res = reg.remove_member(&me, b"never-exists", [0u8; ADDRESS_LEN], &mut store);
    assert!(res.is_err(), "unknown group_id → Err");
}

/// Another writer moves the stored row on, so the next CAS save is
/// refused with an error that is not `Locked`.
fn move_row_behind_the_entry(store: &mut min_store::Store, gid: &[u8]) {
    let row = store.mls_group_load(gid).unwrap().expect("the group row");
    store
        .mls_group_save_cas(
            gid,
            &row.credential_pk,
            &row.blob,
            row.epoch,
            row.previous_membership,
            row.version,
        )
        .unwrap();
}

/// TASK-276 acceptance #2: a save refused after the Add leaves the epoch
/// where it was and the invite still owed. Before, RAM moved to the next
/// epoch with a Commit and Welcome nobody was sent.
#[test]
fn a_failed_save_undoes_the_add() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .expect("create_group");
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let epoch = alice_reg.session(&gid).unwrap().current_epoch();
    move_row_behind_the_entry(&mut alice_store, &gid);

    let res = alice_reg.handle_kp_response(bob_dest, &bob_kp, &mut alice_store);
    assert!(matches!(res, Err(GroupRegistryError::Store(_))), "{res:?}");
    assert_eq!(alice_reg.session(&gid).unwrap().current_epoch(), epoch);
    assert_eq!(alice_reg.pending_count(), 1, "the invite is still owed");
}

/// TASK-276: the same for a Remove.
#[test]
fn a_failed_save_undoes_the_remove() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .expect("create_group");
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("kp_resp ok")
        .expect("some out");
    let epoch = alice_reg.session(&gid).unwrap().current_epoch();
    move_row_behind_the_entry(&mut alice_store, &gid);

    let res = alice_reg.remove_member(&alice, &gid, bob_dest, &mut alice_store);
    assert!(matches!(res, Err(GroupRegistryError::Store(_))), "{res:?}");
    assert_eq!(alice_reg.session(&gid).unwrap().current_epoch(), epoch);
    assert_eq!(
        alice_reg
            .session(&gid)
            .unwrap()
            .other_members_credentials()
            .len(),
        1,
        "Bob is still a member"
    );
}

#[test]
fn remove_member_after_add_succeeds_and_advances_epoch() {
    // Alice creates + add(Bob) via the kp exchange → map[bob_dest] = cred.
    // remove_member(bob_dest) → Ok, the epoch advances, fanout_targets
    // no longer contains Bob (1:1 → empty after remove).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .expect("create_group");

    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let kp_out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("kp_resp ok")
        .expect("some out");
    let epoch_after_add = kp_out.new_epoch;
    assert_eq!(epoch_after_add, 1, "F4 initial join → epoch 1");

    // Alice has Bob in map.
    let out = alice_reg
        .remove_member(&alice, &gid, bob_dest, &mut alice_store)
        .expect("remove ok");
    assert_eq!(out.new_epoch, 2, "epoch advanced (Remove merges)");
    assert!(
        out.fanout_targets.is_empty(),
        "1:1 after remove → 0 fanout-targets"
    );
    assert_eq!(out.removed_dest_hash, bob_dest);

    // Repeated remove → Err (the map no longer contains bob_dest).
    let again = alice_reg.remove_member(&alice, &gid, bob_dest, &mut alice_store);
    assert!(again.is_err(), "repeated remove is idempotently Err");
}

#[test]
fn remove_member_forward_secrecy_old_session_cannot_decrypt_new() {
    // Alice creates + add(Bob) → epoch 1. Alice removes Bob → Alice
    // epoch 2; Bob's session **stays on epoch 1** (he did not receive the
    // commit in this unit test — there is no wire stub). Alice encrypts a new
    // message on epoch 2 → Bob.decrypt must FAIL. This is forward
    // secrecy: a member removed from the group does not decrypt
    // subsequent traffic.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let kp_out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    let _ = bob_reg
        .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
        .unwrap();

    // Alice removes Bob.
    let _ = alice_reg
        .remove_member(&alice, &gid, bob_dest, &mut alice_store)
        .expect("remove ok");

    // Alice encrypts a new message on epoch=2.
    let ct = alice_reg
        .session_mut(&gid)
        .unwrap()
        .encrypt(b"post-remove-secret")
        .expect("alice encrypt epoch 2");

    // Bob (still on epoch=1) decrypt FAILs.
    let res = bob_reg.session_mut(&gid).unwrap().decrypt(&ct);
    assert!(
        res.is_err(),
        "forward secrecy: Bob (old epoch) does NOT decrypt Alice's message (new epoch)"
    );
}

#[test]
fn remove_member_backward_remaining_rejects_old_epoch_from_removed() {
    // The same setup. Bob (on epoch=1) sends an application msg → Alice
    // (on epoch=2) rejects. This is the backward direction: even if the attacker kept an
    // old session, his attempts to write to the group after the remove are
    // discarded by the current-epoch members.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let kp_out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    let _ = bob_reg
        .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
        .unwrap();

    let _ = alice_reg
        .remove_member(&alice, &gid, bob_dest, &mut alice_store)
        .expect("remove ok");

    // Bob (stale epoch=1) encrypt.
    let ct_stale = bob_reg
        .session_mut(&gid)
        .unwrap()
        .encrypt(b"stale-epoch-attack")
        .expect("bob encrypt on stale epoch");

    // Alice reject (epoch mismatch + removed leaf).
    let res = alice_reg.session_mut(&gid).unwrap().decrypt(&ct_stale);
    assert!(
        res.is_err(),
        "backward: Alice rejects an app message from removed Bob on the old epoch"
    );
}

#[test]
fn leave_group_drops_state_and_returns_targets() {
    // Alice creates + add(Bob) → epoch 1. Alice leave_group → returns
    // fanout_targets with Bob's credential; the local state is dropped; the row is deleted.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let _ = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    // Save Bob's credential for comparison.
    let bob_cred = alice_reg
        .session_mut(&gid)
        .unwrap()
        .other_members_credentials()
        .first()
        .cloned()
        .expect("bob in group");

    // Leave.
    let out = alice_reg
        .leave_group(&gid, &mut alice_store)
        .expect("leave ok");
    assert_eq!(out.fanout_targets.len(), 1);
    assert_eq!(out.fanout_targets[0], bob_cred);

    // The local state is gone.
    assert!(!alice_reg.am_member_of(&gid), "local entry dropped");
    assert!(alice_reg.session_mut(&gid).is_none());

    // F9 tombstone: the row is kept, the blob is empty, previous_membership=true.
    let row = alice_store
        .mls_group_load(&gid)
        .expect("load")
        .expect("row remained a tombstone");
    assert!(row.blob.is_empty(), "blob zeroized after leave");
    assert!(row.previous_membership, "previous_membership=true sticky");

    // Repeated leave → Err (the in-memory entry is already dropped).
    let again = alice_reg.leave_group(&gid, &mut alice_store);
    assert!(
        again.is_err(),
        "repeated leave is Err (entry already dropped)"
    );
}

#[test]
fn leave_group_unknown_returns_err() {
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let res = reg.leave_group(b"never-exists", &mut store);
    assert!(res.is_err());
}

#[test]
fn entry_blob_persists_dest_hash_map_in_store() {
    // Proof that F8 persistence lives: after handle_kp_response the
    // map is updated; the raw blob in mls_groups contains ENTRY_MAGIC_V1
    // + dest_hash → cred, which decode returns correctly.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_reg = GroupRegistry::new();
    let mut alice_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .expect("create_group");
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let _ = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some");

    let row = alice_store
        .mls_group_load(&gid)
        .expect("load")
        .expect("row exists");
    // Encode writes the V9 magic (V8 plus the sole voucher).
    assert!(
        row.blob.starts_with(ENTRY_BLOB_MAGIC_V9),
        "the blob starts with ENTRY_BLOB_MAGIC_V9"
    );
    let (_, map, _, _, _, _) = decode_entry_blob(&row.blob).expect("decode");
    assert_eq!(map.len(), 1, "alice persisted exactly 1 entry (bob)");
    assert!(map.contains_key(&bob_dest), "bob_dest → credential");
    // Roles come from the group state: bob is a Member, alice the Owner.
    let alice_dest = my_lxmf_dest_hash_for_owner(&alice);
    assert_eq!(alice_reg.role_of(&gid, &bob_dest), Some(Role::Member));
    assert_eq!(alice_reg.role_of(&gid, &alice_dest), Some(Role::Owner));
}

// ===== F9 S1 unit tests =====

#[test]
fn f9_leave_creates_tombstone_blob_empty_prev_true() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let _ = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    let row_before = alice_store
        .mls_group_load(&gid)
        .unwrap()
        .expect("row exists pre-leave");
    assert!(
        !row_before.blob.is_empty(),
        "blob non-empty while in the group"
    );
    assert!(!row_before.previous_membership, "prev=false before leave");

    alice_reg.leave_group(&gid, &mut alice_store).unwrap();

    let row_after = alice_store
        .mls_group_load(&gid)
        .unwrap()
        .expect("tombstone remained");
    assert!(row_after.blob.is_empty(), "blob=&[] tombstone");
    assert!(row_after.previous_membership, "prev=true sticky");
    assert!(
        row_after.version > row_before.version,
        "version incremented atomically via save_cas"
    );
}

#[test]
fn f9_welcome_fresh_join_sets_prev_false() {
    // Control: the first Welcome (no prior row) → prev=false, expected=0.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let kp_out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
        .unwrap();

    let bob_row = bob_store
        .mls_group_load(&gid)
        .unwrap()
        .expect("bob row exists");
    assert!(
        !bob_row.previous_membership,
        "fresh join: prev=false (never was in the group)"
    );
}

#[test]
fn f9_welcome_after_leave_preserves_prev_true() {
    // Sticky semantics: Bob joins → leaves (tombstone prev=true).
    // Alice (per the F9 plan — reacts to min:mls_left via node_loop by
    // calling remove_member; here we simulate this with a direct remove_member,
    // since this is a GroupRegistry unit test, not node_loop) → re-invites Bob
    // (a new KP) → Bob handle_welcome → row.prev stays true.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    // Round 1: create + invite + welcome.
    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let kp_out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
        .unwrap();

    // Bob leaves → tombstone prev=true.
    bob_reg.leave_group(&gid, &mut bob_store).unwrap();
    let row_post_leave = bob_store.mls_group_load(&gid).unwrap().expect("tombstone");
    assert!(row_post_leave.previous_membership);
    let leave_version = row_post_leave.version;

    // Alice reacts to min:mls_left = remove Bob from her side
    // (frees Bob's leaf slot; openmls would otherwise reject a duplicate
    // signature key on the repeated add_member).
    alice_reg
        .remove_member(&alice, &gid, bob_dest, &mut alice_store)
        .unwrap();

    // Round 2: Alice re-invites Bob.
    alice_reg
        .register_pending_invite(&alice, &gid, bob_dest, 2_000)
        .unwrap();
    let bob_kp2 = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let kp_out2 = alice_reg
        .handle_kp_response(bob_dest, &bob_kp2, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(&bob, &kp_out2.welcome_bytes, None, &mut bob_store)
        .unwrap();

    let row_post_rejoin = bob_store.mls_group_load(&gid).unwrap().expect("rejoin row");
    assert!(
        row_post_rejoin.previous_membership,
        "rejoin sticky: prev=true PRESERVED"
    );
    assert!(
        !row_post_rejoin.blob.is_empty(),
        "blob non-empty after rejoin"
    );
    assert!(
        row_post_rejoin.version > leave_version,
        "version advanced after rejoin (CAS expected=leave_version)"
    );
}

#[test]
fn f9_welcome_after_leave_group_id_preserved() {
    // F9 group_id preservation: the rejoin uses the same group_id as
    // the first join — the old local history (a different mechanism) will
    // link. Here — a point assert of byte-equal gid pre/post.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest: [u8; ADDRESS_LEN] = bob.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let kp_out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    let out1 = bob_reg
        .handle_welcome(&bob, &kp_out.welcome_bytes, None, &mut bob_store)
        .unwrap();

    bob_reg.leave_group(&gid, &mut bob_store).unwrap();
    alice_reg
        .remove_member(&alice, &gid, bob_dest, &mut alice_store)
        .unwrap();

    alice_reg
        .register_pending_invite(&alice, &gid, bob_dest, 2_000)
        .unwrap();
    let bob_kp2 = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let kp_out2 = alice_reg
        .handle_kp_response(bob_dest, &bob_kp2, &mut alice_store)
        .unwrap()
        .unwrap();
    let out2 = bob_reg
        .handle_welcome(&bob, &kp_out2.welcome_bytes, None, &mut bob_store)
        .unwrap();

    assert_eq!(
        out1.group_id, gid,
        "first join group_id == the one being created"
    );
    assert_eq!(out2.group_id, gid, "rejoin group_id == the original one");
}

// ===== GROUP-FS F10 S4: QR-invite token =====

#[test]
fn f10_generate_invite_token_then_consume_returns_gid() {
    let alice = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[], &mut alice_store, 1_000)
        .unwrap();
    let token = alice_reg.generate_invite_token(&gid, 1_000).expect("token");
    assert_eq!(alice_reg.pending_qr_token_count(), 1);
    // One-shot consume → returns group_id.
    let got = alice_reg
        .consume_invite_token(&token, 2_000)
        .expect("consume");
    assert_eq!(got, gid);
    // A second consume of the same token → None (consumed).
    assert!(alice_reg.consume_invite_token(&token, 2_000).is_none());
    assert_eq!(alice_reg.pending_qr_token_count(), 0);
}

// ===== GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: commit gate =====

/// The owner binding lives in the GroupContext extensions, so a commit
/// that touches them is refused whoever signs it: no role may rename the
/// owner. A synthetic summary with no Add and no Remove isolates the rule
/// from the Invite and Kick checks.
#[test]
fn commit_touching_group_context_extensions_is_unauthorized_for_every_role() {
    let ctx = GroupCtx {
        openness: Openness::Closed,
        kind: GroupKind::Group,
    };
    let commit = |touches_gce: bool| min_ratchet::CommitAuthInfo {
        committer: vec![1; 32],
        added: Vec::new(),
        removed: Vec::new(),
        self_removed: Vec::new(),
        committer_signature_key: vec![1; 32],
        touches_gce,
        sender_is_member: true,
        proposals_on_allow_list: true,
        facts: None,
    };
    let any_target = |_: &[u8]| Role::Member;
    let roles = [Role::Owner, Role::Admin, Role::Member];

    let refused_plain: Vec<Role> = roles
        .into_iter()
        .filter(|role| authorize_commit(&commit(false), *role, ctx, any_target, None).is_err())
        .collect();
    assert!(
        refused_plain.is_empty(),
        "control: a commit with no Add, Remove or GCE is refused for {refused_plain:?}",
    );
    let allowed_gce: Vec<Role> = roles
        .into_iter()
        .filter(|role| authorize_commit(&commit(true), *role, ctx, any_target, None).is_ok())
        .collect();
    assert!(
        allowed_gce.is_empty(),
        "a GroupContextExtensions commit is authorized for {allowed_gce:?}",
    );
}

/// An external commit, and a commit carrying a proposal outside
/// {Add, Remove, GCE} or sent by a non-member, are refused whatever the
/// role. The summary has no Add, no Remove and no GCE, so the Invite and
/// Kick checks cannot be what refuses it.
#[test]
fn external_or_off_list_commit_is_unauthorized_for_every_role() {
    let ctx = GroupCtx {
        openness: Openness::Closed,
        kind: GroupKind::Group,
    };
    let commit =
        |sender_is_member: bool, proposals_on_allow_list: bool| min_ratchet::CommitAuthInfo {
            committer: vec![1; 32],
            added: Vec::new(),
            removed: Vec::new(),
            self_removed: Vec::new(),
            committer_signature_key: vec![1; 32],
            touches_gce: false,
            sender_is_member,
            proposals_on_allow_list,
            facts: None,
        };
    let any_target = |_: &[u8]| Role::Member;
    let roles = [Role::Owner, Role::Admin, Role::Member];
    let allowed = |info: &min_ratchet::CommitAuthInfo| -> Vec<Role> {
        roles
            .into_iter()
            .filter(|role| authorize_commit(info, *role, ctx, any_target, None).is_ok())
            .collect()
    };

    let control = allowed(&commit(true, true));
    assert_eq!(
        control.len(),
        roles.len(),
        "control: a member's commit on the allow-list is authorized for {control:?}",
    );
    let external = allowed(&commit(false, true));
    assert!(
        external.is_empty(),
        "an external commit is authorized for {} of {} roles: {external:?}",
        external.len(),
        roles.len(),
    );
    let off_list = allowed(&commit(true, false));
    assert!(
        off_list.is_empty(),
        "an off-list proposal is authorized for {} of {} roles: {off_list:?}",
        off_list.len(),
        roles.len(),
    );
}

/// The rows of the refusal table (`GROUP-ROLE-CERTS-V2`), read back
/// off the code. Each refusal names itself. Every row is final,
/// so none of them is a reason to queue the commit.
#[test]
fn every_refusal_names_its_design_table_row() {
    let ctx = GroupCtx {
        openness: Openness::Closed,
        kind: GroupKind::Group,
    };
    let owner_key = vec![9u8; 32];
    let base = |f: &dyn Fn(&mut min_ratchet::CommitAuthInfo)| {
        let mut info = min_ratchet::CommitAuthInfo {
            committer: vec![1; 32],
            added: Vec::new(),
            removed: Vec::new(),
            self_removed: Vec::new(),
            committer_signature_key: vec![1; 32],
            touches_gce: false,
            sender_is_member: true,
            proposals_on_allow_list: true,
            facts: None,
        };
        f(&mut info);
        info
    };
    let any_target = |_: &[u8]| Role::Member;

    // §6.5 rows 3, 4, 6, 7. Each is refused by a rule that reads no role,
    // so the verdict is the same at every role.
    let no_role_read: [(&str, CommitRefusal, min_ratchet::CommitAuthInfo); 4] = [
        (
            "row 3: sender is not a member",
            CommitRefusal::NotAMember,
            base(&|i| i.sender_is_member = false),
        ),
        (
            "row 4: proposal off the allow-list",
            CommitRefusal::OffListProposal,
            base(&|i| i.proposals_on_allow_list = false),
        ),
        (
            "row 6: touches GroupContextExtensions",
            CommitRefusal::TouchesGce,
            base(&|i| i.touches_gce = true),
        ),
        (
            "row 7: removes the binding owner",
            CommitRefusal::RemovesTheBindingOwner,
            base(&|i| i.removed = vec![vec![9u8; 32]]),
        ),
    ];
    for (row, expected, info) in &no_role_read {
        for role in [Role::Owner, Role::Admin, Role::Member] {
            assert_eq!(
                authorize_commit(info, role, ctx, any_target, Some(owner_key.as_slice())),
                Err(*expected),
                "{row}: refused the same way at {role:?}",
            );
        }
    }

    // §6.5 rows 1-2: the rules that read the committer's role.
    let add = base(&|i| i.added = vec![vec![2u8; 32]]);
    let kick = base(&|i| i.removed = vec![vec![2u8; 32]]);
    for (row, info) in [
        ("row 1: Add without Invite", &add),
        ("row 2: Remove without Kick", &kick),
    ] {
        assert_eq!(
            authorize_commit(info, Role::Member, ctx, any_target, None),
            Err(CommitRefusal::NotPermitted),
            "{row}: refused by the committer's role",
        );
        // Live control on the same summary: the refusal is about the role
        // and nothing else, so a role that may act lands it.
        assert_eq!(
            authorize_commit(info, Role::Owner, ctx, any_target, None),
            Ok(()),
            "{row}: control — an owner is authorized",
        );
    }
}

/// The quota is per epoch, so a crowd filling one epoch cannot
/// spend the slot of a link that belongs to another.
///
/// This replaces the earlier `eviction_takes_from_the_actor_holding_the_most`:
/// the rule it tested is gone, because "the busiest actor" is exactly what
/// an honest chain looks like (`group_deferred_queue_sybil`).
#[test]
fn the_quota_is_per_epoch_and_a_full_epoch_leaves_the_others_open() {
    let entry = |actor: u8, epoch: u64, seq: u8| DeferredCommit {
        commit_bytes: vec![actor, seq],
        actor_dest: [actor; ADDRESS_LEN],
        actor_identity: [actor; ADDRESS_LEN],
        actor_sign_pub: [actor; ED25519_PUB_LEN],
        epoch,
        deferred_at_ms: 0,
    };
    // A crowd of distinct actors fills epoch 7 to its quota.
    let crowded: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_EPOCH_MAX)
        .map(|i| entry(i as u8, 7, i as u8))
        .collect();
    assert!(
        !has_room_for(&crowded, 7),
        "the contested epoch is full: {} of {DEFERRED_COMMITS_PER_EPOCH_MAX}",
        crowded.len(),
    );
    assert!(
        has_room_for(&crowded, 8),
        "the next epoch of the chain is untouched by the crowd",
    );
    // Live control: one entry short of the quota and the epoch is open, so
    // the two readings above are not one constant answering twice.
    let almost: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_EPOCH_MAX - 1)
        .map(|i| entry(i as u8, 7, i as u8))
        .collect();
    assert!(has_room_for(&almost, 7), "one short of the quota is room");

    // The group cap still bounds the total, however many epochs are used.
    let spread: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_GROUP_MAX)
        .map(|i| entry(i as u8, i as u64, i as u8))
        .collect();
    assert!(
        !has_room_for(&spread, 999),
        "a full queue refuses even an epoch nobody has used",
    );
}

/// A full cap yields to time. The bucket gives up only its own
/// entries and only past [`DEFERRED_COMMIT_HOLD_MS`], the oldest first; a
/// full queue gives up any entry past the window.
#[test]
fn a_slot_held_past_the_window_yields_to_a_newcomer() {
    let entry = |seq: u8, epoch: u64, at: i64| DeferredCommit {
        commit_bytes: vec![seq],
        actor_dest: [seq; ADDRESS_LEN],
        actor_identity: [seq; ADDRESS_LEN],
        actor_sign_pub: [seq; ED25519_PUB_LEN],
        epoch,
        deferred_at_ms: at,
    };
    let t0 = 1_000;
    let bucket = || -> VecDeque<DeferredCommit> {
        (0..DEFERRED_COMMITS_PER_EPOCH_MAX)
            .map(|i| entry(i as u8, 7, t0 + i as i64))
            .collect()
    };

    let mut young = bucket();
    assert!(
        !make_room_for(&mut young, 7, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
        "inside the window a full bucket refuses",
    );
    assert_eq!(young.len(), DEFERRED_COMMITS_PER_EPOCH_MAX);

    let mut stale = bucket();
    assert!(
        make_room_for(&mut stale, 7, t0 + DEFERRED_COMMIT_HOLD_MS),
        "past the window a full bucket yields",
    );
    assert_eq!(
        stale.iter().map(|d| d.commit_bytes[0]).collect::<Vec<_>>(),
        (1..DEFERRED_COMMITS_PER_EPOCH_MAX as u8).collect::<Vec<_>>(),
        "the oldest entry yielded, and only it",
    );

    // A stale entry of ANOTHER epoch does not open a full bucket.
    let mut other = bucket();
    other.push_front(entry(0xEE, 8, 0));
    assert!(
        !make_room_for(&mut other, 7, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
        "a full bucket yields only its own entries",
    );

    // A full queue, bucket open, no farther entry: the stale one yields.
    let mut full: VecDeque<DeferredCommit> = (0..DEFERRED_COMMITS_PER_GROUP_MAX)
        .map(|i| {
            entry(
                i as u8,
                i as u64 / DEFERRED_COMMITS_PER_EPOCH_MAX as u64,
                t0,
            )
        })
        .collect();
    let above = DEFERRED_COMMITS_PER_GROUP_MAX as u64;
    assert!(
        !make_room_for(&mut full, above, t0 + DEFERRED_COMMIT_HOLD_MS - 1),
        "control: inside the window a full queue refuses an entry above all",
    );
    assert!(
        make_room_for(&mut full, above, t0 + DEFERRED_COMMIT_HOLD_MS),
        "past the window a full queue yields",
    );
    assert_eq!(full.len(), DEFERRED_COMMITS_PER_GROUP_MAX - 1);
}

// ===== GROUP-ROLES S6b: welcome-owner TOFU-pin =====

const PIN_KEY: [u8; ED25519_PUB_LEN] = [0xE1; ED25519_PUB_LEN];
const PIN_GID: &[u8] = b"pinned-group";

#[test]
fn s6b_no_expectation_allows_any_owner() {
    // Non-QR join (no expectations) → fallback: allow any owner
    // (relying on the SEC-5 source-verify / S5 baseline). Non-regression for
    // the existing welcome-relay tests.
    let reg = GroupRegistry::new();
    assert!(reg.welcome_owner_allowed(&[0xAA; ADDRESS_LEN], &PIN_KEY, PIN_GID));
    assert!(reg.welcome_owner_allowed(&[0x00; ADDRESS_LEN], b"whatever", b"whatever"));
}

#[test]
fn s6b_expected_owner_allowed_other_rejected() {
    let mut reg = GroupRegistry::new();
    let inviter = [0x11; ADDRESS_LEN];
    let relayer = [0x22; ADDRESS_LEN]; // a binding naming someone other than the inviter
    reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
    assert_eq!(reg.expected_welcome_owner_count(), 1);
    // Honest welcome: inviter, its key and its group → allow.
    assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
    // Substitution: the relayer wrote itself in as owner → fail-closed reject.
    assert!(!reg.welcome_owner_allowed(&relayer, &PIN_KEY, PIN_GID));
}

/// `GROUP-FABRICATED-IN-OWNERS-NAME`, the clean half: the pin address matches,
/// but the signing key does not. This is exactly fabrication: the binding may place
/// a foreign address next to its own key, and before this fix such a Welcome
/// passed.
#[test]
fn s6b_pinned_address_with_another_signing_key_is_refused() {
    let mut reg = GroupRegistry::new();
    let inviter = [0x11; ADDRESS_LEN];
    reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
    let forged = [0xE2; ED25519_PUB_LEN];
    assert!(!reg.welcome_owner_allowed(&inviter, &forged, PIN_GID));
    // One bit: the instrument distinguishes keys, not lengths.
    let mut off_by_one_bit = PIN_KEY;
    off_by_one_bit[0] ^= 0x01;
    assert!(!reg.welcome_owner_allowed(&inviter, &off_by_one_bit, PIN_GID));
    // A positive control of the same scene.
    assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
}

/// `GROUP-FABRICATED-IN-OWNERS-NAME`, binding to `gid` (NIT N-b): a pin for
/// a single inviter must not let it into ANY of its groups.
#[test]
fn s6b_pinned_inviter_into_another_group_is_refused() {
    let mut reg = GroupRegistry::new();
    let inviter = [0x11; ADDRESS_LEN];
    reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
    assert!(!reg.welcome_owner_allowed(&inviter, &PIN_KEY, b"another-group"));
    // An empty gid — not 'skip the check', just not that gid.
    assert!(!reg.welcome_owner_allowed(&inviter, &PIN_KEY, b""));
    assert!(reg.welcome_owner_allowed(&inviter, &PIN_KEY, PIN_GID));
}

#[test]
fn s6b_consume_on_join_clears_pin() {
    let mut reg = GroupRegistry::new();
    let inviter = [0x33; ADDRESS_LEN];
    reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
    reg.consume_expected_welcome_owner(&inviter);
    assert_eq!(reg.expected_welcome_owner_count(), 0);
    // After consume there are no expectations → allow-any again (fallback).
    assert!(reg.welcome_owner_allowed(&[0x44; ADDRESS_LEN], &PIN_KEY, PIN_GID));
}

#[test]
fn s6b_expired_pin_pruned_by_gc() {
    let mut reg = GroupRegistry::new();
    let inviter = [0x55; ADDRESS_LEN];
    reg.expect_welcome_owner(inviter, PIN_KEY, PIN_GID.to_vec(), 1_000);
    // Until the TTL expires the pin is active.
    let _ = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS - 1);
    assert_eq!(reg.expected_welcome_owner_count(), 1);
    assert!(!reg.welcome_owner_allowed(&[0x66; ADDRESS_LEN], &PIN_KEY, PIN_GID));
    // After the TTL expires — pruned ⇒ allow-any (the expectation has gone stale).
    let _ = reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS);
    assert_eq!(reg.expected_welcome_owner_count(), 0);
    assert!(reg.welcome_owner_allowed(&[0x66; ADDRESS_LEN], &PIN_KEY, PIN_GID));
}

#[test]
fn f10_consume_invite_token_unknown_returns_none() {
    let alice = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    alice_reg
        .create_group(&alice, &[], &mut alice_store, 1_000)
        .unwrap();
    let random_token = [0xFFu8; 32];
    assert!(
        alice_reg
            .consume_invite_token(&random_token, 2_000)
            .is_none(),
        "random token ⇒ None"
    );
}

#[test]
fn f10_consume_invite_token_expired_returns_none() {
    let alice = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[], &mut alice_store, 1_000)
        .unwrap();
    let token = alice_reg.generate_invite_token(&gid, 1_000).expect("token");
    // PENDING_INVITE_TTL_MS = 1h; now_ms > expiry ⇒ stale.
    let after_expiry = 1_000 + PENDING_INVITE_TTL_MS + 1;
    assert!(
        alice_reg
            .consume_invite_token(&token, after_expiry)
            .is_none(),
        "expired token ⇒ None"
    );
}

#[test]
fn f10_generate_invite_token_unknown_group_errors() {
    let mut alice_reg = GroupRegistry::new();
    let unknown_gid = b"no-such-group";
    let err = alice_reg.generate_invite_token(unknown_gid, 1_000);
    assert!(err.is_err());
}

#[test]
fn f10_gc_expired_pending_also_prunes_qr_tokens() {
    let alice = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[], &mut alice_store, 1_000)
        .unwrap();
    let _t = alice_reg.generate_invite_token(&gid, 1_000).unwrap();
    assert_eq!(alice_reg.pending_qr_token_count(), 1);
    let _ = alice_reg.gc_expired_pending(1_000 + PENDING_INVITE_TTL_MS + 1);
    assert_eq!(
        alice_reg.pending_qr_token_count(),
        0,
        "gc must delete the expired QR token"
    );
}

#[test]
fn f10_consume_invite_token_wrong_length_returns_none() {
    let mut alice_reg = GroupRegistry::new();
    let short = [0u8; 31];
    let long = [0u8; 33];
    assert!(alice_reg.consume_invite_token(&short, 1_000).is_none());
    assert!(alice_reg.consume_invite_token(&long, 1_000).is_none());
}

// ===== F-group-restart-restore unit tests =====

#[test]
fn restore_from_store_empty_returns_zero() {
    let me = PrivateIdentity::generate();
    let store = min_store::Store::open_in_memory().expect("open");
    let mut reg = GroupRegistry::new();
    let n = reg.restore_from_store(&me, &store).expect("restore");
    assert_eq!(n, 0);
    assert_eq!(reg.group_count(), 0);
}

#[test]
fn restore_from_store_recovers_active_group() {
    // (1) Create group in one registry → persist to store.
    let me = PrivateIdentity::generate();
    let bob_dest = [9u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().expect("open");
    let mut reg1 = GroupRegistry::new();
    let gid = reg1
        .create_group(&me, &[bob_dest], &mut store, 1_000)
        .expect("create");
    assert_eq!(reg1.group_count(), 1);
    let persisted_version_before = reg1.groups.get(&gid).expect("entry").persisted_version;

    // (2) Drop reg1 (simulate process restart) → fresh registry.
    drop(reg1);
    let mut reg2 = GroupRegistry::new();
    assert_eq!(reg2.group_count(), 0, "fresh registry empty");

    // (3) Restore from same store → group returns.
    let n = reg2.restore_from_store(&me, &store).expect("restore");
    assert_eq!(n, 1);
    assert_eq!(reg2.group_count(), 1);
    assert!(reg2.am_member_of(&gid), "restored group_id matches");

    // (4) persisted_version + credential survive — for subsequent
    // save_cas, so that rollback protection is not broken.
    let entry = reg2.groups.get(&gid).expect("restored entry");
    assert_eq!(entry.persisted_version, persisted_version_before);
    assert!(!entry.credential_pk.is_empty());
}

#[test]
fn restore_from_store_skips_tombstone_row() {
    // Simulate a tombstone: save_cas with an empty session_blob (what
    // `leave_group` writes after leaving). Restore must not
    // register an active entry.
    let me = PrivateIdentity::generate();
    let identity = Identity::from_min_identity(&me).expect("identity");
    let credential_pk = identity.credential_pubkey();
    let mut store = min_store::Store::open_in_memory().expect("open");
    // Direct save: tombstone blob = b"" (legacy/empty raw → the decoder
    // returns an empty session_blob), version=1, prev=true.
    store
        .mls_group_save(b"fake-tombstone-gid", &credential_pk, b"", 1, true)
        .expect("save tombstone");
    let mut reg = GroupRegistry::new();
    let n = reg.restore_from_store(&me, &store).expect("restore");
    assert_eq!(n, 0, "tombstone must be skipped");
    assert_eq!(reg.group_count(), 0);
}

#[test]
fn restore_from_store_idempotent_double_call() {
    // Double restore — the entry overwrites itself; group_count == 1.
    let me = PrivateIdentity::generate();
    let bob_dest = [11u8; ADDRESS_LEN];
    let mut store = min_store::Store::open_in_memory().expect("open");
    let mut reg1 = GroupRegistry::new();
    let _gid = reg1
        .create_group(&me, &[bob_dest], &mut store, 1_000)
        .expect("create");
    drop(reg1);
    let mut reg2 = GroupRegistry::new();
    let n1 = reg2.restore_from_store(&me, &store).expect("restore-1");
    let n2 = reg2.restore_from_store(&me, &store).expect("restore-2");
    assert_eq!(n1, 1);
    assert_eq!(n2, 1, "repeated restore also sees the group");
    assert_eq!(reg2.group_count(), 1, "no duplicate, overwrite");
}

// ─── F4-PREJOIN: snapshot codec ─────────────────────────────────────
//
// Parsing by hand, and this is exactly the class where a slice drifts silently. So
// tests come in pairs: 'full round-trip' and 'corrupted is rejected' —
// one without the other would prove only half.

fn populated_snapshot() -> PrejoinSnapshot {
    PrejoinSnapshot {
        identity_state: Some(vec![0xAB; 37]),
        pending_invites: vec![(
            [0x11; ADDRESS_LEN],
            PendingInvite {
                group_id: vec![1, 2, 3],
                expires_at_ms: 1_700_000_000_000,
                last_kp_req_ms: -5,
            },
        )],
        issued_keypackages: vec![(
            [0x22; ADDRESS_LEN],
            IssuedKeyPackage {
                bytes: vec![9; 64],
                minted_at_ms: 42,
            },
        )],
        outstanding_fanouts: vec![(
            vec![7, 7],
            vec![
                OutstandingFanout {
                    target_cred: vec![0xC1; 32],
                    kind: FanoutKind::Welcome(vec![0xE1; 8].into()),
                    target_epoch: u64::MAX,
                    last_sent_ms: 1,
                    expires_at_ms: 2,
                },
                OutstandingFanout {
                    target_cred: vec![0xC2; 32],
                    kind: FanoutKind::Commit(Vec::new().into()),
                    target_epoch: 0,
                    last_sent_ms: i64::MIN,
                    expires_at_ms: i64::MAX,
                },
            ],
        )],
        recent_welcomes: vec![([0x33; 32], 777)],
        pending_qr_tokens: vec![(
            [0x44; 32],
            PendingQrToken {
                group_id: vec![5],
                expires_at_ms: 9,
            },
        )],
        expected_welcome_owners: vec![(
            [0x55; ADDRESS_LEN],
            ExpectedWelcomeOwner {
                signing_key: [0x66; ED25519_PUB_LEN],
                group_id: vec![7, 8, 9],
                expires_at_ms: 12_345,
            },
        )],
        pending_invite_offers: vec![(
            [0x77; ADDRESS_LEN],
            PendingInviteOffer {
                welcome_bytes: vec![0x88; 96],
                group_id: vec![10, 11],
                owner_dest: [0x99; ADDRESS_LEN],
                from_stranger: true,
                superseded: u32::MAX,
                expires_at_ms: -7,
            },
        )],
        unverified_owner_groups: vec![vec![12, 13], vec![14]],
    }
}

#[test]
fn prejoin_blob_roundtrips_every_section() {
    let snap = populated_snapshot();
    let back = decode_prejoin_blob(&encode_prejoin_blob(&snap)).expect("decode");

    assert_eq!(back.identity_state, snap.identity_state);
    assert_eq!(back.pending_invites.len(), 1);
    assert_eq!(back.pending_invites[0].0, [0x11; ADDRESS_LEN]);
    assert_eq!(back.pending_invites[0].1.group_id, vec![1, 2, 3]);
    // Negative timestamps survive the round-trip: `i64` goes through
    // `u64` bitwise, not through saturation.
    assert_eq!(back.pending_invites[0].1.last_kp_req_ms, -5);
    assert_eq!(back.issued_keypackages[0].1.bytes, vec![9; 64]);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the held question and its
    // Welcome bytes, which are the only thing a "yes" can be executed
    // from.
    assert_eq!(back.pending_invite_offers.len(), 1);
    assert_eq!(back.pending_invite_offers[0].0, [0x77; ADDRESS_LEN]);
    assert_eq!(
        back.pending_invite_offers[0].1,
        snap.pending_invite_offers[0].1
    );
    assert_eq!(back.unverified_owner_groups, vec![vec![12, 13], vec![14]]);

    let (gid, queue) = &back.outstanding_fanouts[0];
    assert_eq!(gid, &vec![7, 7]);
    assert_eq!(queue.len(), 2);
    assert!(matches!(&queue[0].kind, FanoutKind::Welcome(b) if b[..] == [0xE1; 8]));
    assert!(matches!(&queue[1].kind, FanoutKind::Commit(b) if b.is_empty()));
    assert_eq!(queue[0].target_epoch, u64::MAX);
    assert_eq!(queue[1].last_sent_ms, i64::MIN);
    assert_eq!(queue[1].expires_at_ms, i64::MAX);
    assert_eq!(back.recent_welcomes, vec![([0x33; 32], 777)]);
    assert_eq!(back.pending_qr_tokens[0].1.group_id, vec![5]);
    assert_eq!(
        back.expected_welcome_owners,
        vec![(
            [0x55; ADDRESS_LEN],
            ExpectedWelcomeOwner {
                signing_key: [0x66; ED25519_PUB_LEN],
                group_id: vec![7, 8, 9],
                expires_at_ms: 12_345,
            }
        )]
    );
}

/// A snapshot written before the role messages were retired
/// still decodes; its role-change and certificate retries are dropped and
/// the rows after them are read in place.
#[test]
fn prejoin_blob_drops_retired_role_fanouts() {
    let snap = populated_snapshot();
    // Retired rows exist only in snapshots written before v4.
    let blob = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
    let cred = [0xC2u8; 32];
    let at = blob
        .windows(cred.len())
        .position(|w| w == cred)
        .expect("the commit row's target_cred")
        + cred.len();
    assert_eq!(blob[at], FANOUT_TAG_COMMIT, "control: the row's tag byte");

    for retired in [FANOUT_TAG_ROLE_CHANGE, FANOUT_TAG_ROLE_CERT] {
        let mut legacy = blob.clone();
        legacy[at] = retired;
        let back = decode_prejoin_blob(&legacy).expect("decode legacy");
        let (_, queue) = &back.outstanding_fanouts[0];
        assert_eq!(
            queue.len(),
            1,
            "tag 0x{retired:02x}: the retired row is dropped"
        );
        assert!(matches!(&queue[0].kind, FanoutKind::Welcome(_)));
        assert_eq!(
            back.recent_welcomes, snap.recent_welcomes,
            "later rows read in place"
        );
        assert_eq!(back.unverified_owner_groups, snap.unverified_owner_groups);
    }
}

/// A node upgraded from a v3 snapshot keeps its queue: the format
/// changed, the sections did not.
#[test]
fn prejoin_blob_reads_v3() {
    let snap = populated_snapshot();
    let v3 = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
    assert_eq!(&v3[..PREJOIN_BLOB_MAGIC_V3.len()], PREJOIN_BLOB_MAGIC_V3);
    let back = decode_prejoin_blob(&v3).expect("decode v3");
    let (_, queue) = &back.outstanding_fanouts[0];
    let (_, want) = &snap.outstanding_fanouts[0];
    assert_eq!(queue.len(), want.len());
    for (got, want) in queue.iter().zip(want) {
        assert_eq!(got.kind, want.kind);
        assert_eq!(got.target_cred, want.target_cred);
    }
    assert_eq!(back.unverified_owner_groups, snap.unverified_owner_groups);
}

/// One invite's Commit goes to every existing member. v3 wrote it once
/// per row, so the snapshot grew as n × commit(n); v4 writes it once and
/// the rows come back sharing one `Arc`.
#[test]
fn prejoin_blob_writes_a_shared_commit_once() {
    const TARGETS: usize = 50;
    const COMMIT_LEN: usize = 4096;
    let commit: Arc<[u8]> = vec![0xCC; COMMIT_LEN].into();
    let queue: Vec<OutstandingFanout> = (0..TARGETS)
        .map(|i| OutstandingFanout {
            target_cred: vec![i as u8; 32],
            kind: FanoutKind::Commit(commit.clone()),
            target_epoch: 3,
            last_sent_ms: 0,
            expires_at_ms: 1,
        })
        .collect();
    let snap = PrejoinSnapshot {
        outstanding_fanouts: vec![(vec![1], queue)],
        ..PrejoinSnapshot::default()
    };

    let v4 = encode_prejoin_blob(&snap);
    let v3 = encode_prejoin_blob_as(&snap, PrejoinFormat::V3);
    // Control: the old format does carry n copies, so the bound below
    // is a statement about v4 and not about a small commit.
    assert!(v3.len() > TARGETS * COMMIT_LEN, "v3: {} bytes", v3.len());
    assert!(
        v4.len() < 2 * COMMIT_LEN,
        "v4 must hold the commit once, got {} bytes for {TARGETS} rows",
        v4.len()
    );

    let back = decode_prejoin_blob(&v4).expect("decode v4");
    let (_, rows) = &back.outstanding_fanouts[0];
    assert_eq!(rows.len(), TARGETS);
    let FanoutKind::Commit(first) = &rows[0].kind else {
        panic!("row 0 must be a Commit");
    };
    assert_eq!(first[..], commit[..]);
    assert!(rows.iter().all(|r| match &r.kind {
        FanoutKind::Commit(b) => Arc::ptr_eq(b, first),
        FanoutKind::Welcome(_) => false,
    }));
}

#[test]
fn prejoin_blob_rejects_payload_index_past_the_table() {
    let snap = populated_snapshot();
    let mut blob = encode_prejoin_blob(&snap);
    // The Commit row is the second one and names payload 1 of 2.
    let cred = [0xC2u8; 32];
    let at = blob
        .windows(cred.len())
        .position(|w| w == cred)
        .expect("the commit row's target_cred")
        + cred.len()
        + 1;
    assert_eq!(blob[at..at + 4], 1u32.to_be_bytes(), "control: index 1");
    blob[at..at + 4].copy_from_slice(&2u32.to_be_bytes());
    let err = match decode_prejoin_blob(&blob) {
        Err(e) => e,
        Ok(_) => panic!("an index past the table must be rejected"),
    };
    assert!(format!("{err}").contains("payload reference 2"), "{err}");
}

#[test]
fn empty_prejoin_blob_roundtrips() {
    let back = decode_prejoin_blob(&encode_prejoin_blob(&PrejoinSnapshot::default()))
        .expect("an empty snapshot is a legal node state before the first kp_req");
    assert!(back.identity_state.is_none());
    assert!(back.pending_invites.is_empty());
}

#[test]
fn prejoin_blob_rejects_foreign_magic() {
    let mut blob = encode_prejoin_blob(&populated_snapshot());
    blob[0] = b'X';
    assert!(decode_prejoin_blob(&blob).is_err());
}

#[test]
fn prejoin_blob_rejects_truncation_at_every_length() {
    // Truncation at ANY length must be an error, not half a snapshot:
    // a partially parsed snapshot would silently lose invitations.
    for format in [PrejoinFormat::V3, PrejoinFormat::V4] {
        let blob = encode_prejoin_blob_as(&populated_snapshot(), format);
        for cut in 0..blob.len() {
            assert!(
                decode_prejoin_blob(&blob[..cut]).is_err(),
                "{format:?}: truncation at {cut} bytes parsed as a valid snapshot"
            );
        }
        assert!(
            decode_prejoin_blob(&blob).is_ok(),
            "{format:?}: whole — parses"
        );
    }
}

#[test]
fn prejoin_blob_rejects_trailing_bytes() {
    let mut blob = encode_prejoin_blob(&populated_snapshot());
    blob.push(0x00);
    assert!(
        decode_prejoin_blob(&blob).is_err(),
        "trailing data past the end of the snapshot — a sign of a foreign or broken blob"
    );
}

/// `WITH-CAPACITY` class: the record count comes from the blob, and an inflated `u32`
/// must not be allowed to become a `Vec::with_capacity`. The control arm — an honest
/// snapshot with non-empty sections (the test above) must pass.
#[test]
fn prejoin_blob_rejects_inflated_count() {
    let mut blob = encode_prejoin_blob(&PrejoinSnapshot::default());
    // The first section after the magic and the identity flag — the pending_invites counter.
    let at = PREJOIN_BLOB_MAGIC_V4.len() + 1;
    blob[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    let err = match decode_prejoin_blob(&blob) {
        Err(e) => e,
        Ok(_) => panic!("an inflated counter must be rejected"),
    };
    assert!(
        format!("{err}").contains("entries"),
        "the error must name the cause, not be an unnamed truncation: {err}"
    );
}
