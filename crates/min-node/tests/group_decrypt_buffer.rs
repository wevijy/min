// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6 S3 integration: app-msg-before-commit ordering.
//!
//! Scenario (decrypt retry queue): on the mesh relay
//! Bob receives Carol's app-msg (epoch=2) BEFORE Alice's Commit
//! (epoch=1→2). Bob's session is still at epoch=1, so decrypt fails.
//! The buffer keeps the ct; after `apply_commit` the flush repeats the decrypt
//! with the advanced session → success.
//!
//! The test works on the direct API of `GroupRegistry` / `Session` — the wire level is
//! proven by the 3-node e2e in `group_add_member_3node_e2e.rs`.

use min_identity::PrivateIdentity;
use min_identity::ADDRESS_LEN;
use min_node::group::session::GroupRegistry;

/// LXMF delivery dest: the owner pin a joiner records from the owner binding.
fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash
}

#[test]
fn app_msg_before_commit_buffered_and_redelivered_after_apply() {
    // 3 participants: Alice (owner) + Bob (initial member) + Carol (added).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut carol_store = min_store::Store::open_in_memory().expect("carol store");

    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();

    // 1. Alice creates the group with Bob as initial_member.
    let bob_source: [u8; ADDRESS_LEN] = bob.public().hash();
    let gid = alice_reg
        .create_group(&alice, &[bob_source], &mut alice_store, 1_000)
        .expect("create_group");
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("bob kp_req");
    let out_bob = alice_reg
        .handle_kp_response(bob_source, &bob_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    bob_reg
        .handle_welcome(
            &bob,
            &out_bob.welcome_bytes,
            Some(alice.public().hash()),
            &mut bob_store,
        )
        .expect("bob welcome");
    // Alice + Bob are now both on epoch=1.
    assert_eq!(alice_reg.session_mut(&gid).unwrap().current_epoch(), 1);
    assert_eq!(bob_reg.session_mut(&gid).unwrap().current_epoch(), 1);

    // 2. Alice adds Carol → epoch=1→2. Alice is at epoch=2 at once.
    let carol_source: [u8; ADDRESS_LEN] = carol.public().hash();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_source, 2_000)
        .expect("register_pending");
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .expect("carol kp_req");
    let out_carol = alice_reg
        .handle_kp_response(carol_source, &carol_kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    assert_eq!(out_carol.new_epoch, 2);
    assert_eq!(alice_reg.session_mut(&gid).unwrap().current_epoch(), 2);

    // 3. Carol joins via Welcome → epoch=2.
    carol_reg
        .handle_welcome(&carol, &out_carol.welcome_bytes, None, &mut carol_store)
        .expect("carol welcome");
    assert_eq!(carol_reg.session_mut(&gid).unwrap().current_epoch(), 2);

    // 4. Carol sends an app-msg at epoch=2.
    let carol_app_ct = carol_reg
        .session_mut(&gid)
        .unwrap()
        .encrypt(b"hello from carol")
        .expect("encrypt");

    // 5. RACE: Carol's ct reaches Bob BEFORE Alice's Commit.
    //    Bob is still on epoch=1 ⇒ decrypt fails.
    let res = bob_reg.session_mut(&gid).unwrap().decrypt(&carol_app_ct);
    assert!(res.is_err(), "Bob at epoch=1 cannot decrypt the epoch=2 ct");

    // 6. The node loop buffers the ct (F6 S3).
    bob_reg.buffer_app_msg(
        gid.clone(),
        carol_app_ct.clone(),
        [0xCAu8; ADDRESS_LEN],
        3_000,
    );
    assert_eq!(bob_reg.buffered_count(), 1);

    // 7. After a while Alice's Commit arrives → Bob applies → epoch=2.
    // HUNT-C2: actor = owner (alice) ⇒ the owner pin authorizes the Add. The pin is
    // Alice's LXMF delivery dest, named by the owner binding.
    let alice_owner = lxmf_dest(&alice);
    bob_reg
        .apply_commit_for_group(
            &bob,
            &out_carol.commit_bytes,
            &alice_owner,
            &alice_owner,
            &alice.public().sign_pub_bytes(),
            &mut bob_store,
            0,
        )
        .expect("apply_commit")
        .expect("Some");
    assert_eq!(bob_reg.session_mut(&gid).unwrap().current_epoch(), 2);

    // 8. Flush the buffer + a repeated decrypt — it must return the plaintext.
    let buffered = bob_reg.flush_buffered_for_group(&gid);
    assert_eq!(buffered.len(), 1);
    assert_eq!(buffered[0].sender_hint, [0xCAu8; ADDRESS_LEN]);
    let plaintext = bob_reg
        .session_mut(&gid)
        .unwrap()
        .decrypt(&buffered[0].ciphertext)
        .expect("re-decrypt after apply_commit");
    assert_eq!(plaintext, b"hello from carol");
    assert_eq!(
        bob_reg.buffered_count(),
        0,
        "the buffer is cleared after flush"
    );
}

#[test]
fn ack_outstanding_clears_after_app_msg_at_new_epoch() {
    // Owner-side ack tracking: Alice adds Carol → outstanding{Welcome, Commit}.
    // After Carol/Bob sends an app-msg at epoch=2, the owner successfully
    // decrypts → the ack clears all outstanding entries for (group, epoch<=2).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_store = min_store::Store::open_in_memory().unwrap();
    let (mut alice_reg, mut bob_reg, mut carol_reg) = (
        GroupRegistry::new(),
        GroupRegistry::new(),
        GroupRegistry::new(),
    );

    // Setup: a 3-node group at epoch=2.
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(
            &bob,
            &out_b.welcome_bytes,
            Some(alice.public().hash()),
            &mut bob_store,
        )
        .unwrap();
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_src, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // HUNT-C2: actor = owner (alice) ⇒ the owner pin authorizes the Add. The pin is
    // Alice's LXMF delivery dest, named by the owner binding.
    let alice_owner = lxmf_dest(&alice);
    bob_reg
        .apply_commit_for_group(
            &bob,
            &out_c.commit_bytes,
            &alice_owner,
            &alice_owner,
            &alice.public().sign_pub_bytes(),
            &mut bob_store,
            0,
        )
        .unwrap()
        .unwrap();
    carol_reg
        .handle_welcome(&carol, &out_c.welcome_bytes, None, &mut carol_store)
        .unwrap();

    // We simulate the production wiring: alice records outstanding for
    // Welcome(Carol) + Commit(Bob) after add_member.
    alice_reg.record_outstanding(
        gid.clone(),
        out_c.new_member_credential.clone(),
        min_node::group::session::FanoutKind::Welcome(out_c.welcome_bytes.as_slice().into()),
        out_c.new_epoch,
        1_000,
    );
    for cred in &out_c.existing_members_credentials {
        alice_reg.record_outstanding(
            gid.clone(),
            cred.clone(),
            min_node::group::session::FanoutKind::Commit(out_c.commit_bytes.as_slice().into()),
            out_c.new_epoch,
            1_000,
        );
    }
    assert_eq!(
        alice_reg.outstanding_count(),
        2,
        "Welcome + Commit for 1 existing"
    );

    // Bob sends an app-msg at epoch=2; Alice decrypts.
    let bob_ct = bob_reg
        .session_mut(&gid)
        .unwrap()
        .encrypt(b"ack-trigger")
        .unwrap();
    let pt = alice_reg
        .session_mut(&gid)
        .unwrap()
        .decrypt(&bob_ct)
        .unwrap();
    assert_eq!(pt, b"ack-trigger");
    // Ack rule: observed_epoch=2 ≥ target_epoch=2 ⇒ both outstanding entries are cleared.
    let observed = alice_reg.session_mut(&gid).unwrap().current_epoch();
    let removed = alice_reg.ack_outstanding_for_group(&gid, observed);
    assert_eq!(removed, 2);
    assert_eq!(alice_reg.outstanding_count(), 0);
}
