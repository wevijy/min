// SPDX-License-Identifier: Apache-2.0
//! A-S3: group ratchet session N>2 + remove with a forward-secrecy check.
//!
//! Goals:
//! - prove that the MLS TreeKEM ratchet works with 3+ participants under
//!   sequential Add (Alice ⇒ +Bob ⇒ +Charlie), including the mandatory
//!   wiring of `apply_commit` to the existing members at each Add;
//! - prove forward secrecy on Remove: after `remove_member_by_identity`
//!   the removed participant is NOT able to decrypt application messages
//!   of the following epochs (epoch rotate ⇒ no TreeKEM secret).
//!
//! Persistence (out-of-process reload) and group PQ-PSK (distributing the
//! same hybrid secret to N>2: pairwise PQXDH vs distributed
//! secret sharing) are deliberate **carries** of A-S3, requiring separate
//! architectural decisions (recorded as the carries of task RATCHET-1).

use min_ratchet::{CommitAuthInfo, Identity, RatchetError, Session};

#[test]
fn three_party_round_trip() {
    // Scenario: Alice creates a group, adds Bob, then Charlie.
    // Bob MUST apply_commit the Add(Charlie): otherwise he gets stuck in epoch 1
    // and cannot read the epoch-2 messages.
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");

    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    // Epoch 0 → 1: Alice creates the group and adds Bob.
    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob joins");

    // Epoch 1 → 2: Alice adds Charlie. Bob MUST apply the commit.
    let add_charlie = alice.add_member(&charlie_kp).expect("invite charlie");
    bob.apply_commit(&add_charlie.commit)
        .expect("bob applies Add(charlie)");
    let mut charlie =
        Session::join_from_welcome(charlie_id, &add_charlie.welcome).expect("charlie joins");

    // All three are now in epoch 2. Cross-check over all pairs.
    let ct = alice.encrypt(b"all-three").expect("alice encrypts");
    let pt_b = bob.decrypt(&ct).expect("bob decrypts");
    let pt_c = charlie.decrypt(&ct).expect("charlie decrypts");
    assert_eq!(pt_b, b"all-three");
    assert_eq!(pt_c, b"all-three");

    let ct = bob.encrypt(b"from bob").expect("bob encrypts");
    let pt_a = alice.decrypt(&ct).expect("alice decrypts");
    let pt_c = charlie.decrypt(&ct).expect("charlie decrypts");
    assert_eq!(pt_a, b"from bob");
    assert_eq!(pt_c, b"from bob");

    let ct = charlie.encrypt(b"from charlie").expect("charlie encrypts");
    let pt_a = alice.decrypt(&ct).expect("alice decrypts");
    let pt_b = bob.decrypt(&ct).expect("bob decrypts");
    assert_eq!(pt_a, b"from charlie");
    assert_eq!(pt_b, b"from charlie");
}

#[test]
fn remove_member_blocks_forward_secrecy() {
    // Scenario: a 3-party group, Alice removes Charlie, Bob applies the commit.
    // After the remove:
    // - Alice and Bob are in epoch 3 and keep talking;
    // - Charlie stayed in epoch 2: application messages of epoch 3 for him
    // are encrypted under another sender-data secret ⇒ decrypt must fail
    // (or break loudly at the codec level: we catch both variants
    // via `catch_unwind`: openmls 0.8.1 carries `debug_assert!(false)` on the
    // AEAD-decrypt fail path, and production wraps both entries (
    // `apply_commit_gated` and `Session::decrypt`) with the same technique).
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");

    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("+bob");
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob joins");

    let add_charlie = alice.add_member(&charlie_kp).expect("+charlie");
    bob.apply_commit(&add_charlie.commit)
        .expect("bob apply +charlie");
    let mut charlie =
        Session::join_from_welcome(charlie_id, &add_charlie.welcome).expect("charlie joins");

    // Sanity: epoch-2 communication works for everyone.
    let ct = alice.encrypt(b"pre-remove").expect("ct");
    assert_eq!(bob.decrypt(&ct).expect("bob"), b"pre-remove");
    assert_eq!(charlie.decrypt(&ct).expect("charlie"), b"pre-remove");

    // Epoch 2 → 3: Alice removes Charlie. Bob applies the commit.
    let remove_commit = alice
        .remove_member_by_identity(b"charlie")
        .expect("alice removes charlie");
    bob.apply_commit(&remove_commit).expect("bob apply remove");

    // Message in epoch 3: Alice → Bob OK, Alice → Charlie must fail.
    let ct = alice.encrypt(b"post-remove").expect("ct");
    assert_eq!(
        bob.decrypt(&ct).expect("bob still reads"),
        b"post-remove",
        "remaining members keep reading"
    );

    let charlie_result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| charlie.decrypt(&ct)));
    match charlie_result {
        Ok(Ok(_)) => panic!("removed Charlie must NOT decrypt the epoch-3 message"),
        Ok(Err(_)) | Err(_) => {
            // expected: graceful Err, or the openmls 0.8.1 AEAD-assert panic
        }
    }
}

#[test]
fn five_party_smoke() {
    // An extra smoke test at a larger size (5): to confirm that
    // sequential Adds with the apply_commit wiring scale.
    let alice_id = Identity::new(b"alice").expect("alice");
    let others_labels = [b"u1".as_slice(), b"u2", b"u3", b"u4"];
    let others_ids: Vec<Identity> = others_labels
        .iter()
        .map(|l| Identity::new(l).expect("id"))
        .collect();
    let others_kp: Vec<Vec<u8>> = others_ids
        .iter()
        .map(|id| id.keypackage().expect("kp"))
        .collect();

    let mut alice = Session::create_group(alice_id).expect("alice");
    let mut joined: Vec<Session> = Vec::new();

    for (i, id) in others_ids.into_iter().enumerate() {
        let artifacts = alice.add_member(&others_kp[i]).expect("add");
        for existing in joined.iter_mut() {
            existing.apply_commit(&artifacts.commit).expect("apply add");
        }
        let session = Session::join_from_welcome(id, &artifacts.welcome).expect("join");
        joined.push(session);
    }

    // Alice → everyone.
    let ct = alice.encrypt(b"broadcast").expect("encrypt");
    for (idx, s) in joined.iter_mut().enumerate() {
        let pt = s.decrypt(&ct).unwrap_or_else(|e| {
            panic!("u{} cannot decrypt: {e}", idx + 1);
        });
        assert_eq!(pt, b"broadcast");
    }
}

// ── HUNT-C2: apply_commit_gated authz primitive ──────────────────────────────

#[test]
fn apply_commit_gated_rejection_does_not_advance_epoch() {
    // A refusal by authorize fires BEFORE merge_staged_commit ⇒ the epoch/membership
    // of the group does NOT advance (the staged commit is discarded). Separately: the allow path
    // applies the commit, proven by the positive control in
    // `three_party_round_trip` (apply_commit = gated(|_|true)).
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let epoch_before = bob.current_epoch();

    let add_charlie = alice.add_member(&charlie_kp).unwrap();

    // gate → false ⇒ Unauthorized, the epoch does not move.
    let err = bob
        .apply_commit_gated(&add_charlie.commit, |_| false)
        .unwrap_err();
    assert!(
        matches!(err, RatchetError::Unauthorized),
        "refusal must return Unauthorized, got {err:?}"
    );
    assert_eq!(
        bob.current_epoch(),
        epoch_before,
        "reject must not advance the epoch (merge not called)"
    );
}

#[test]
fn commit_auth_info_reports_add_target() {
    // The Add commit carries a non-empty committer + one added, removed is empty.
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let add_charlie = alice.add_member(&charlie_kp).unwrap();

    let mut committer = Vec::new();
    let mut added_len = usize::MAX;
    let mut removed_len = usize::MAX;
    bob.apply_commit_gated(&add_charlie.commit, |info| {
        committer = info.committer.clone();
        added_len = info.added.len();
        removed_len = info.removed.len();
        true
    })
    .unwrap();
    assert!(!committer.is_empty(), "committer credential present");
    assert_eq!(added_len, 1, "exactly one added (charlie)");
    assert_eq!(removed_len, 0, "add-commit removes nothing");
}

#[test]
fn commit_auth_info_removed_others_excludes_committer() {
    // Self-leave (removed == committer) is excluded from removed_others ⇒
    // the caller does not require Kick rights for a self-action.
    let info = CommitAuthInfo {
        committer: vec![1, 2, 3],
        added: vec![],
        removed: vec![vec![1, 2, 3], vec![9, 9]],
        self_removed: vec![],
        committer_signature_key: vec![],
        touches_gce: false,
        sender_is_member: true,
        proposals_on_allow_list: true,
        facts: None,
    };
    let others: Vec<&[u8]> = info.removed_others().collect();
    assert_eq!(
        others,
        vec![&[9u8, 9u8][..]],
        "committer-self excluded, foreign remove remains"
    );
    assert!(!info.has_add());
}

/// `RATCHET-IDENTITY-NEW-SELF-IN-ROSTER`: in a group of three, each sees
/// EXACTLY two others, and itself is not among them.
///
/// The scene is deliberately built on [`Identity::new`], which puts an arbitrary label
/// into the credential rather than the bytes of the Ed25519 pubkey. The earlier self filter
/// compared
/// the credential with `credential_pubkey()` (that is, with the signer's pubkey) and on such an
/// identity did not recognize itself: its own record ended up in the send list,
/// and the group message also went to itself. In production
/// (`from_min_identity`) both values coincide, so the defect was not visible,
/// but the convention "the credential holds the pubkey" does not follow from anywhere, and
/// correctness of the fan-out cannot be kept on it.
#[test]
fn roster_excludes_self_even_when_credential_is_not_the_pubkey() {
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");

    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob joins");

    let add_charlie = alice.add_member(&charlie_kp).expect("invite charlie");
    bob.apply_commit(&add_charlie.commit)
        .expect("bob applies Add(charlie)");
    let charlie =
        Session::join_from_welcome(charlie_id, &add_charlie.welcome).expect("charlie joins");

    for (label, session) in [
        (&b"alice"[..], &alice),
        (&b"bob"[..], &bob),
        (&b"charlie"[..], &charlie),
    ] {
        let others = session.other_members_credentials();
        let shown = String::from_utf8_lossy(label).into_owned();
        assert_eq!(
            others.len(),
            2,
            "{shown}: in a group of three others there must be exactly two, got {others:?}"
        );
        assert!(
            !others.contains(&label.to_vec()),
            "{shown}: own entry must not get into the broadcast list, otherwise the message goes to oneself; got {others:?}"
        );
    }
}

// ── GROUP-SELF-REMOVE-NO-PROPOSAL: a voluntary exit via a Proposal ─────────

/// The full path of a self-leave: Bob sends a Remove proposal for his own leaf, Alice and
/// Charlie queue it, Alice covers it with a commit, Charlie applies it.
/// The execution of EVERY transition is checked, not "did not fail": the return of
/// `apply_self_leave_proposal` (the credential of the departing member), the non-empty commit from
/// `commit_pending_proposals`, the advanced epoch, the roster composition afterwards, and
/// the forward secrecy of the departed member.
#[test]
fn self_leave_proposal_round_trip() {
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let add_charlie = alice.add_member(&charlie_kp).unwrap();
    bob.apply_commit(&add_charlie.commit).unwrap();
    let mut charlie = Session::join_from_welcome(charlie_id, &add_charlie.welcome).unwrap();
    let epoch_before = alice.current_epoch();

    // Bob leaves on his own. The proposal does NOT advance his epoch: until the commit
    // he is still a full member.
    let proposal = bob.propose_self_leave().expect("bob proposes self-leave");
    assert_eq!(
        bob.current_epoch(),
        epoch_before,
        "proposal does not advance the author's epoch"
    );

    // The proposal goes to EVERYONE remaining: the commit covers it by reference, and a member
    // who did not see the original will not verify the commit.
    let leaver_at_alice = alice
        .apply_self_leave_proposal(&proposal)
        .expect("alice queues bob's leave");
    let leaver_at_charlie = charlie
        .apply_self_leave_proposal(&proposal)
        .expect("charlie queues bob's leave");
    assert_eq!(leaver_at_alice, b"bob".to_vec(), "credential of the leaver");
    assert_eq!(leaver_at_charlie, b"bob".to_vec());
    assert_eq!(
        alice.current_epoch(),
        epoch_before,
        "a queued proposal by itself does not move the epoch"
    );

    // Alice covers the queue with a commit.
    let commit = alice
        .commit_pending_proposals()
        .expect("alice commits pending")
        .expect("queue was non-empty ⇒ there is a commit");
    assert_eq!(
        alice.current_epoch(),
        epoch_before + 1,
        "commit advanced the epoch for the committer"
    );
    assert!(
        alice
            .commit_pending_proposals()
            .expect("repeated call")
            .is_none(),
        "queue exhausted ⇒ no empty commit is created"
    );

    charlie.apply_commit(&commit).expect("charlie applies");
    bob.apply_commit(&commit).expect("bob applies own removal");
    assert_eq!(charlie.current_epoch(), epoch_before + 1);

    // Roster after the exit: Alice has exactly Charlie left.
    let alice_roster = alice.other_members_credentials();
    assert_eq!(
        alice_roster,
        vec![b"charlie".to_vec()],
        "bob left the tree, charlie remained"
    );

    // Forward secrecy: the next epoch is unavailable to the departed member, available to the
    // remaining one.
    let ct = alice.encrypt(b"after-leave").unwrap();
    assert_eq!(charlie.decrypt(&ct).unwrap(), b"after-leave");
    assert!(
        bob.decrypt(&ct).is_err(),
        "the leaver does not read messages of the next epoch"
    );
}

/// The authz half: a commit covering SOMEONE ELSE's self-leave must not be read
/// as a Kick: otherwise a voluntary exit would require from the committer rights
/// that he may not have.
#[test]
fn self_leave_commit_reads_as_leave_not_kick() {
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let add_charlie = alice.add_member(&charlie_kp).unwrap();
    bob.apply_commit(&add_charlie.commit).unwrap();
    let mut charlie = Session::join_from_welcome(charlie_id, &add_charlie.welcome).unwrap();

    let proposal = bob.propose_self_leave().unwrap();
    alice.apply_self_leave_proposal(&proposal).unwrap();
    charlie.apply_self_leave_proposal(&proposal).unwrap();
    let commit = alice.commit_pending_proposals().unwrap().unwrap();

    let mut saw_gate = false;
    let mut removed = Vec::new();
    let mut self_removed = Vec::new();
    let mut kicked: Vec<Vec<u8>> = Vec::new();
    charlie
        .apply_commit_gated(&commit, |info| {
            saw_gate = true;
            removed = info.removed.clone();
            self_removed = info.self_removed.clone();
            kicked = info.removed_others().map(<[u8]>::to_vec).collect();
            true
        })
        .expect("charlie applies leave-commit");
    assert!(saw_gate, "gate ran (not 'did not crash')");
    assert_eq!(removed, vec![b"bob".to_vec()], "bob is removed by commit");
    assert_eq!(
        self_removed,
        vec![b"bob".to_vec()],
        "source of the Remove proposal = the one being removed ⇒ self_removed"
    );
    assert!(
        kicked.is_empty(),
        "voluntary leave does not require Kick rights, got {kicked:?}"
    );
}

/// A negative control to the previous one: a FORCED removal after the edit
/// still reads as a Kick. Without it the `self_removed` filter could
/// turn out to be blanket and silently strip the authorization from real removals.
#[test]
fn forced_remove_still_reads_as_kick() {
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    let add_charlie = alice.add_member(&charlie_kp).unwrap();
    bob.apply_commit(&add_charlie.commit).unwrap();

    let remove_commit = alice.remove_member_by_identity(b"charlie").unwrap();

    let mut self_removed_len = usize::MAX;
    let mut kicked: Vec<Vec<u8>> = Vec::new();
    bob.apply_commit_gated(&remove_commit, |info| {
        self_removed_len = info.self_removed.len();
        kicked = info.removed_others().map(<[u8]>::to_vec).collect();
        true
    })
    .expect("bob applies forced remove");
    assert_eq!(self_removed_len, 0, "a foreign removal is not self-leave");
    assert_eq!(
        kicked,
        vec![b"charlie".to_vec()],
        "forced removal still requires Kick rights"
    );
}

/// Fail-closed: only a self-remove is admitted into the pending-proposal queue.
/// A commit submitted as a proposal is rejected AND the queue stays empty:
/// otherwise `commit_pending_proposals` would apply whatever got in to the tree.
#[test]
fn apply_self_leave_proposal_rejects_non_proposal() {
    let alice_id = Identity::new(b"alice").unwrap();
    let bob_id = Identity::new(b"bob").unwrap();
    let charlie_id = Identity::new(b"charlie").unwrap();
    let bob_kp = bob_id.keypackage().unwrap();
    let charlie_kp = charlie_id.keypackage().unwrap();

    let mut alice = Session::create_group(alice_id).unwrap();
    let add_bob = alice.add_member(&bob_kp).unwrap();
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).unwrap();
    // Do not apply the commit: it must be of the current epoch, otherwise openmls
    // rejects it before our discriminator and the check becomes false.
    let add_charlie = alice.add_member(&charlie_kp).unwrap();
    let epoch_before = bob.current_epoch();

    // Add commit: not a proposal.
    let err = bob
        .apply_self_leave_proposal(&add_charlie.commit)
        .unwrap_err();
    assert!(
        matches!(err, RatchetError::UnsupportedContent),
        "commit in the role of a proposal ⇒ UnsupportedContent, got {err:?}"
    );
    assert_eq!(
        bob.current_epoch(),
        epoch_before,
        "the rejected entry did not mutate the group"
    );

    // Garbage: not an MLS message.
    let err = bob
        .apply_self_leave_proposal(b"not-an-mls-message")
        .unwrap_err();
    assert!(
        matches!(err, RatchetError::Codec(_)),
        "broken bytes ⇒ Codec, got {err:?}"
    );

    assert!(
        bob.commit_pending_proposals().unwrap().is_none(),
        "no rejected entry got into the queue"
    );
}

/// `removed_others()` subtracts `self_removed` pointwise, not blanket.
#[test]
fn commit_auth_info_removed_others_excludes_self_removed_only() {
    let info = CommitAuthInfo {
        committer: b"alice".to_vec(),
        added: vec![],
        removed: vec![b"bob".to_vec(), b"mallory".to_vec()],
        self_removed: vec![b"bob".to_vec()],
        committer_signature_key: vec![],
        touches_gce: false,
        sender_is_member: true,
        proposals_on_allow_list: true,
        facts: None,
    };
    let others: Vec<&[u8]> = info.removed_others().collect();
    assert_eq!(
        others,
        vec![&b"mallory"[..]],
        "the leaver is excluded by itself, a foreign-removed one remained"
    );
}

/// `add_member_within`: an Add over the caller's carrier is cleared, not
/// merged. The epoch and the member list stay, the same KeyPackage then adds
/// under a cap that fits, and the member who was already in follows it.
#[test]
fn add_over_the_carrier_is_refused_before_the_merge() {
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("invite bob");
    let mut bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob joins");
    let epoch_before = alice.current_epoch();
    let members_before = alice.other_members_credentials();

    // A one-byte commit cap: no real Commit fits it.
    match alice.add_member_within(&charlie_kp, usize::MAX, 1) {
        Err(RatchetError::AddTooLarge {
            welcome_len,
            commit_len,
        }) => assert!(welcome_len > 0 && commit_len > 1, "both lengths named"),
        Err(other) => panic!("expected AddTooLarge, got {other:?}"),
        Ok(_) => panic!("a commit over the cap must be refused"),
    }
    assert_eq!(
        alice.current_epoch(),
        epoch_before,
        "a refused add leaves the epoch"
    );
    assert_eq!(
        alice.other_members_credentials(),
        members_before,
        "and the members"
    );

    // Control: the pending commit is gone, so the next add is a clean one.
    let add_charlie = alice
        .add_member_within(&charlie_kp, usize::MAX, usize::MAX)
        .expect("the same KeyPackage adds under a cap that fits");
    assert_eq!(alice.current_epoch(), epoch_before + 1);
    bob.apply_commit(&add_charlie.commit)
        .expect("bob follows the add that did merge");
    let ct = alice.encrypt(b"after").expect("alice encrypts");
    assert_eq!(bob.decrypt(&ct).expect("bob decrypts"), b"after");
}
