// SPDX-License-Identifier: Apache-2.0
//! `SEC-1-P1b-WELCOME-ANCHOR-STRIP`: a group member passes himself off as the
//! owner.
//!
//! The `owner_dest_hash` recorded at join is the authorisation pin
//! (`apply_commit_for_group`): commits from the owner land, others do not.
//! Whoever gets into that pin controls the membership. The Welcome that sets
//! it can arrive from any member, because every member receives the same
//! add-member burst and holds the Welcome bytes verbatim.
//!
//! Before `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` the owner was read from the
//! carrier: a `min:welcome_owner_sig` anchor checked against leaf 0, and a
//! member could strip the anchor, re-sign it, or race the owner with a bare
//! copy. Now the owner comes from the owner binding inside the Welcome bytes,
//! so every copy of those bytes names the same owner whoever carries it. The
//! re-signing move has nothing left to re-sign; its successor — a Welcome from
//! the member's own session — is refused by the signer check
//! (`welcome_owner_binding.rs::a_member_cannot_issue_a_welcome_in_his_own_name`,
//! `welcome_anchor_substitution_by_member.rs`).

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::handle_incoming_group_meta;
use min_path::PathTable;
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

struct MockTransport {
    broadcasts: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockTransport {
    fn new() -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            MockTransport {
                broadcasts: log.clone(),
            },
            log,
        )
    }
}

impl Transport for MockTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// Alice — owner, Bob — a member (the attacker too), Carol — a newcomer, for whom
/// Alice issued the Welcome.
struct Scene {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    /// Carol's registry, which holds the private init key of the KeyPackage:
    /// join is possible only from it (`join_from_welcome` consumes the Identity).
    carol_reg: GroupRegistry,
    carol_store: min_store::Store,
    welcome_for_carol: Vec<u8>,
    gid: Vec<u8>,
}

fn scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .unwrap();

    let mut bob_reg = GroupRegistry::new();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(&bob, &out_b.welcome_bytes, None, &mut bob_store)
        .unwrap();

    alice_reg
        .register_pending_invite(&alice, &gid, carol_src, 2_000)
        .unwrap();
    let mut carol_reg = GroupRegistry::new();
    let carol_store = min_store::Store::open_in_memory().unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    Scene {
        alice,
        bob,
        carol,
        carol_reg,
        carol_store,
        welcome_for_carol: out_c.welcome_bytes,
        gid,
    }
}

/// Feed an incoming welcome-LXMF through Carol's node and return who it
/// recorded as the group owner.
async fn carol_owner_after(
    s: &mut Scene,
    wire: Vec<u8>,
    sender_pub: &min_identity::PublicIdentity,
) -> Option<[u8; ADDRESS_LEN]> {
    let parsed = min_lxmf::parse(&wire).expect("parse welcome");
    min_lxmf::verify(&parsed, sender_pub, &wire).expect("the sender signed itself");
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    let (transport, _broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut s.carol_store,
        &s.carol,
        &transport,
        &PathTable::new(),
        &mut s.carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol pinned nobody, so a
    // Welcome reaches her as a question. This file is about whom the bytes
    // bind, not about consent, so she answers yes; a message that raised no
    // question leaves this a no-op.
    let _ = s.carol_reg.answer_group_invite(
        &s.carol,
        &Destination::single_input(sender_pub, "lxmf", &["delivery"])
            .expect("lxmf delivery destination")
            .hash,
        true,
        &mut s.carol_store,
        5_000,
    );

    s.carol_reg.group_owner_dest_hash(&s.gid)
}

/// Bob sends Carol the owner's Welcome bytes from himself, as a bare
/// `min:mls_welcome`. Carol records Alice: the carrier is not read.
#[tokio::test]
async fn a_member_resending_the_owners_welcome_cannot_become_owner() {
    let mut s = scene();
    let wire = min_lxmf::build_mls_welcome(&s.bob, lxmf_dest(&s.carol), 5.0, &s.welcome_for_carol)
        .expect("fits the cap");
    let bob_pub = s.bob.public();
    let owner = carol_owner_after(&mut s, wire, &bob_pub).await;

    assert_ne!(
        owner,
        Some(lxmf_dest(&s.bob)),
        "a group member forwarded a Welcome as its own and became the owner in Carol's authorization pin"
    );
    assert_eq!(
        owner,
        Some(lxmf_dest(&s.alice)),
        "the owner must be taken from the owner binding = Alice: got {owner:?}"
    );
}

/// `WELCOME-DEDUP-MARKS-BEFORE-ANCHOR-CHECK`, successor: a member cannot
/// cancel a newcomer's join by getting a copy of the Welcome in ahead of the
/// owner.
///
/// The dedup mark is still set before the join, but every copy of the same
/// bytes now yields the same verdict, so the member's copy that arrives first
/// joins Carol under Alice, and the owner's copy that follows changes nothing.
///
/// The arm asserts that it executed both transitions: the first copy joins,
/// the second leaves exactly one group.
#[tokio::test]
async fn a_members_copy_arriving_first_cannot_cancel_the_join() {
    let mut s = scene();

    // 1. Bob gets in ahead of the owner with the same bytes.
    let members_copy =
        min_lxmf::build_mls_welcome(&s.bob, lxmf_dest(&s.carol), 5.0, &s.welcome_for_carol)
            .expect("fits the cap");
    let bob_pub = s.bob.public();
    let after_members_copy = carol_owner_after(&mut s, members_copy, &bob_pub).await;
    assert_eq!(
        after_members_copy,
        Some(lxmf_dest(&s.alice)),
        "proof of execution: the member's copy joins under the owner Alice"
    );

    // 2. The owner's own copy follows with the same bytes.
    let owners_copy =
        min_lxmf::build_mls_welcome(&s.alice, lxmf_dest(&s.carol), 6.0, &s.welcome_for_carol)
            .expect("fits the cap");
    let alice_pub = s.alice.public();
    let owner = carol_owner_after(&mut s, owners_copy, &alice_pub).await;

    assert_eq!(
        owner,
        Some(lxmf_dest(&s.alice)),
        "the second copy does not change the owner"
    );
    assert_eq!(
        s.carol_reg.group_count(),
        1,
        "the second copy does not create a second group record"
    );
}

/// Control: the owner's own Welcome is accepted and records exactly Alice.
/// Without it the arms above would also pass on "Carol records whoever".
#[tokio::test]
async fn the_owners_own_welcome_is_accepted() {
    let mut s = scene();
    let wire =
        min_lxmf::build_mls_welcome(&s.alice, lxmf_dest(&s.carol), 5.0, &s.welcome_for_carol)
            .expect("fits the cap");
    let alice_pub = s.alice.public();
    let owner = carol_owner_after(&mut s, wire, &alice_pub).await;

    assert_eq!(
        owner,
        Some(lxmf_dest(&s.alice)),
        "the owner's Welcome must give Alice in the owner pin"
    );
}
