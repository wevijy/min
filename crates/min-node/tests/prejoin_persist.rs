// SPDX-License-Identifier: Apache-2.0
//! `F4-PREJOIN-STATE-NOT-PERSISTED`: the pre-join state of a node must survive a
//! process restart.
//!
//! Joined groups survive a restart (`GroupRegistry::restore_from_store`), but
//! everything that happens BEFORE joining lived only in RAM. The most costly of all is the
//! `identity` — the pre-join `Identity` singleton, in whose provider the
//! **private init keys** of all KeyPackages we issued settle. Hand out a KeyPackage →
//! restart → the arriving Welcome does not decode, and the invitation dies
//! **silently**: the inviter has already advanced the epoch and counts us as a member.
//! Measured before the fix — exactly this: `Library("No matching key package was found
//! in the key store.")`.
//!
//! **Why the scene goes through `handle_incoming_group_meta`, and not through the registry
//! directly.** The snapshot write lives in the caller (the `handle_kp_request` signature
//! with its thirty test sites is not touched by the fix), so a registry test
//! would check the mechanism and would not notice if the wiring were ever removed. Here the
//! entry point is a real `min:kp_req` from the wire.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};

mod common;

/// Catches broadcasts: the reply `min:kp_resp` travels exactly this way.
struct MockTransport {
    broadcasts: Arc<Mutex<Vec<Vec<u8>>>>,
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

fn seed_path(table: &mut PathTable, target_pub: &PublicIdentity, target_dest: [u8; ADDRESS_LEN]) {
    table.seed(
        target_dest,
        PathEntry {
            public_identity: target_pub.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// An incoming `min:kp_req` from Alice — exactly what arrives over the wire.
fn kp_request_from(sender: &PrivateIdentity, recipient: [u8; ADDRESS_LEN]) -> LxmfOutcome {
    let wire = min_lxmf::build_kp_request(sender, recipient, 5.0);
    let parsed = min_lxmf::parse(&wire).expect("parse kp_req");
    min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify");
    LxmfOutcome::from_parsed(parsed, /* verified = */ true)
}

/// Bob hands out a KeyPackage through the real incoming kp_req handler.
async fn bob_answers_kp_request(
    bob: &PrivateIdentity,
    bob_reg: &mut GroupRegistry,
    bob_store: &mut min_store::Store,
    alice: &PrivateIdentity,
) -> Vec<u8> {
    let mut path = PathTable::new();
    seed_path(&mut path, &alice.public(), lxmf_dest(alice));
    let transport = MockTransport {
        broadcasts: Arc::new(Mutex::new(Vec::new())),
    };
    let outcome = kp_request_from(alice, lxmf_dest(bob));
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &None,
        bob_store,
        bob,
        &transport,
        &path,
        bob_reg,
        &mut common::scene_pairs(bob, &path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "kp_req must be absorbed by the group-meta handler");

    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: we count MESSAGES, not
    // frames. kp_resp carries a KeyPackage and exceeds `ORIGINATOR_WIRE_MAX`,
    // so it travels fragmented; "exactly one frame" became an assertion about the
    // size of the message, not about the reply being single. Reassembly via
    // `common::group_meta_messages` turns red both on an extra reply and on an
    // undelivered part.
    let msgs =
        common::group_meta_messages(&transport.broadcasts.lock().unwrap(), alice, &bob.public());
    assert_eq!(msgs.len(), 1, "exactly one kp_resp on the air");

    // The same KeyPackage bytes that went out in kp_resp: a repeat from the SAME
    // source mints nothing and returns the one already issued (`KP-REQ-NO-RATE-LIMIT`).
    // Decrypting kp_resp for their sake would be costlier and more fragile.
    bob_reg
        .handle_kp_request(bob, lxmf_dest(alice), min_node::Clock::real().unix_ms_i64())
        .expect("a repeat returns the KeyPackage already issued")
}

#[tokio::test]
async fn prejoin_identity_survives_restart() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = lxmf_dest(&bob);

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .expect("create_group");

    // Bob hands out a KeyPackage — the private init key settles in Bob's pre-join
    // identity, and the snapshot must land together with it.
    let mut bob_reg = GroupRegistry::new();
    let kp = bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &alice).await;

    // ─── Bob restarts: the registry dies, the store survives ───
    drop(bob_reg);
    let mut bob_reg = GroupRegistry::new();
    bob_reg
        .restore_from_store(&bob, &bob_store)
        .expect("restore_from_store");

    let out = alice_reg
        .handle_kp_response(bob_src, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");

    let joined = bob_reg
        .handle_welcome(&bob, &out.welcome_bytes, None, &mut bob_store)
        .expect("the invite must survive the invitee's restart");
    assert_eq!(joined.group_id, gid);

    // Joined — so it must be able to read. "A member that decrypts nothing"
    // here would be the same silent outcome that the test was written for.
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

/// The control arm for the previous one: the unlocked store must WRITE the snapshot, and
/// not merely "not crash". Without it "the invitation arrived" is indistinguishable from "it
/// would have arrived anyway".
#[tokio::test]
async fn kp_request_writes_a_versioned_snapshot() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut bob_reg = GroupRegistry::new();
    let key = bob.public().sign_pub_bytes().to_vec();

    assert!(
        bob_store.group_prejoin_load(&key).expect("load").is_none(),
        "before the first kp_req there is nothing to write — the identity is created lazily"
    );

    bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &alice).await;
    let first = bob_store
        .group_prejoin_load(&key)
        .expect("load")
        .expect("the snapshot must land");
    assert_eq!(first.version, 1);

    // A second source ⇒ a new KeyPackage ⇒ a new snapshot version. A repeat from the same
    // source would NOT move the version (`KP-REQ-NO-RATE-LIMIT` returns the same
    // KP), so the source here is a different one.
    let carol = PrivateIdentity::generate();
    bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &carol).await;
    assert_eq!(
        bob_store
            .group_prejoin_load(&key)
            .expect("load")
            .expect("snapshot")
            .version,
        2,
        "every issue of private material must advance the version"
    );
}

/// TASK-304 node1-3: a repeat from the same source is answered from the
/// memo and mints nothing, so it writes nothing either.
#[tokio::test]
async fn a_repeated_kp_request_writes_no_snapshot() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut bob_reg = GroupRegistry::new();
    let key = bob.public().sign_pub_bytes().to_vec();
    let version = |store: &min_store::Store| {
        store
            .group_prejoin_load(&key)
            .expect("load")
            .expect("snapshot")
            .version
    };

    let first = bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &alice).await;
    assert_eq!(
        version(&bob_store),
        1,
        "control: the first issue is written"
    );
    let again = bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &alice).await;
    assert_eq!(first, again, "scene: the repeat was served from the memo");
    assert_eq!(
        version(&bob_store),
        1,
        "a repeat from the memo wrote a snapshot"
    );
}

/// **The main requirement of the task, and it is about WRITING, not reading.** A locked
/// Tier-2 DEK (`SEC-9`, screen locked) must leave the KeyPackage issuance working:
/// before persistence it went through RAM happily in this situation, and the natural
/// `?` on `Err(Locked)` would turn the locked screen into
/// "you cannot be invited to a group".
#[tokio::test]
async fn kp_request_survives_locked_dek() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut bob_reg = GroupRegistry::new();

    bob_store.lock();
    assert!(bob_store.is_locked());

    let kp = bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &alice).await;
    assert!(
        !kp.is_empty(),
        "a locked DEK must not be allowed to cancel a KeyPackage issue"
    );
    assert_eq!(
        bob_reg.pending_keypackage_count(),
        1,
        "RAM remains the authoritative source while the store is locked"
    );
}
