// SPDX-License-Identifier: Apache-2.0
//! `KP-RESP-CREDENTIAL-NOT-BOUND-TO-SENDER`: `min:kp_resp` splices into the group
//! a leaf of **only its own sender**.
//!
//! The mechanism of the line. `handle_kp_response` adds any KeyPackage it is sent
//! and binds its credential to the address of the sender;
//! `min_ratchet::Session::add_member` checks only the self-signature of the KP, i.e.
//! 'this KeyPackage is genuine', not 'it belongs to whoever sent it'.
//! A foreign KeyPackage is obtained by one `min:kp_req` to the victim — `handle_kp_request`
//! hands it out to anyone.
//!
//! The consequence that is checked here: the invited Bob answers the owner with the
//! KeyPackage of **Carol**, who is in no group.
//! The owner splices in Carol's leaf, and fan-out resolves her credential to her address
//! ⇒ an uninvolved person receives the group's ciphertext and its `group_id`;
//! Bob's genuine invitation meanwhile dies silently (no one holds the private half of
//! the init key), and the owner's map is poisoned exactly as
//! the doc comment of `learn_member_credentials` forbids.
//!
//! The arm strikes the **production path** (`handle_incoming_group_meta`), not
//! the registry directly: the announce-verified sender key lives in
//! `path_table`, and the gate can stand only where it is available.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::handle_incoming_group_meta;
use min_path::{PathEntry, PathTable};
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

fn seed_path(table: &mut PathTable, who: &PublicIdentity, dest: [u8; ADDRESS_LEN]) {
    table.seed(
        dest,
        PathEntry {
            public_identity: who.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// Build a signed `min:kp_resp` from `sender` to `to` with the given
/// KeyPackage bytes and turn it into an `LxmfOutcome` the same way that
/// the receiving path does.
fn kp_resp_outcome(sender: &PrivateIdentity, to: [u8; ADDRESS_LEN], kp: &[u8]) -> LxmfOutcome {
    let wire = min_lxmf::build_kp_response(sender, to, 2.0, kp);
    let parsed = min_lxmf::parse(&wire).expect("parse kp_resp");
    min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify kp_resp");
    LxmfOutcome::from_parsed(parsed, /* verified = */ true)
}

/// Scene: Alice the owner invited Bob; Carol has nothing to do with it, but her
/// KeyPackage has been obtained. Returns everything both arms need.
struct Scene {
    alice: PrivateIdentity,
    alice_reg: GroupRegistry,
    alice_store: min_store::Store,
    alice_path: PathTable,
    gid: Vec<u8>,
    bob: PrivateIdentity,
    bob_src: [u8; ADDRESS_LEN],
    bob_kp: Vec<u8>,
    carol_kp: Vec<u8>,
    carol_cred: Vec<u8>,
}

fn scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();

    // The `source_hash` of the incoming LXMF = the sender's delivery-dest, and
    // `path_table` is keyed by it too — the scene must match production.
    let bob_src = lxmf_dest(&bob);
    let carol_src = lxmf_dest(&carol);

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .expect("create_group");

    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, lxmf_dest(&alice), 1_000)
        .expect("bob kp_req");

    // Carol hands out her KeyPackage to whoever asks — and that is enough for the attacker.
    let mut carol_reg = GroupRegistry::new();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, bob_src, 1_000)
        .expect("carol kp_req");
    let carol_cred =
        min_ratchet::peek_keypackage_credential(&carol_kp).expect("credential from Carol's KP");
    assert_eq!(
        carol_cred.as_slice(),
        carol.public().sign_pub_bytes().as_slice(),
        "scene precondition: the credential in the KP = the owner's Ed25519 pubkey bytes",
    );

    let mut alice_path = PathTable::new();
    seed_path(&mut alice_path, &bob.public(), bob_src);
    seed_path(&mut alice_path, &carol.public(), carol_src);

    Scene {
        alice,
        alice_reg,
        alice_store,
        alice_path,
        gid,
        bob,
        bob_src,
        bob_kp,
        carol_kp,
        carol_cred,
    }
}

async fn feed_kp_resp(s: &mut Scene, outcome: &LxmfOutcome) -> bool {
    let (transport, _broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut s.alice_store,
        &s.alice,
        &transport,
        &s.alice_path,
        &mut s.alice_reg,
        outcome,
        &mut Default::default(),
    )
    .await
}

/// Red arm. On the tree BEFORE the fix this scene gave: in Alice's group
/// Carol's leaf appeared (`other_members_credentials` = 1 entry, her
/// credential), Alice's map linked the address of **Bob** with the credential of
/// **Carol**, and Bob's pending invitation was consumed (`pending_count` 1 → 0)
/// — i.e. the genuine invitation died silently.
#[tokio::test]
async fn kp_resp_with_a_third_partys_keypackage_is_rejected() {
    let mut s = scene();
    assert_eq!(s.alice_reg.pending_count(), 1, "Bob's invite is pending");

    let carol_kp = s.carol_kp.clone();
    let alice_dest = lxmf_dest(&s.alice);
    let outcome = kp_resp_outcome(&s.bob, alice_dest, &carol_kp);
    let handled = feed_kp_resp(&mut s, &outcome).await;
    assert!(handled, "the kp_resp arm must absorb the event in any case");

    assert!(
        s.alice_reg.other_members_credentials(&s.gid).is_empty(),
        "a third party's leaf was spliced into the group: {:?}",
        s.alice_reg.other_members_credentials(&s.gid),
    );
    assert_eq!(
        s.alice_reg.member_credential(&s.gid, &s.bob_src),
        None,
        "the owner's map bound Bob's address to a foreign credential",
    );
    assert_ne!(
        s.alice_reg.member_credential(&s.gid, &s.bob_src),
        Some(s.carol_cred.as_slice()),
        "Bob's address points at Carol's credential",
    );
    assert_eq!(
        s.alice_reg.pending_count(),
        1,
        "the rejected response consumed the real invite — it died silently",
    );
}

/// A positive control on the same scene: the gate does not cut the honest response.
/// Without it, 'nothing was spliced in' would prove only that the path did not
/// execute at all.
#[tokio::test]
async fn kp_resp_with_the_senders_own_keypackage_still_joins() {
    let mut s = scene();
    let bob_kp = s.bob_kp.clone();
    let alice_dest = lxmf_dest(&s.alice);
    let outcome = kp_resp_outcome(&s.bob, alice_dest, &bob_kp);
    let handled = feed_kp_resp(&mut s, &outcome).await;
    assert!(handled, "the kp_resp arm absorbed the event");

    let bob_cred = min_ratchet::peek_keypackage_credential(&s.bob_kp).expect("Bob's credential");
    assert_eq!(
        s.alice_reg.other_members_credentials(&s.gid),
        vec![bob_cred.clone()],
        "an honest response must add exactly Bob's leaf to the group",
    );
    assert_eq!(
        s.alice_reg.member_credential(&s.gid, &s.bob_src),
        Some(bob_cred.as_slice()),
        "the owner's map bound Bob's address to his own credential",
    );
    assert_eq!(
        s.alice_reg.pending_count(),
        0,
        "the invite was consumed by a successful join",
    );
}
