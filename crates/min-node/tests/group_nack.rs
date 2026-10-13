// SPDX-License-Identifier: Apache-2.0
//! TASK-220 at the receiver: a live group message Bob can never open in
//! MLS — an epoch he has left — is named back to the member that carried
//! it in a `min:group_nack`, not buffered for a Commit that cannot help. A
//! message of an epoch ahead still waits for its Commit, and waits again
//! when one Commit is not enough.
//!
//! Bob's receive handler is driven directly; Alice is a bare registry that
//! encrypts and commits. The sender half (keep, resend) is in
//! `node::tests::pair_carry_direct_tests`.

use std::sync::Arc;

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::app::frame_live;
use min_node::group::session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_node::{EventSink, Metrics, NodeEvent};
use min_path::{PathEntry, PathTable};
use min_ratchet::pair_registry::PairRegistry;
use min_transport::{Transport, TransportAddr};
use tokio::sync::mpsc;

const WALL_EPOCH_MS: u64 = 1_700_000_000_000;
const NOW_MS: i64 = WALL_EPOCH_MS as i64;
const ENVELOPE_TS: f64 = (WALL_EPOCH_MS / 1000) as f64;

struct NullTransport;

impl Transport for NullTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(id: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(id, "lxmf", &["delivery"])
        .unwrap()
        .hash
}

struct Scene {
    alice: PrivateIdentity,
    alice_reg: GroupRegistry,
    alice_store: min_store::Store,
    bob: PrivateIdentity,
    bob_reg: GroupRegistry,
    bob_store: min_store::Store,
    path: PathTable,
    pairs: PairRegistry,
    gid: Vec<u8>,
    metrics: Arc<Metrics>,
    sink: Option<EventSink>,
    events: mpsc::Receiver<NodeEvent>,
}

/// Alice owns a group with Bob; both at epoch 1. Bob knows Alice's path.
fn scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice.public());
    let bob_dest = lxmf_dest(&bob.public());
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, 1_000)
        .expect("create_group");
    let kp = bob_reg
        .handle_kp_request(&bob, alice_dest, 1_000)
        .expect("kp_req");
    let out = alice_reg
        .handle_kp_response(bob_dest, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some");
    bob_reg
        .handle_welcome(&bob, &out.welcome_bytes, None, &mut bob_store)
        .expect("bob joins");
    let mut path = PathTable::new();
    path.seed(
        alice_dest,
        PathEntry {
            public_identity: alice.public(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
    let metrics = Arc::new(Metrics::default());
    let (tx, events) = mpsc::channel(64);
    Scene {
        alice,
        alice_reg,
        alice_store,
        bob,
        bob_reg,
        bob_store,
        path,
        pairs: PairRegistry::default(),
        gid,
        sink: Some(EventSink::test(tx).with_metrics(metrics.clone())),
        metrics,
        events,
    }
}

impl Scene {
    fn bob_dest(&self) -> [u8; ADDRESS_LEN] {
        lxmf_dest(&self.bob.public())
    }

    /// Alice's live message at her current epoch.
    fn live(&mut self, body: &[u8]) -> Vec<u8> {
        let ct = self
            .alice_reg
            .session_mut(&self.gid)
            .unwrap()
            .encrypt(&frame_live(NOW_MS - 1_000, body))
            .expect("encrypt");
        min_lxmf::build_mls_app_msg(&self.alice, self.bob_dest(), ENVELOPE_TS, &self.gid, &ct)
    }

    /// Alice adds a fresh member; her Commit, addressed to Bob.
    fn add_member(&mut self) -> Vec<u8> {
        let newcomer = PrivateIdentity::generate();
        let newcomer_dest = lxmf_dest(&newcomer.public());
        let alice_dest = lxmf_dest(&self.alice.public());
        self.alice_reg
            .register_pending_invite(&self.alice, &self.gid, newcomer_dest, 2_000)
            .expect("register_pending");
        let kp = GroupRegistry::new()
            .handle_kp_request(&newcomer, alice_dest, 1_000)
            .expect("kp_req");
        let out = self
            .alice_reg
            .handle_kp_response(newcomer_dest, &kp, &mut self.alice_store)
            .expect("kp_resp")
            .expect("Some");
        min_lxmf::build_mls_commit(&self.alice, self.bob_dest(), ENVELOPE_TS, &out.commit_bytes)
            .expect("fits the cap")
    }

    async fn feed(&mut self, wire: Vec<u8>) {
        let parsed = min_lxmf::parse(&wire).expect("parse");
        min_lxmf::verify(&parsed, &self.alice.public(), &wire).expect("verify");
        let outcome = LxmfOutcome::from_parsed(parsed, true);
        let handled = handle_incoming_group_meta_paired(
            min_node::Clock::virtual_paused(WALL_EPOCH_MS),
            &self.sink,
            &mut self.bob_store,
            &self.bob,
            &NullTransport,
            &self.path,
            &mut self.bob_reg,
            &mut self.pairs,
            &outcome,
            &mut Default::default(),
        )
        .await;
        assert!(handled, "the group handler takes the message");
    }

    fn epoch(&mut self) -> u64 {
        self.bob_reg.session_mut(&self.gid).unwrap().current_epoch()
    }

    fn received(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Ok(ev) = self.events.try_recv() {
            if let NodeEvent::GroupMessageReceived { plaintext, .. } = ev {
                out.push(plaintext);
            }
        }
        out
    }
}

/// Bob left epoch 1 for epoch 2; Alice's epoch-1 message reaches him late.
/// No Commit opens it: it is named back to Alice, not buffered.
#[tokio::test(start_paused = true)]
async fn a_message_of_an_epoch_left_is_named_back_and_not_buffered() {
    let mut s = scene();
    let old = s.live(b"epoch 1");
    let to_epoch_2 = s.add_member();
    s.feed(to_epoch_2).await;
    assert_eq!(s.epoch(), 2, "scene: bob at epoch 2");

    s.feed(old).await;
    let m = s.metrics.snapshot();
    assert_eq!(m.group_decrypt_failed_epoch, 1, "scene: refused as epoch");
    assert_eq!((m.group_nack_named, m.group_nack_unnamed), (1, 0));
    assert_eq!(s.bob_reg.buffered_count(), 0, "no Commit can open it");
    assert_eq!(s.bob_reg.nacks_waiting(), 0, "the NACK left");
    assert!(s.received().is_empty());
}

/// The same loss with no path to the carrier is counted unnamed.
#[tokio::test(start_paused = true)]
async fn a_loss_with_no_path_to_the_carrier_is_counted_unnamed() {
    let mut s = scene();
    let old = s.live(b"epoch 1");
    let to_epoch_2 = s.add_member();
    s.feed(to_epoch_2).await;
    s.path = PathTable::new();

    s.feed(old).await;
    let m = s.metrics.snapshot();
    assert_eq!((m.group_nack_named, m.group_nack_unnamed), (0, 1));
    assert_eq!(s.bob_reg.nacks_waiting(), 0);
}

/// A message two epochs ahead waits for its Commit, and waits again after
/// the first Commit: neither is named back, and both open in the end.
#[tokio::test(start_paused = true)]
async fn a_message_still_ahead_after_a_commit_waits_for_the_next() {
    let mut s = scene();
    let to_epoch_2 = s.add_member();
    let at_epoch_2 = s.live(b"epoch 2");
    let to_epoch_3 = s.add_member();
    let at_epoch_3 = s.live(b"epoch 3");

    s.feed(at_epoch_3).await;
    s.feed(at_epoch_2).await;
    assert_eq!(s.bob_reg.buffered_count(), 2, "both ahead, both wait");
    s.feed(to_epoch_2).await;
    assert_eq!(s.received(), vec![b"epoch 2".to_vec()]);
    assert_eq!(s.bob_reg.buffered_count(), 1, "epoch 3 waits again");
    s.feed(to_epoch_3).await;
    assert_eq!(s.received(), vec![b"epoch 3".to_vec()]);
    let m = s.metrics.snapshot();
    assert_eq!((m.group_nack_named, m.group_nack_unnamed), (0, 0));
    assert_eq!(s.bob_reg.buffered_count(), 0);
}

/// A second copy of a message Bob opened — two carriers, or a propagation
/// node after the direct copy — does not open again in MLS. It is no loss:
/// nothing is named back, live or at the flush after a Commit.
#[tokio::test(start_paused = true)]
async fn a_second_copy_of_an_opened_message_is_not_named() {
    let mut s = scene();
    let live = s.live(b"once");
    s.feed(live.clone()).await;
    s.feed(live).await;
    assert_eq!(s.received(), vec![b"once".to_vec()]);
    let m = s.metrics.snapshot();
    assert_eq!(
        m.group_decrypt_failed_past
            + m.group_decrypt_failed_future
            + m.group_decrypt_failed_epoch
            + m.group_decrypt_failed_other,
        1,
        "scene: the copy is refused by MLS"
    );
    assert_eq!((m.group_nack_named, m.group_nack_unnamed), (0, 0), "live");

    let to_epoch_2 = s.add_member();
    let ahead = s.live(b"ahead");
    s.feed(ahead.clone()).await;
    s.feed(ahead).await;
    assert_eq!(s.bob_reg.buffered_count(), 2, "scene: both copies wait");
    s.feed(to_epoch_2).await;
    assert_eq!(s.received(), vec![b"ahead".to_vec()]);
    let m = s.metrics.snapshot();
    assert_eq!((m.group_nack_named, m.group_nack_unnamed), (0, 0), "flush");
}
