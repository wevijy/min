// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §5 on the receive path: a live group message carries
//! `GROUP_APP_VER ‖ msg_ts_ms ‖ body` in its MLS plaintext, the history row
//! takes its time from `msg_ts_ms` (not from the LXMF envelope, not from the
//! moment of a flush), and every refused decrypt is counted by kind. A
//! message is delivered once however many copies arrive (dedup). A catch-up
//! (`min:group_catchup`) is taken only when addressed to Bob, young enough,
//! and from a member of a group Bob holds.
//!
//! Bob's receive handler (`handle_incoming_group_meta`) is driven directly;
//! Alice is a bare registry that encrypts and commits.

use std::sync::Arc;

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_lxmf::{CatchupMessage, GroupCatchup};
use min_node::catchup_hold::{GROUP_CATCHUP_HOLD_PER_GROUP, GROUP_CATCHUP_HOLD_TTL_MS};
use min_node::events::LxmfOutcome;
use min_node::group::app::{frame_live, GROUP_CATCHUP_MAX_AGE_MS};
use min_node::group::session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_node::{EventSink, Metrics, NodeEvent};
use min_path::{PathEntry, PathTable};
use min_ratchet::pair_registry::{InboundPair, PairRegistry, SenderTrust};
use min_transport::{Transport, TransportAddr};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// Bob's clock (Unix ms); the handler's `now`.
const WALL_EPOCH_MS: u64 = 1_700_000_000_000;
const NOW_MS: i64 = WALL_EPOCH_MS as i64;
/// The LXMF envelope's timestamp: deliberately not any message's stamp.
const ENVELOPE_TS: f64 = (WALL_EPOCH_MS / 1000) as f64 - 3_600.0;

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
    /// Bob's inbound pairs: the trust a held catch-up is graded by.
    pairs: PairRegistry,
    gid: Vec<u8>,
    metrics: Arc<Metrics>,
    sink: Option<EventSink>,
    events: mpsc::Receiver<NodeEvent>,
}

/// Alice owns a group with Bob; both at epoch 1. Bob knows Alice's path,
/// so her messages verify and her commits bind.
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

    /// Alice's live message stamped `msg_ts_ms`, at her current epoch.
    fn live(&mut self, gid: &[u8], msg_ts_ms: i64, body: &[u8]) -> Vec<u8> {
        let ct = self
            .alice_reg
            .session_mut(&self.gid)
            .unwrap()
            .encrypt(&frame_live(msg_ts_ms, body))
            .expect("encrypt");
        min_lxmf::build_mls_app_msg(&self.alice, self.bob_dest(), ENVELOPE_TS, gid, &ct)
    }

    /// Alice adds a fresh member; returns her Commit, addressed to Bob.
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

    /// Alice adds Carol, an ordinary member Bob has no dest for (only the
    /// owner and role holders are bound at join). Returns Carol, her
    /// registry at the new epoch, and Alice's Commit addressed to Bob.
    fn add_carol(&mut self) -> (PrivateIdentity, GroupRegistry, Vec<u8>) {
        let carol = PrivateIdentity::generate();
        let carol_dest = lxmf_dest(&carol.public());
        let alice_dest = lxmf_dest(&self.alice.public());
        let mut carol_reg = GroupRegistry::new();
        let mut carol_store = min_store::Store::open_in_memory().unwrap();
        self.alice_reg
            .register_pending_invite(&self.alice, &self.gid, carol_dest, 2_000)
            .expect("register_pending");
        let kp = carol_reg
            .handle_kp_request(&carol, alice_dest, 1_000)
            .expect("kp_req");
        let out = self
            .alice_reg
            .handle_kp_response(carol_dest, &kp, &mut self.alice_store)
            .expect("kp_resp")
            .expect("Some");
        carol_reg
            .handle_welcome(&carol, &out.welcome_bytes, None, &mut carol_store)
            .expect("carol joins");
        let commit = min_lxmf::build_mls_commit(
            &self.alice,
            self.bob_dest(),
            ENVELOPE_TS,
            &out.commit_bytes,
        )
        .expect("fits the cap");
        (carol, carol_reg, commit)
    }

    /// Bob learns `id`'s path, so a message signed by `id` verifies.
    fn know(&mut self, id: &PrivateIdentity) {
        self.path.seed(
            lxmf_dest(&id.public()),
            PathEntry {
                public_identity: id.public(),
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }

    /// A verified catch-up from `from` to `to` with `messages` of `gid`.
    fn catchup(
        from: &PrivateIdentity,
        to: [u8; ADDRESS_LEN],
        gid: &[u8],
        messages: &[(i64, &[u8])],
    ) -> LxmfOutcome {
        let catchup = GroupCatchup {
            group_id: gid.to_vec(),
            messages: messages
                .iter()
                .map(|(msg_ts_ms, body)| CatchupMessage {
                    msg_ts_ms: *msg_ts_ms,
                    body: body.to_vec(),
                })
                .collect(),
        };
        let wire = min_lxmf::build_group_catchup(from, to, ENVELOPE_TS, &catchup).expect("build");
        LxmfOutcome::from_parsed(min_lxmf::parse(&wire).expect("parse"), true)
    }

    async fn feed(&mut self, wire: Vec<u8>) {
        let parsed = min_lxmf::parse(&wire).expect("parse");
        min_lxmf::verify(&parsed, &self.alice.public(), &wire).expect("verify");
        let outcome = LxmfOutcome::from_parsed(parsed, true);
        self.feed_outcome(outcome).await;
    }

    async fn feed_outcome(&mut self, outcome: LxmfOutcome) {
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

    /// `(ts_ms, body)` of Bob's history, oldest first.
    fn history(&self) -> Vec<(i64, Vec<u8>)> {
        let mut rows: Vec<_> = self
            .bob_store
            .group_history(&self.gid, 100)
            .unwrap()
            .into_iter()
            .map(|r| (r.ts_ms, r.plaintext))
            .collect();
        rows.sort();
        rows
    }

    /// `member`'s live message stamped `msg_ts_ms`, carried to Bob by
    /// `carrier`.
    async fn relay(
        &mut self,
        member: &PrivateIdentity,
        member_reg: &mut GroupRegistry,
        carrier: [u8; ADDRESS_LEN],
        msg_ts_ms: i64,
        body: &[u8],
    ) {
        let ct = member_reg
            .session_mut(&self.gid)
            .unwrap()
            .encrypt(&frame_live(msg_ts_ms, body))
            .expect("encrypt");
        let wire =
            min_lxmf::build_mls_app_msg(member, self.bob_dest(), ENVELOPE_TS, &self.gid, &ct);
        let mut outcome = LxmfOutcome::from_parsed(min_lxmf::parse(&wire).unwrap(), true);
        outcome.source_hash = carrier;
        self.feed_outcome(outcome).await;
    }

    /// The `sender` of each `GroupMessageReceived` so far.
    fn senders(&mut self) -> Vec<Option<[u8; ADDRESS_LEN]>> {
        let mut out = Vec::new();
        while let Ok(ev) = self.events.try_recv() {
            if let NodeEvent::GroupMessageReceived { sender, .. } = ev {
                out.push(sender);
            }
        }
        out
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

#[tokio::test(start_paused = true)]
async fn a_live_message_is_stored_at_its_stamp() {
    let mut s = scene();
    let stamp = NOW_MS - 5_000;
    let gid = s.gid.clone();
    let wire = s.live(&gid, stamp, b"hi");
    s.feed(wire).await;

    assert_eq!(s.received(), vec![b"hi".to_vec()], "the body, unframed");
    assert_eq!(s.history(), vec![(stamp, b"hi".to_vec())]);
}

#[tokio::test(start_paused = true)]
async fn a_stamp_from_the_future_is_stored_at_our_clock() {
    let mut s = scene();
    let gid = s.gid.clone();
    let wire = s.live(&gid, NOW_MS + 60_000, b"late clock");
    s.feed(wire).await;
    assert_eq!(s.history(), vec![(NOW_MS, b"late clock".to_vec())]);
}

#[tokio::test(start_paused = true)]
async fn a_message_for_an_unknown_group_is_counted() {
    let mut s = scene();
    let wire = s.live(&[0x5A; 16], NOW_MS, b"lost");
    s.feed(wire).await;
    assert_eq!(s.metrics.snapshot().group_msg_unknown_group, 1);
    assert!(s.received().is_empty());
}

/// Bob is at epoch 1. Alice's message at epoch 2 and another at epoch 3
/// arrive before any Commit: two refusals of kind `epoch`, both buffered.
/// The Commit to epoch 2 flushes the buffer: the epoch-2 message opens and
/// is stored at its own stamp, the epoch-3 one is refused again, counted.
#[tokio::test(start_paused = true)]
async fn another_epoch_is_counted_live_and_at_the_flush() {
    let mut s = scene();
    let gid = s.gid.clone();
    let to_epoch_2 = s.add_member();
    let at_epoch_2 = s.live(&gid, NOW_MS - 9_000, b"epoch 2");
    let _to_epoch_3 = s.add_member();
    let at_epoch_3 = s.live(&gid, NOW_MS - 8_000, b"epoch 3");

    s.feed(at_epoch_2).await;
    s.feed(at_epoch_3).await;
    let snap = s.metrics.snapshot();
    assert_eq!(snap.group_decrypt_failed_epoch, 2, "live, one per message");
    assert!(s.received().is_empty());

    s.feed(to_epoch_2).await;
    let snap = s.metrics.snapshot();
    assert_eq!(snap.group_decrypt_failed_epoch, 3, "the flush counts too");
    assert_eq!(
        snap.group_decrypt_failed_past
            + snap.group_decrypt_failed_future
            + snap.group_decrypt_failed_other,
        0
    );
    assert_eq!(s.received(), vec![b"epoch 2".to_vec()]);
    assert_eq!(s.history(), vec![(NOW_MS - 9_000, b"epoch 2".to_vec())]);
}

/// Hard cutover (§8): a plaintext without the frame is not read.
#[tokio::test(start_paused = true)]
async fn an_unframed_plaintext_is_not_read() {
    let mut s = scene();
    let ct = s
        .alice_reg
        .session_mut(&s.gid)
        .unwrap()
        .encrypt(b"pre-cutover")
        .unwrap();
    let wire = min_lxmf::build_mls_app_msg(&s.alice, s.bob_dest(), ENVELOPE_TS, &s.gid, &ct);
    s.feed(wire).await;
    assert!(s.received().is_empty());
    assert!(s.history().is_empty());
}

/// Two copies of one message (same sender, stamp and body; two MLS
/// ciphertexts, as a resend makes): one event, one row.
#[tokio::test(start_paused = true)]
async fn a_repeated_message_is_delivered_once() {
    let mut s = scene();
    let gid = s.gid.clone();
    let first = s.live(&gid, NOW_MS - 5_000, b"once");
    let again = s.live(&gid, NOW_MS - 5_000, b"once");
    s.feed(first).await;
    s.feed(again).await;
    assert_eq!(s.received(), vec![b"once".to_vec()]);
    assert_eq!(s.history(), vec![(NOW_MS - 5_000, b"once".to_vec())]);
}

/// A copy after the flush that delivered the first is a repeat too.
#[tokio::test(start_paused = true)]
async fn a_repeat_after_the_flush_is_not_delivered_again() {
    let mut s = scene();
    let gid = s.gid.clone();
    let to_epoch_2 = s.add_member();
    let buffered = s.live(&gid, NOW_MS - 9_000, b"epoch 2");
    let again = s.live(&gid, NOW_MS - 9_000, b"epoch 2");
    s.feed(buffered).await;
    s.feed(to_epoch_2).await;
    assert_eq!(
        s.received(),
        vec![b"epoch 2".to_vec()],
        "the flush delivers"
    );
    s.feed(again).await;
    assert!(s.received().is_empty(), "the copy does not");
    assert_eq!(s.history(), vec![(NOW_MS - 9_000, b"epoch 2".to_vec())]);
}

/// After a restart the process remembers nothing; the row taken before it
/// stops the copy.
#[tokio::test(start_paused = true)]
async fn a_row_from_before_a_restart_stops_the_copy() {
    let mut s = scene();
    let gid = s.gid.clone();
    let alice_dest = lxmf_dest(&s.alice.public());
    s.bob_store
        .group_inbox_insert(
            &gid,
            alice_dest,
            &s.alice.public().sign_pub_bytes(),
            false,
            b"before",
            NOW_MS - 7_000,
            NOW_MS - 7_000,
        )
        .unwrap()
        .expect("a new row");
    let wire = s.live(&gid, NOW_MS - 7_000, b"before");
    s.feed(wire).await;
    assert!(s.received().is_empty());
    assert_eq!(s.history(), vec![(NOW_MS - 7_000, b"before".to_vec())]);
}

/// A locked store takes no row; the process still delivers once.
#[tokio::test(start_paused = true)]
async fn on_a_locked_store_a_repeat_is_delivered_once() {
    let mut s = scene();
    let gid = s.gid.clone();
    let first = s.live(&gid, NOW_MS - 5_000, b"locked");
    let again = s.live(&gid, NOW_MS - 5_000, b"locked");
    s.bob_store.lock();
    s.feed(first).await;
    s.feed(again).await;
    assert_eq!(s.received(), vec![b"locked".to_vec()]);
}

/// §5 step 4: the dedup key is the sender's key, not the author dest.
/// Carol's resend comes carried by Carol herself and by Dave, and Bob learns
/// her binding between the copies, so the first has no author and the
/// second names her (TASK-317: the carrier never does). They are one message.
#[tokio::test(start_paused = true)]
async fn copies_from_two_carriers_are_one_message() {
    let mut s = scene();
    feed_two_carriers(&mut s, false).await;
    assert_eq!(s.received(), vec![b"carried".to_vec()]);
    assert_eq!(s.history(), vec![(NOW_MS - 5_000, b"carried".to_vec())]);
}

/// The same on a locked store, where the process's set is the only layer.
#[tokio::test(start_paused = true)]
async fn on_a_locked_store_copies_from_two_carriers_are_one_message() {
    let mut s = scene();
    feed_two_carriers(&mut s, true).await;
    assert_eq!(s.received(), vec![b"carried".to_vec()]);
}

/// Carol joins, then her one message comes twice, carried by Carol and by
/// Dave; `lock` locks Bob's store before the copies.
async fn feed_two_carriers(s: &mut Scene, lock: bool) {
    let (carol, mut carol_reg, commit) = s.add_carol();
    s.feed(commit).await;
    let carol_dest = lxmf_dest(&carol.public());
    let dave_dest = lxmf_dest(&PrivateIdentity::generate().public());
    if lock {
        s.bob_store.lock();
    }
    s.relay(
        &carol,
        &mut carol_reg,
        carol_dest,
        NOW_MS - 5_000,
        b"carried",
    )
    .await;
    s.know(&carol);
    s.relay(
        &carol,
        &mut carol_reg,
        dave_dest,
        NOW_MS - 5_000,
        b"carried",
    )
    .await;
}

/// TASK-317: Carol's message carried by Dave, while Bob has no binding for
/// either of them, is not Dave's. Dave only delivered it; the author is
/// unknown until Carol's binding arrives.
#[tokio::test(start_paused = true)]
async fn a_relayed_message_of_an_unbound_sender_is_not_the_carriers() {
    let mut s = scene();
    let (carol, mut carol_reg, commit) = s.add_carol();
    s.feed(commit).await;
    let dave_dest = lxmf_dest(&PrivateIdentity::generate().public());
    s.relay(
        &carol,
        &mut carol_reg,
        dave_dest,
        NOW_MS - 5_000,
        b"relayed",
    )
    .await;

    let rows = s.bob_store.group_history(&s.gid, 100).unwrap();
    assert_eq!(rows.len(), 1, "execution proof: the message was stored");
    assert_ne!(rows[0].sender, dave_dest, "the carrier is not the author");
    assert_eq!(rows[0].sender, min_store::GROUP_AUTHOR_UNKNOWN);
    assert_eq!(s.senders(), vec![None], "the UI hears no author either");
}

/// TASK-317: once Carol's binding is known (her announce reaches Bob's path
/// table), her next message — relayed by Dave again — is hers, and so is the
/// one Bob stored without an author.
#[tokio::test(start_paused = true)]
async fn a_late_binding_names_the_earlier_messages_of_its_sender() {
    let mut s = scene();
    let (carol, mut carol_reg, commit) = s.add_carol();
    s.feed(commit).await;
    let carol_dest = lxmf_dest(&carol.public());
    let dave_dest = lxmf_dest(&PrivateIdentity::generate().public());
    s.relay(&carol, &mut carol_reg, dave_dest, NOW_MS - 6_000, b"before")
        .await;
    assert_eq!(s.senders(), vec![None], "precondition: no binding yet");

    s.know(&carol);
    s.relay(&carol, &mut carol_reg, dave_dest, NOW_MS - 5_000, b"after")
        .await;

    assert_eq!(s.senders(), vec![Some(carol_dest)]);
    let rows: Vec<_> = s
        .bob_store
        .group_history(&s.gid, 100)
        .unwrap()
        .into_iter()
        .map(|r| (r.plaintext, r.sender))
        .collect();
    assert_eq!(
        rows,
        vec![
            (b"before".to_vec(), carol_dest),
            (b"after".to_vec(), carol_dest)
        ]
    );
}

/// §5 step 5: a catch-up message is delivered at its sender's stamp.
#[tokio::test(start_paused = true)]
async fn a_catchup_is_delivered_at_its_stamp() {
    let mut s = scene();
    let gid = s.gid.clone();
    let outcome = Scene::catchup(&s.alice, s.bob_dest(), &gid, &[(NOW_MS - 5_000, b"late")]);
    s.feed_outcome(outcome).await;
    assert_eq!(s.received(), vec![b"late".to_vec()]);
    assert_eq!(s.history(), vec![(NOW_MS - 5_000, b"late".to_vec())]);
}

/// §5 step 1: a catch-up signed for another member, handed on to Bob, is
/// not taken, though Alice's signature on it is real.
#[tokio::test(start_paused = true)]
async fn a_catchup_for_another_dest_is_dropped() {
    let mut s = scene();
    let gid = s.gid.clone();
    let yan = lxmf_dest(&PrivateIdentity::generate().public());
    let outcome = Scene::catchup(&s.alice, yan, &gid, &[(NOW_MS - 5_000, b"not yours")]);
    s.feed_outcome(outcome).await;
    assert!(s.received().is_empty());
    assert_eq!(s.metrics.snapshot().group_catchup_wrong_dest, 1);
}

/// §5 step 2: a message older than `GROUP_CATCHUP_MAX_AGE_MS` is refused
/// alone; the rest of the batch is taken.
#[tokio::test(start_paused = true)]
async fn a_stale_message_in_a_catchup_is_dropped_alone() {
    let mut s = scene();
    let gid = s.gid.clone();
    let stale = NOW_MS - GROUP_CATCHUP_MAX_AGE_MS - 1;
    let outcome = Scene::catchup(
        &s.alice,
        s.bob_dest(),
        &gid,
        &[(stale, b"stale"), (NOW_MS - 5_000, b"fresh")],
    );
    s.feed_outcome(outcome).await;
    assert_eq!(s.received(), vec![b"fresh".to_vec()]);
    assert_eq!(s.metrics.snapshot().group_catchup_stale, 1);
}

/// §5 step 3: a catch-up for a group Bob does not hold is dropped and
/// counted (a message before the join is not kept, §9).
#[tokio::test(start_paused = true)]
async fn a_catchup_for_a_group_not_held_is_counted() {
    let mut s = scene();
    let outcome = Scene::catchup(
        &s.alice,
        s.bob_dest(),
        &[0xEE; 32],
        &[(NOW_MS - 5_000, b"elsewhere")],
    );
    s.feed_outcome(outcome).await;
    assert!(s.received().is_empty());
    assert_eq!(s.metrics.snapshot().group_catchup_unheld, 1);
}

/// §5 step 3: Carol's catch-up is taken while she is a member and not
/// once Bob has merged her removal.
#[tokio::test(start_paused = true)]
async fn a_catchup_from_a_removed_member_is_not_delivered() {
    let mut s = scene();
    let (carol, _carol_reg, commit) = s.add_carol();
    s.feed(commit).await;
    s.know(&carol);
    let gid = s.gid.clone();
    let bob_dest = s.bob_dest();
    let before = Scene::catchup(&carol, bob_dest, &gid, &[(NOW_MS - 5_000, b"member")]);
    s.feed_outcome(before).await;
    assert_eq!(s.received(), vec![b"member".to_vec()], "the control");

    let carol_dest = lxmf_dest(&carol.public());
    let removal = s
        .alice_reg
        .remove_member(&s.alice, &gid, carol_dest, &mut s.alice_store)
        .expect("remove carol");
    let commit = min_lxmf::build_mls_commit(&s.alice, bob_dest, ENVELOPE_TS, &removal.commit_bytes)
        .expect("fits the cap");
    s.feed(commit).await;
    let after = Scene::catchup(&carol, bob_dest, &gid, &[(NOW_MS - 4_000, b"removed")]);
    s.feed_outcome(after).await;
    assert!(s.received().is_empty());
    assert!(s.bob_reg.held_catchup_bytes(&gid) > 0, "held, not dropped");

    // §5: held a TTL from its arrival, then dropped undelivered.
    let expires_ms = NOW_MS + GROUP_CATCHUP_HOLD_TTL_MS;
    assert_eq!(s.bob_reg.expire_held_catchups(expires_ms - 1), 0);
    assert_eq!(s.bob_reg.expire_held_catchups(expires_ms), 1);
    assert_eq!(s.bob_reg.held_catchup_bytes(&gid), 0);
    assert!(s.received().is_empty());
}

/// §5: Carol's catch-up outruns the Commit that makes her a member; Bob
/// holds it and delivers it once he merges that Commit.
#[tokio::test(start_paused = true)]
async fn a_catchup_before_its_senders_commit_is_delivered_at_the_commit() {
    let mut s = scene();
    let (carol, _carol_reg, commit) = s.add_carol();
    s.know(&carol);
    let gid = s.gid.clone();
    let early = Scene::catchup(&carol, s.bob_dest(), &gid, &[(NOW_MS - 5_000, b"early")]);
    s.feed_outcome(early).await;
    assert!(s.received().is_empty(), "not a member yet");
    assert!(s.bob_reg.held_catchup_bytes(&gid) > 0);

    s.feed(commit).await;
    assert_eq!(s.received(), vec![b"early".to_vec()]);
    assert_eq!(s.bob_reg.held_catchup_bytes(&gid), 0);
    assert_eq!(s.history(), vec![(NOW_MS - 5_000, b"early".to_vec())]);
}

/// §5: leaving a group drops what is held for it.
#[tokio::test(start_paused = true)]
async fn leaving_the_group_drops_its_held_catchups() {
    let mut s = scene();
    let (carol, _carol_reg, _commit) = s.add_carol();
    s.know(&carol);
    let gid = s.gid.clone();
    let early = Scene::catchup(&carol, s.bob_dest(), &gid, &[(NOW_MS - 5_000, b"early")]);
    s.feed_outcome(early).await;
    assert!(s.bob_reg.held_catchup_bytes(&gid) > 0, "the control");

    let left = s
        .bob_reg
        .leave_group(&gid, &mut s.bob_store)
        .expect("leave");
    assert_eq!(left.held_catchups, 1);
    assert_eq!(s.bob_reg.held_catchup_bytes(&gid), 0);
}

/// §5, the hold's scope: strangers flooding the group are evicted before
/// Carol, a contact who sent first with as large a share, and catch-ups of
/// groups Bob does not hold are not held at all.
#[tokio::test(start_paused = true)]
async fn a_flood_of_strangers_does_not_evict_a_contact() {
    const FLOOD: usize = 64;
    let body = vec![0xB0; 16 * 1024];
    let mut s = scene();
    let (carol, _carol_reg, commit) = s.add_carol();
    s.know(&carol);
    let now_secs = WALL_EPOCH_MS / 1000;
    s.pairs.accept_inbound(
        InboundPair {
            sender: lxmf_dest(&carol.public()),
            seed: Zeroizing::new([0xC0; 32]),
            established_at: now_secs,
            expires_at: now_secs + 86_400,
            trust: SenderTrust::Contact,
            last_used: now_secs,
        },
        now_secs,
    );
    let gid = s.gid.clone();
    let bob_dest = s.bob_dest();
    let first = Scene::catchup(&carol, bob_dest, &gid, &[(NOW_MS - 5_000, &body)]);
    s.feed_outcome(first).await;

    for n in 0..FLOOD {
        let stranger = PrivateIdentity::generate();
        s.know(&stranger);
        let into_group = Scene::catchup(&stranger, bob_dest, &gid, &[(NOW_MS - 4_000, &body)]);
        s.feed_outcome(into_group).await;
        let mut elsewhere = [0xEE; 32];
        elsewhere[0] = n as u8;
        let unheld = Scene::catchup(&stranger, bob_dest, &elsewhere, &[(NOW_MS - 4_000, &body)]);
        s.feed_outcome(unheld).await;
    }
    let m = s.metrics.snapshot();
    assert_eq!(m.group_catchup_unheld, FLOOD as u64);
    assert!(m.group_catchup_held_evicted_stranger >= 1);
    assert!(s.bob_reg.held_catchup_bytes(&gid) <= GROUP_CATCHUP_HOLD_PER_GROUP);
    assert!(s.received().is_empty());

    s.feed(commit).await;
    assert_eq!(
        s.received(),
        vec![body],
        "Carol's catch-up outlived the flood"
    );
}

/// §5 and §9: before Bob answers Dave's invitation to group H, neither a
/// catch-up nor a live message of H is kept, and saying yes delivers none.
#[tokio::test(start_paused = true)]
async fn nothing_of_a_group_is_kept_before_the_join() {
    let mut s = scene();
    let dave = PrivateIdentity::generate();
    let dave_dest = lxmf_dest(&dave.public());
    let bob_dest = s.bob_dest();
    let mut dave_reg = GroupRegistry::new();
    let mut dave_store = min_store::Store::open_in_memory().unwrap();
    let group_h = dave_reg
        .create_group(&dave, &[bob_dest], &mut dave_store, 1_000)
        .expect("create_group");
    let kp = s
        .bob_reg
        .handle_kp_request(&s.bob, dave_dest, 1_000)
        .expect("kp_req");
    let out = dave_reg
        .handle_kp_response(bob_dest, &kp, &mut dave_store)
        .expect("kp_resp")
        .expect("Some");
    s.bob_reg
        .receive_welcome(
            &s.bob,
            &out.welcome_bytes,
            dave_dest,
            &mut s.bob_store,
            NOW_MS,
        )
        .expect("offered");
    s.know(&dave);

    let catchup = Scene::catchup(&dave, bob_dest, &group_h, &[(NOW_MS - 5_000, b"early")]);
    s.feed_outcome(catchup).await;
    let ct = dave_reg
        .session_mut(&group_h)
        .unwrap()
        .encrypt(&frame_live(NOW_MS - 4_000, b"live"))
        .expect("encrypt");
    let live = min_lxmf::build_mls_app_msg(&dave, bob_dest, ENVELOPE_TS, &group_h, &ct);
    let parsed = min_lxmf::parse(&live).expect("parse");
    s.feed_outcome(LxmfOutcome::from_parsed(parsed, true)).await;
    let m = s.metrics.snapshot();
    assert_eq!(m.group_catchup_unheld, 1);
    assert_eq!(m.group_msg_unknown_group, 1);

    s.bob_reg
        .answer_group_invite(&s.bob, &dave_dest, true, &mut s.bob_store, NOW_MS)
        .expect("joined");
    assert!(s.bob_reg.session_mut(&group_h).is_some(), "the control");
    assert!(s.received().is_empty());
    assert!(s.bob_store.group_history(&group_h, 100).unwrap().is_empty());
}

/// An unverified outcome carries no catch-up: Alice's name on it proves
/// nothing.
#[test]
fn an_unverified_catchup_carries_nothing() {
    let alice = PrivateIdentity::generate();
    let catchup = GroupCatchup {
        group_id: vec![0xE1; 32],
        messages: vec![CatchupMessage {
            msg_ts_ms: NOW_MS,
            body: b"forged".to_vec(),
        }],
    };
    let bob = lxmf_dest(&PrivateIdentity::generate().public());
    let wire = min_lxmf::build_group_catchup(&alice, bob, ENVELOPE_TS, &catchup).expect("build");
    let parsed = min_lxmf::parse(&wire).expect("parse");
    assert!(parsed.group_catchup.is_some(), "the wire carries it");
    assert!(LxmfOutcome::from_parsed(parsed, false)
        .group_catchup
        .is_none());
}
