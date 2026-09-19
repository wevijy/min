//! `LINK-PQ-UPGRADE` commit 2: the node arms of `plans/link-pq-upgrade.md`
//! §12. Every arm's outcome and control were written down before the code, in
//! the notes of task 115; the numbering here is that table's.
//!
//! One harness, three levels:
//! - **pair** — two `node_loop`s joined by a router that can drop, hold,
//!   corrupt or reorder frames by class and ordinal;
//! - **scripted I** — the test is the initiator against a real node: it builds
//!   the classical Link with the public `link_initiator` and drives the upgrade
//!   with `min_ratchet::link_upgrade`, so it holds `base_classic` and can
//!   inject what an attacker with that key could;
//! - **scripted R** — the same for the responder side.
//!
//! A node's wire is [`Wire`]: frames it sends come out of a channel, frames
//! for it go in as parsed packets. Nothing here reaches into the node.

use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::events::PropagationSyncStatus;
use min_node::link_state::LinkRole;
use min_node::{
    node_loop, EventSink, Metrics, MetricsSnapshot, NodeCommand, NodeContext, NodeEvent,
};
use min_packet::link::compute_link_id;
use min_packet::DataPacket;
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{try_parse_packet, IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

mod common;

/// Stamp cost for these scenes: the work has to fit in milliseconds.
const COST: u32 = 4;
/// How long a scene waits for an outcome it expects.
const WAIT: Duration = Duration::from_secs(20);

// ───────────────────────────────── the wire ─────────────────────────────────

/// A node's transport: what it sends goes to `out`, what it receives comes
/// from `rx`.
struct Wire {
    rx: mpsc::Receiver<TransportEvent>,
    out: mpsc::UnboundedSender<Vec<u8>>,
}

impl Transport for Wire {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        let _ = self.out.send(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        let _ = self.out.send(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        let _ = self.out.send(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

fn addr(last: u8) -> TransportAddr {
    TransportAddr::Udp {
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last as u16),
        scope_id: 1,
    }
}

/// Who a node is: its identity's public half and its destinations.
#[derive(Clone)]
struct Ids {
    pub64: [u8; 64],
    propagation: Option<Destination>,
}

/// A running `node_loop` on a [`Wire`].
struct Node {
    ids: Ids,
    inject: mpsc::Sender<TransportEvent>,
    out: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    events: mpsc::Receiver<NodeEvent>,
    metrics: Arc<Metrics>,
    commands: mpsc::Sender<NodeCommand>,
    cancel: CancellationToken,
}

impl Node {
    /// Start a node. `propagation` gives it an `lxmf.propagation` destination
    /// (the upgrade's destination in the first slice); `seed` writes its store
    /// before the loop starts.
    fn start(
        name: &str,
        me: PrivateIdentity,
        config: Config,
        propagation: bool,
        seed: impl FnOnce(&Store),
    ) -> Self {
        let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let prop = propagation
            .then(|| Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap());
        let ids = Ids {
            pub64: me.public().to_bytes(),
            propagation: prop.clone(),
        };
        let store = Store::open_in_memory().expect("in-memory store");
        seed(&store);
        let metrics = Arc::new(Metrics::default());
        let (events_tx, events) = mpsc::channel::<NodeEvent>(4096);
        let (inject, rx) = mpsc::channel::<TransportEvent>(4096);
        let (out_tx, out) = mpsc::unbounded_channel::<Vec<u8>>();
        let (commands, cmd_rx) = mpsc::channel::<NodeCommand>(64);
        let cancel = CancellationToken::new();
        let ctx = NodeContext {
            clock: Default::default(),
            identity_name: name.to_string(),
            me,
            my_lxmf_dest: lxmf,
            my_propagation_dest: prop,
            store,
            seconds: 0,
            config,
            events_tx: Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
            shutdown: Some(cancel.clone()),
            commands: Some(cmd_rx),
        };
        let wire = Wire { rx, out: out_tx };
        tokio::spawn(async move { node_loop(wire, ctx).await });
        Self {
            ids,
            inject,
            out: Some(out),
            events,
            metrics,
            commands,
            cancel,
        }
    }

    fn snapshot(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Hand the node one frame, as its transport would.
    async fn feed(&self, from: TransportAddr, bytes: &[u8]) {
        let packet = try_parse_packet(bytes).expect("a frame the node's parser takes");
        self.inject
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await
            .expect("node_loop alive");
    }

    /// The node has handled everything fed before this call: it handles
    /// events one by one, so its answer to a marker comes after all of them.
    async fn barrier(&mut self) {
        let marker = addr(0xEE);
        self.inject
            .send(TransportEvent::PeerConnected(marker))
            .await
            .expect("node_loop alive");
        let seen = tokio::time::timeout(WAIT, async {
            while let Some(ev) = self.events.recv().await {
                if matches!(ev, NodeEvent::PeerConnected { addr } if addr == marker) {
                    return true;
                }
            }
            false
        })
        .await;
        assert!(matches!(seen, Ok(true)), "barrier marker lost: {seen:?}");
    }

    /// Wait for an event matching `pick`, dropping the others.
    async fn event<T>(&mut self, what: &str, mut pick: impl FnMut(&NodeEvent) -> Option<T>) -> T {
        tokio::time::timeout(WAIT, async {
            loop {
                let ev = self.events.recv().await.expect("node events closed");
                if let Some(v) = pick(&ev) {
                    return v;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {what} within {WAIT:?}"))
    }

    fn stop(&self) {
        self.cancel.cancel();
    }
}

// ──────────────────────────── a scripted Link end ────────────────────────────

/// The test's end of a Link to a real node: the classical keys, and a
/// Resource context of its own.
struct ScriptedLink {
    link_id: [u8; 16],
    base: Zeroizing<[u8; 64]>,
    role: LinkRole,
    /// The node sees the test at this transport address.
    me_at: TransportAddr,
    out: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl ScriptedLink {
    /// As I: send an LR to `dest` of `node`, finish on its LP.
    async fn initiate(node: &mut Node, dest: [u8; ADDRESS_LEN], me_at: TransportAddr) -> Self {
        let mut out = node.out.take().expect("the node's wire is free");
        let built = min_node::link_initiator::build_direct_link_request(dest, node.ids.pub64);
        node.feed(me_at, &built.lr.to_bytes()).await;
        let base = tokio::time::timeout(WAIT, async {
            loop {
                let frame = out.recv().await.expect("node wire closed");
                if let Some(IncomingPacket::LinkProof(lp)) = try_parse_packet(&frame) {
                    if let Some(dk) =
                        min_node::link_initiator::complete_initiated_link(&built.pending, &lp)
                    {
                        return dk;
                    }
                }
            }
        })
        .await
        .expect("the node proves the Link");
        Self {
            link_id: compute_link_id(&built.lr),
            base: Zeroizing::new(base),
            role: LinkRole::Initiator,
            me_at,
            out,
        }
    }

    /// A Link packet from the test, sealed under `key`.
    fn packet_under(&self, key: &[u8; 64], context: u8, plain: &[u8]) -> Vec<u8> {
        let sealed = min_crypto::seal_link(key, &self.link_id, self.role.tx_dir(), 0, plain);
        DataPacket::new_for_link(self.link_id, sealed, context).to_bytes()
    }

    fn packet(&self, context: u8, plain: &[u8]) -> Vec<u8> {
        self.packet_under(&self.base.clone(), context, plain)
    }

    async fn send(&self, node: &Node, context: u8, plain: &[u8]) {
        node.feed(self.me_at, &self.packet(context, plain)).await;
    }

    /// The next Link packet of this Link from the node, opened under `key`.
    /// Packets that do not open are returned as `None` plaintext.
    async fn next_under(&mut self, key: &[u8; 64]) -> Option<(u8, Option<Vec<u8>>)> {
        let wait = tokio::time::timeout(WAIT, async {
            loop {
                let frame = self.out.recv().await?;
                let Some(IncomingPacket::Data(data)) = try_parse_packet(&frame) else {
                    continue;
                };
                if data.target.as_link() != Some(&self.link_id) {
                    continue;
                }
                let plain = min_crypto::open_link(
                    key,
                    &self.link_id,
                    self.role.rx_dir(),
                    &data.encrypted_token,
                )
                .ok()
                .map(|(_, plain)| plain);
                return Some((data.context, plain));
            }
        });
        wait.await.ok().flatten()
    }

    /// Wait for a Link packet of `context` that opens under the classical key.
    async fn expect(&mut self, context: u8) -> Vec<u8> {
        let base = self.base.clone();
        loop {
            match self.next_under(&base).await {
                Some((c, Some(plain))) if c == context => return plain,
                Some(_) => continue,
                None => panic!("no packet of context {context:#04x} from the node"),
            }
        }
    }
}

// ─────────────────────────────── scene material ──────────────────────────────

fn prekeys_of(bob: &PrivateIdentity) -> ([u8; 32], [u8; 1568]) {
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    (bob.public().encryption_pub_bytes(), ek)
}

/// A `ver=3` envelope: no stamp, so only an allow-listed uploader stores it.
fn unstamped_envelope(body: &[u8]) -> Vec<u8> {
    let bob = PrivateIdentity::generate();
    let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let (x25519, ek) = prekeys_of(&bob);
    min_ratchet::offline_envelope::seal_offline_envelope(&dest, &x25519, &ek, body)
        .expect("seal ver=3")
}

fn core_hash(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::PublicIdentity::from_bytes(&identity.public_bytes())
        .unwrap()
        .hash()
}

fn propagation_of(identity: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&identity.public(), "lxmf", &["propagation"])
        .unwrap()
        .hash
}

/// A proved identity of `peer` on `dest`, as a bound bundle part A leaves it.
fn bound_row(dest: [u8; ADDRESS_LEN], peer: &PrivateIdentity) -> KnownDest {
    KnownDest {
        dest_hash: dest,
        identity_pub: peer.public().hybrid_bytes().expect("hybrid pub"),
        next_hop: None,
        hops: 1,
        last_seen_ms: min_store::now_ms(),
        prekey: None,
    }
}

// ─────────────────────────────────── N22 ─────────────────────────────────────

/// A PN whose operator lets `allowed` upload without a stamp, with `peer` in
/// its peer table and proved.
fn pn_with_allow_list(allowed: &PrivateIdentity, peer: &PrivateIdentity) -> Node {
    let mut config = Config::default();
    config.propagation.enabled = true;
    config.propagation.enforce_stamps = true;
    config.propagation.stamp_cost = COST;
    config.propagation.allow_unstamped_from = vec![hex::encode(core_hash(allowed))];
    config.propagation.peers = vec![hex::encode(propagation_of(peer))];
    let peer_row = bound_row(propagation_of(peer), peer);
    Node::start(
        "pn",
        PrivateIdentity::generate(),
        config,
        true,
        move |store| {
            store.known_dest_upsert(&peer_row).unwrap();
        },
    )
}

/// Upload one unstamped envelope as `uploader` over a classical Link to the
/// PN's `lxmf.propagation`, with a `LINKIDENTIFY` first. Returns the verdict.
async fn classic_upload(
    pn: &mut Node,
    uploader: &PrivateIdentity,
) -> min_node::propagation::UploadVerdict {
    let dest = pn.ids.propagation.as_ref().unwrap().hash;
    let mut link = ScriptedLink::initiate(pn, dest, addr(0x21)).await;
    let identify =
        min_node::link_state::build_identify_packet(link.link_id, &link.base, uploader).unwrap();
    pn.feed(link.me_at, &identify.to_bytes()).await;
    let bound = pn
        .event("LinkIdentified", |ev| match ev {
            NodeEvent::LinkIdentified { pubkey64, .. } => Some(*pubkey64),
            _ => None,
        })
        .await;
    assert_eq!(
        bound,
        uploader.public_bytes(),
        "the classical core is bound (§5.4)"
    );
    link.send(pn, min_packet::CONTEXT_NONE, &unstamped_envelope(b"n22"))
        .await;
    let verdict = link
        .expect(min_node::propagation::PROPAGATION_VERDICT_CONTEXT)
        .await;
    min_node::propagation::decode_upload_verdict(&verdict).expect("a verdict")
}

/// N22 (revision 4): P is a configured, proved peer and its core is on the
/// operator's `allow_unstamped` list. A classical `LINKIDENTIFY` with P's core
/// binds it and emits `LinkIdentified`, but the stamp exception is withheld:
/// the unpaid upload is refused and `link_identify_peer_core_classic` = 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n22_classic_peer_core_pays_a_stamp() {
    let p = PrivateIdentity::generate();
    let mut pn = pn_with_allow_list(&p, &p);
    let verdict = classic_upload(&mut pn, &p).await;
    pn.barrier().await;
    let m = pn.snapshot();
    assert_eq!(
        verdict,
        min_node::propagation::UploadVerdict::Rejected(
            min_node::propagation::UploadReject::InvalidStamp
        )
    );
    assert_eq!(m.link_identify_peer_core_classic, 1);
    assert_eq!(m.prop_ingest_refused_stamp, 1);
    assert_eq!(m.prop_ingest_stored, 0);
    pn.stop();
}

/// N22 control: a listed core that is not a peer's keeps the exception.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n22_control_listed_non_peer_uploads_unstamped() {
    let p = PrivateIdentity::generate();
    let client = PrivateIdentity::generate();
    let mut pn = pn_with_allow_list(&client, &p);
    let verdict = classic_upload(&mut pn, &client).await;
    pn.barrier().await;
    let m = pn.snapshot();
    assert_eq!(verdict, min_node::propagation::UploadVerdict::Accepted);
    assert_eq!(m.link_identify_peer_core_classic, 0);
    assert_eq!(m.prop_ingest_stored, 1);
    pn.stop();
}

// ─────────────────────────────────── pair ───────────────────────────────────

/// Frames between two nodes, both ways, with nothing touched.
fn join_pair(a: &mut Node, b: &mut Node) -> tokio::task::JoinHandle<()> {
    let mut a_out = a.out.take().expect("a's wire is free");
    let mut b_out = b.out.take().expect("b's wire is free");
    let (a_in, b_in) = (a.inject.clone(), b.inject.clone());
    tokio::spawn(async move {
        loop {
            let (bytes, to, from) = tokio::select! {
                Some(f) = a_out.recv() => (f, &b_in, addr(0x0A)),
                Some(f) = b_out.recv() => (f, &a_in, addr(0x0B)),
                else => break,
            };
            let Some(packet) = try_parse_packet(&bytes) else {
                continue;
            };
            let ev = TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            };
            if to.send(ev).await.is_err() {
                break;
            }
        }
    })
}

// ─────────────────────────────────── N25 ─────────────────────────────────────

/// N25 (revision 4): P is in the PN's peer table, and P takes its own
/// delivery mailbox over a classical Link with `LINKIDENTIFY`, as any client
/// does: rule E withholds a stamp exception and nothing else, so the mail is
/// handed out. Counterfactual 9 (`note_identified` never binds) makes the
/// sync fail with `NoIdentity`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn n25_peer_takes_its_mailbox_classically() {
    let p = PrivateIdentity::generate();
    let p_delivery = Destination::single_input(&p.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice = PrivateIdentity::generate();
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let (x25519, ek) = prekeys_of(&p);
    let body = min_lxmf::build(&alice, p_delivery, 1_700.0, b"n25 mail");
    let envelope =
        min_ratchet::offline_envelope::seal_offline_envelope(&p_delivery, &x25519, &ek, &body)
            .unwrap();

    let mut config = Config::default();
    config.propagation.enabled = true;
    config.propagation.peers = vec![hex::encode(propagation_of(&p))];
    // The client needs a path to the PN: the PN announces every second.
    config.announce.self_interval_secs = 1;
    let p_rows = [bound_row(p_delivery, &p), bound_row(propagation_of(&p), &p)];
    let stored = envelope.clone();
    let mut pn = Node::start(
        "pn",
        PrivateIdentity::generate(),
        config,
        true,
        move |store| {
            for row in &p_rows {
                store.known_dest_upsert(row).unwrap();
            }
            use sha2::{Digest, Sha256};
            let tid = Sha256::digest(&stored)[..16].to_vec();
            assert!(store
                .propagation_store(&tid, &p_delivery, &stored, 1000, None)
                .unwrap());
        },
    );
    let pn_prop = pn.ids.propagation.as_ref().unwrap().hash;

    let mut config = Config::default();
    config.propagation.node_dest_hex = Some(hex::encode(pn_prop));
    config.announce.rate_cap_percent = 0.0;
    let alice_row = bound_row(alice_dest, &alice);
    let mut client = Node::start("p", p, config, false, move |store| {
        store.known_dest_upsert(&alice_row).unwrap();
    });
    let _router = join_pair(&mut pn, &mut client);

    client
        .event("the PN's propagation announce", |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == pn_prop => Some(()),
            _ => None,
        })
        .await;
    client
        .commands
        .send(NodeCommand::SyncPropagation)
        .await
        .unwrap();
    let got = client
        .event("the mail", |ev| match ev {
            NodeEvent::LxmfReceived { content, .. } => Some(content.clone()),
            NodeEvent::PropagationSyncState {
                status: PropagationSyncStatus::Failed { reason },
            } => panic!("sync failed: {reason}"),
            _ => None,
        })
        .await;
    assert_eq!(got, b"n25 mail");
    pn.stop();
    client.stop();
}
