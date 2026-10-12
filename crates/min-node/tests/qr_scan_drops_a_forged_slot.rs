// SPDX-License-Identifier: Apache-2.0
//! `GROUP-FABRICATED-IN-OWNERS-NAME`, second half (S-a) — arm Q7.
//!
//! ## What breaks without the fix
//!
//! A slim contact card carries no ML-DSA key, so the address cannot be recomputed from it, and
//! anyone may name ANY address in a card and honestly sign it with their own
//! key (`min-packet/src/announce.rs`, `verify(None)`). The first such card
//! takes the slot, and then `pinned_core_key` (`min-node/src/handlers/announce.rs`)
//! rejects the owner's genuine card — correct if the slot was taken honestly, but the slot
//! was taken by the first card, not by the genuine one.
//!
//! Checking the key when scanning a QR without the fix would turn the pin from a hole into a
//! jammed door: the slot's key would never match the QR key, and the token would
//! never leave.
//!
//! ## Instruments and pre-registration of both outcomes
//!
//! There are three counters, and none of them is "fell / did not fall":
//!
//! 1. **Accepted cards for Alice's address** — `NodeEvent::AnnounceReceived`
//!    is emitted exactly when `handle_incoming_announce` returned `Some`,
//!    i.e. the card was accepted. The `identity_hash` of a slim card is `None` by
//!    construction, so "who took the slot" is read not from it but from instrument 2.
//!    - a forgery into the empty slot — **1** (otherwise the scene did not assemble);
//!    - a genuine card with the slot taken — **0** (this is S-a);
//!    - a genuine card after the scan — **1** with the fix and **0** without
//!      it.
//! 2. **The `known_destinations` row for Alice's address** after the node stops:
//!    `None` right after the scan (slot cleared), and after a genuine card —
//!    `Some` with **Alice's** core keys, not Mallory's. The bytes are compared, not the
//!    presence.
//! 3. **The number of sends queued in the held queue**
//!    (`blocked_send_load_all`). This counter answers "did the token get to be sent":
//!    on a key mismatch the node returns BEFORE `send_opportunistic`, and
//!    the queue is empty; on a match the send happens and is held,
//!    because the recipient is known only from a slim card and is not PQ-bound
//!    (`node.rs`, branch `!recipient_pub.is_pq_bound()`). In this scene there is NO frame on the
//!    air in ANY outcome — which is why the queue is counted, not the air, and this is stated
//!    here, not implied.
//!
//! Counterfactual (clearing the slot disabled — two lines in `AcceptInviteByQr`):
//! instrument 1 gives **0** on the genuine card and after the scan too, instrument 2
//! — Mallory's core keys, instrument 3 — **0** sends on both attempts. The pin
//! jammed in this case.
//!
//! ## Two channels, two barriers
//!
//! The scene drives the node through two independent channels — transport
//! events and `NodeCommand`s — and `node_loop`'s `select!` imposes no order
//! between them. A marker sent into the transport channel therefore certifies
//! only what travelled that same channel; a command sent earlier into `cmd_tx`
//! can still be sitting there unread. Measured on 2026-09-21 over 24
//! concurrent runs of this binary, 48 arm executions: of the 9 red arms, 9
//! came from runs where `cmd_tx` still held the unread `AcceptInviteByQr` at
//! `cancel()` and 0 from runs where it had been taken out. The distinguisher
//! is `cmd_tx.max_capacity() - cmd_tx.capacity()` sampled in the statement
//! before `cancel()`, and re-reading it re-takes the count. So a command is
//! certified by [`command_barrier`], which rides
//! `cmd_tx` itself, and the readings below carry two positive counters of
//! their own: how many commands were certified handled, and how many were
//! left unread when the node was told to stop.
//!
//! Run: `cargo test -p min-node --test qr_scan_drops_a_forged_slot`.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, NodeCommand, NodeContext, NodeEvent};
use min_packet::AnnouncePacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

// ------------------------------------------------------------ mock transport

struct RecordingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for RecordingTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.sent.lock().expect("mutex").push(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// -------------------------------------------------------------------- scene

/// A card that arrived from one hop. `random_hash` = 5 random bytes || 5 bytes of
/// UNIX seconds; the random half is different on every call, otherwise the acceptance rule
/// would reject the second card as a repeat and "0 accepted" would read as dedup.
fn card(signer: &PrivateIdentity, dest: &Destination, nonce: u8) -> AnnouncePacket {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut random_hash = [0u8; 10];
    random_hash[0] = nonce;
    random_hash[1] = nonce.wrapping_mul(31);
    random_hash[5..10].copy_from_slice(&secs.to_be_bytes()[3..8]);
    let mut c = AnnouncePacket::build(signer, dest, random_hash, b"");
    c.hops = 1;
    c
}

/// Marker barrier: `node_loop` processes events strictly one at a time, so the arrival of
/// `PeerConnected` means everything sent before it has been processed. Without the
/// barrier any zero would read as "did not get to look".
/// Returns **everything** that arrived before the marker. Counting what is left in the
/// channel is NOT allowed: the barrier itself reads events, and an `AnnounceReceived` it eats
/// would give zero by construction — exactly the false zero the barrier is there to rule out.
/// — the barrier's whole point.
async fn barrier(
    tx: &mpsc::Sender<TransportEvent>,
    rx: &mut mpsc::Receiver<NodeEvent>,
    from: TransportAddr,
) -> Vec<NodeEvent> {
    tx.send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop is alive");
    let seen = tokio::time::timeout(Duration::from_secs(30), async {
        let mut seen = Vec::new();
        while let Some(ev) = rx.recv().await {
            let done = matches!(ev, NodeEvent::PeerConnected { .. });
            seen.push(ev);
            if done {
                return Some(seen);
            }
        }
        None
    })
    .await;
    match seen {
        Ok(Some(seen)) => seen,
        other => panic!("the barrier marker did not arrive: {other:?}"),
    }
}

/// Command-channel barrier: certifies that every command sent before it has
/// been handled to completion, the way [`barrier`] does for transport events.
///
/// `mpsc` keeps order within one channel and `node_loop` handles commands one
/// at a time, so the snapshot event answering this request cannot be emitted
/// before the preceding command's handler returned. `RequestGroupRoles` is
/// picked because it does nothing else: it reads the registry and emits, with
/// no air and no store write, and an unknown group id is an ordinary empty
/// answer rather than an error.
///
/// The transport marker cannot stand in for this: it rides the other channel,
/// and `select!` gives the two no order (see the module doc).
async fn command_barrier(cmd_tx: &mpsc::Sender<NodeCommand>, rx: &mut mpsc::Receiver<NodeEvent>) {
    cmd_tx
        .send(NodeCommand::RequestGroupRoles {
            group_id: b"cmd-barrier".to_vec(),
            dests: Vec::new(),
        })
        .await
        .expect("node_loop is alive");
    let seen = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(ev) = rx.recv().await {
            if matches!(ev, NodeEvent::GroupRolesSnapshot { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    match seen {
        Ok(true) => {}
        other => panic!("command barrier never answered: {other:?}"),
    }
}

/// How many accepted cards for this address are in what the barrier collected.
/// Read AFTER the barrier, so zero means "there were none", not "did not get to look".
fn accepted(seen: &[NodeEvent], dest: [u8; min_identity::ADDRESS_LEN]) -> usize {
    seen.iter()
        .filter(|ev| {
            matches!(
                ev,
                NodeEvent::AnnounceReceived { destination_hash, .. } if *destination_hash == dest
            )
        })
        .count()
}

/// How the scene run ended.
struct Readings {
    /// Instrument 1, step by step through the scene.
    forged_accepted: usize,
    genuine_accepted_while_slot_taken: usize,
    genuine_accepted_after_scan: usize,
    /// Instrument 2: `identity_pub` of the `known_destinations` row for Alice's address.
    slot_after: Option<Vec<u8>>,
    /// Instrument 3: how many sends were queued in the held queue.
    queued_sends: usize,
    /// Proof of execution: how many `AcceptInviteByQr` commands were certified
    /// handled by [`command_barrier`] before the readings were taken. This is
    /// the scene saying it ran the disputed transition, not that nothing fell.
    commands_certified: usize,
    /// The instrument that placed this race in the scene, kept on as a guard:
    /// commands still unread in `cmd_tx` at the moment the node was cancelled.
    /// Anything above zero is a command whose effects the readings below may
    /// simply have missed.
    cmd_left_at_cancel: usize,
    /// The prejoin snapshot is written ⇒ `expect_welcome_owner` ran: in this scene
    /// only it calls `persist_prejoin`.
    prejoin_written: bool,
    /// How to check instrument 2: the core bytes of both scene identities.
    alice_core: Vec<u8>,
    mallory_core: Vec<u8>,
}

/// Run the scene. `second_card` — whether Alice's genuine card arrives AFTER the
/// scan (the "fixed" arm) or not (the arm "what is visible right after the scan").
async fn run_scene(second_card: bool) -> Readings {
    let dave = PrivateIdentity::generate();
    let dave_sign_pub = dave.public().sign_pub_bytes();
    let my_lxmf_dest = Destination::single_input(&dave.public(), "lxmf", &["delivery"]).unwrap();

    let alice = PrivateIdentity::generate();
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let alice_hash = alice_dest.hash;
    let alice_key = alice.public().sign_pub_bytes();

    // Mallory: their own identity, but the card names Alice's address. That is how the
    // standard constructor builds it — the signature covers the claimed address, and
    // `verify(None)` does not check the address at all.
    let mallory = PrivateIdentity::generate();
    let mut spoof = Destination::single_input(&mallory.public(), "lxmf", &["delivery"]).unwrap();
    spoof.hash = alice_hash;
    spoof.name_hash = alice_dest.name_hash;

    let db: PathBuf = tmp_db("qr-forged-slot");

    let mut config = Config::default();
    config.announce.self_interval_secs = 3600;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let sent = Arc::new(Mutex::new(Vec::new()));

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "qr-forged-slot".to_string(),
        me: dave,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: Store::open(db.clone(), None).expect("store"),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };

    let join = tokio::spawn({
        let sent = Arc::clone(&sent);
        async move {
            node_loop(
                RecordingTransport {
                    rx: transport_rx,
                    sent,
                },
                ctx,
            )
            .await
        }
    });

    let neighbour = TransportAddr::Udp {
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    let feed = |c: AnnouncePacket| {
        let tx = transport_tx.clone();
        async move {
            tx.send(TransportEvent::Packet {
                from: neighbour,
                packet: Box::new(IncomingPacket::Announce(c)),
            })
            .await
            .expect("node_loop is alive");
        }
    };

    // 1. A forgery takes the empty slot.
    feed(card(&mallory, &spoof, 1)).await;
    let seen = barrier(&transport_tx, &mut events_rx, neighbour).await;
    let forged_accepted = accepted(&seen, alice_hash);

    // 2. Alice's genuine card — rejected while the slot is taken. S-a.
    feed(card(&alice, &alice_dest, 2)).await;
    let seen = barrier(&transport_tx, &mut events_rx, neighbour).await;
    let genuine_accepted_while_slot_taken = accepted(&seen, alice_hash);

    // 3. Dave scans Alice's QR: the key from the QR does not match the slot's key.
    let gid = b"scanned-group-id".to_vec();
    let mut commands_certified = 0usize;
    cmd_tx
        .send(NodeCommand::AcceptInviteByQr {
            inviter_dest_hash: alice_hash,
            inviter_key: alice_key,
            group_id: gid,
            token: [0x7A; 32],
        })
        .await
        .expect("node_loop is alive");
    command_barrier(&cmd_tx, &mut events_rx).await;
    commands_certified += 1;

    // 4. The genuine card arrives again — the slot is free, it must land.
    let mut genuine_accepted_after_scan = 0;
    if second_card {
        feed(card(&alice, &alice_dest, 3)).await;
        let seen = barrier(&transport_tx, &mut events_rx, neighbour).await;
        genuine_accepted_after_scan = accepted(&seen, alice_hash);

        // 5. Scan repeated: now the keys match and the token goes out to
        //    send (and is held — the recipient is not PQ-bound).
        cmd_tx
            .send(NodeCommand::AcceptInviteByQr {
                inviter_dest_hash: alice_hash,
                inviter_key: alice_key,
                group_id: b"scanned-group-id".to_vec(),
                token: [0x7A; 32],
            })
            .await
            .expect("node_loop is alive");
        command_barrier(&cmd_tx, &mut events_rx).await;
        commands_certified += 1;
    }

    // Read the command channel in the same breath as the cancel: a command
    // still queued here is one the node is about to drop on shutdown, and the
    // readings after it would be about a scene that never happened.
    let cmd_left_at_cancel = cmd_tx.max_capacity() - cmd_tx.capacity();
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(30), join).await;

    let store = Store::open(db, None).expect("reopen store");
    let slot_after = store
        .known_dest_get(alice_hash)
        .expect("known_dest_get")
        .map(|kd| kd.identity_pub);
    let queued_sends = store
        .blocked_send_load_all()
        .expect("blocked_send_load_all")
        .into_iter()
        .filter(|q| q.peer == alice_hash)
        .map(|q| q.wires.len())
        .sum();
    let prejoin_written = store
        .group_prejoin_load(&dave_sign_pub)
        .expect("group_prejoin_load")
        .is_some();

    Readings {
        forged_accepted,
        genuine_accepted_while_slot_taken,
        genuine_accepted_after_scan,
        slot_after,
        queued_sends,
        commands_certified,
        cmd_left_at_cancel,
        prejoin_written,
        alice_core: alice.public().to_bytes().to_vec(),
        mallory_core: mallory.public().to_bytes().to_vec(),
    }
}

/// Q7 arm, first half: the S-a scene assembles, and the QR scan clears the forged slot
/// instead of silently getting stuck on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_whose_key_disagrees_with_the_slot_withholds_the_token_and_drops_the_slot() {
    let r = run_scene(false).await;
    println!(
        "Q7-A forged_accepted={} genuine_while_taken={} slot_after={:?} queued={} prejoin={} \
         commands_certified={} cmd_left_at_cancel={}",
        r.forged_accepted,
        r.genuine_accepted_while_slot_taken,
        r.slot_after.as_ref().map(|v| v.len()),
        r.queued_sends,
        r.prejoin_written,
        r.commands_certified,
        r.cmd_left_at_cancel,
    );
    assert_eq!(
        r.commands_certified, 1,
        "the scan was never certified handled: the readings below are about a \
         scene that may not have run",
    );
    assert_eq!(
        r.cmd_left_at_cancel, 0,
        "a command was still unread in cmd_tx when the node was cancelled",
    );
    assert_eq!(
        r.forged_accepted, 1,
        "the scene did not assemble: the forgery did not take the empty slot",
    );
    assert_eq!(
        r.genuine_accepted_while_slot_taken, 0,
        "the scene did not assemble: an honest card must not pass while the slot is occupied (S-a)",
    );
    assert_eq!(
        r.slot_after, None,
        "the unverified slot was not cleared when the keys diverged",
    );
    assert_eq!(
        r.queued_sends, 0,
        "the token went into sending to a key the person never read on screen",
    );
    assert!(
        r.prejoin_written,
        "the pin is not set: the prejoin snapshot in this scene only writes expect_welcome_owner",
    );
}

/// Q7 arm, second half: after clearing the slot, Alice's genuine card lands,
/// and a repeated scan carries the token through to a send. Without it, the fix "never
/// send" would pass the first half.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_honest_card_takes_the_freed_slot_and_the_retry_sends_the_token() {
    let r = run_scene(true).await;
    println!(
        "Q7-B forged_accepted={} genuine_while_taken={} genuine_after_scan={} slot_after={:?} \
         queued={} commands_certified={} cmd_left_at_cancel={}",
        r.forged_accepted,
        r.genuine_accepted_while_slot_taken,
        r.genuine_accepted_after_scan,
        r.slot_after.as_ref().map(|v| v.len()),
        r.queued_sends,
        r.commands_certified,
        r.cmd_left_at_cancel,
    );
    assert_eq!(
        r.commands_certified, 2,
        "both scans must be certified handled: the first frees the slot, the \
         second is the one that sends the token",
    );
    assert_eq!(
        r.cmd_left_at_cancel, 0,
        "a command was still unread in cmd_tx when the node was cancelled",
    );
    assert_eq!(r.forged_accepted, 1, "the scene did not assemble");
    assert_eq!(
        r.genuine_accepted_while_slot_taken, 0,
        "the scene did not assemble"
    );
    assert_eq!(
        r.genuine_accepted_after_scan, 1,
        "the slot stayed occupied: Alice's honest card did not land even after the scan",
    );
    let slot = r
        .slot_after
        .clone()
        .expect("the slot is occupied by Alice's honest card");
    assert_eq!(
        slot, r.alice_core,
        "the slot holds someone's core keys, but not Alice's",
    );
    assert_ne!(
        slot, r.mallory_core,
        "the slot still holds Mallory — the removal did not work",
    );
    assert_eq!(
        r.queued_sends, 1,
        "a repeat scan did not carry the token to sending — the pin jammed",
    );
}

/// What `cmd_left_at_cancel` above actually reads. The guard is worth its line
/// only if a bounded `mpsc` frees the slot when the value leaves the channel,
/// not when the sender lets go of it — so that is pinned here rather than
/// assumed of a future tokio.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bounded_channel_frees_its_slot_on_recv_not_on_send() {
    let (tx, mut rx) = mpsc::channel::<u8>(4);
    assert_eq!(tx.max_capacity() - tx.capacity(), 0, "empty channel");
    tx.send(7).await.expect("send");
    assert_eq!(
        tx.max_capacity() - tx.capacity(),
        1,
        "sent and not yet taken out must read as an occupied slot",
    );
    assert_eq!(rx.recv().await, Some(7));
    assert_eq!(
        tx.max_capacity() - tx.capacity(),
        0,
        "the slot is freed on recv(), i.e. when the value leaves the channel",
    );
}
