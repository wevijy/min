// SPDX-License-Identifier: Apache-2.0
//! TASK-643: a message crosses a BLE↔Wi-Fi bridge when the BLE leg loses a
//! frame.
//!
//! The field case: "me" (BLE only) — "relay" (BLE + Wi-Fi) — "them" (Wi-Fi
//! only), and nothing arrived. `ble_relay_e2e` shows the same topology works
//! when no frame is lost; BLE does lose frames. The initiator heals a lost
//! `LinkProof` by repeating its `LinkRequest` (1 s / 2 s / 4 s,
//! `path_retry.rs`): the responder answers a repeated request with the proof
//! again. The repeat is byte-identical to the first copy, so a relay that
//! drops a frame it has relayed before swallows the cure.
//!
//! Topology (3 full `node_loop`s):
//!   A = MultiTransport[Iface::Ble]                 BLE only, peer = B
//!   B = MultiTransport[Iface::Ble, Iface::Server]  transport.mode = On
//!   C = MultiTransport[Iface::Client → B]          TCP only
//!
//! The BLE leg is a bridge of this file that drops the first `LinkProof`
//! going B → A, and counts it, so the scene says it ran.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{
    connect_persistent, serve, start_ble_transport, BleInbound, BleTransportHandle, Iface,
    MultiTransport, DEFAULT_BLE_MTU,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

const LABEL_A: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
const LABEL_B: [u8; ADDRESS_LEN] = [0xB2; ADDRESS_LEN];

/// Bytes of a BLE fragment header (`ble/fragment.rs` `HEADER_SIZE`): type,
/// seq, total.
const FRAG_HEADER: usize = 5;
/// The fragment that opens a packet.
const FRAG_START: u8 = 0x01;
/// Flags of a `LinkProof`, low nibble: destination LINK (3) << 2 | PROOF (3).
const LP_FLAGS: u8 = 0x0F;
/// Offset of the context byte in a HEADER_1 packet, and the LRPROOF context.
const CONTEXT_AT: usize = 18;
const LRPROOF: u8 = 0xFF;

/// How long the message may take. Healed by the first repeat that gets
/// through, it arrives in a few seconds; waiting out the pending link
/// (`RATCHET_LINK_TTL_BASE` = 10 s) and starting over does not fit.
const DELIVERY_WINDOW: Duration = Duration::from_secs(8);

/// `true` if `chunk` opens a `LinkProof`.
fn opens_a_link_proof(chunk: &[u8]) -> bool {
    chunk.first() == Some(&FRAG_START)
        && chunk
            .get(FRAG_HEADER)
            .is_some_and(|f| f & LP_FLAGS == LP_FLAGS)
        && chunk.get(FRAG_HEADER + CONTEXT_AT) == Some(&LRPROOF)
}

/// A BLE pair whose B → A direction drops the first `LinkProof`; the
/// counter says how many it dropped.
fn lossy_ble_pair() -> (BleTransportHandle, BleTransportHandle, Arc<AtomicUsize>) {
    let (a, port_a) = start_ble_transport();
    let (b, port_b) = start_ble_transport();
    let dropped = Arc::new(AtomicUsize::new(0));
    let counter = dropped.clone();
    let a_in = port_a.inbound_tx;
    let b_in = port_b.inbound_tx;
    let mut a_out = port_a.outbound_rx;
    let mut b_out = port_b.outbound_rx;
    tokio::spawn(async move {
        let _ = a_in
            .send(BleInbound::PeerConnected {
                peer: LABEL_B,
                mtu: DEFAULT_BLE_MTU,
            })
            .await;
        let _ = b_in
            .send(BleInbound::PeerConnected {
                peer: LABEL_A,
                mtu: DEFAULT_BLE_MTU,
            })
            .await;
        // Drop the rest of a dropped packet too, should it span fragments.
        let mut dropping = false;
        loop {
            tokio::select! {
                Some(o) = a_out.recv() => {
                    let chunk = BleInbound::Chunk { from: LABEL_A, chunk: o.chunk };
                    if b_in.send(chunk).await.is_err() {
                        return;
                    }
                }
                Some(o) = b_out.recv() => {
                    if o.chunk.first() == Some(&FRAG_START) {
                        dropping = counter.load(Ordering::SeqCst) == 0
                            && opens_a_link_proof(&o.chunk);
                        if dropping {
                            counter.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if dropping {
                        continue;
                    }
                    let chunk = BleInbound::Chunk { from: LABEL_B, chunk: o.chunk };
                    if a_in.send(chunk).await.is_err() {
                        return;
                    }
                }
                else => return,
            }
        }
    });
    (a, b, dropped)
}

fn context(
    name: &str,
    me: PrivateIdentity,
    store: Store,
    relay: bool,
    events: Option<mpsc::Sender<NodeEvent>>,
    commands: Option<mpsc::Receiver<NodeCommand>>,
    cancel: &CancellationToken,
) -> NodeContext {
    let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let mut config = Config::default();
    if relay {
        config.transport.mode = TransportMode::On;
    }
    NodeContext {
        clock: Default::default(),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest: lxmf,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: events.map(min_node::EventSink::test),
        shutdown: Some(cancel.clone()),
        commands,
    }
}

/// TASK-643 AC#2: the first `LinkProof` on the BLE leg is lost, and the
/// message still crosses the bridge, healed by the initiator's repeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_message_crosses_a_ble_wifi_bridge() {
    let a_id = PrivateIdentity::generate();
    let b_id = PrivateIdentity::generate();
    let c_id = PrivateIdentity::generate();
    let c_dest = Destination::single_input(&c_id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let (ble_a, ble_b, dropped) = lossy_ble_pair();
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();

    let store_a = Store::open(tmp_db("bridge-a"), None).unwrap();
    let store_c = Store::open(tmp_db("bridge-c"), None).unwrap();
    common::exchange_cards((&store_a, &a_id), (&store_c, &c_id));

    let cancel = CancellationToken::new();

    let ctx_b = context(
        "relay",
        b_id,
        Store::open(tmp_db("bridge-b"), None).unwrap(),
        true,
        None,
        None,
        &cancel,
    );
    let tb = MultiTransport::new(vec![Iface::Ble(ble_b), Iface::Server(server)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    let client = connect_persistent(&addr, None).await.expect("C connect");
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = context("them", c_id, store_c, false, Some(evc_tx), None, &cancel);
    let tc = MultiTransport::new(vec![Iface::Client(client)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    let (eva_tx, _eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = context(
        "me",
        a_id,
        store_a,
        false,
        Some(eva_tx),
        Some(cmd_rx),
        &cancel,
    );
    let ta = MultiTransport::new(vec![Iface::Ble(ble_a)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    let payload = b"over bluetooth, then wifi".to_vec();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "bridge-1".to_string(),
            recipient_hash: c_dest,
            title: Vec::new(),
            content: payload.clone(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    let received = tokio::time::timeout(DELIVERY_WINDOW, async {
        loop {
            match evc_rx.recv().await {
                Some(NodeEvent::LxmfReceived { content, .. }) => break Some(content),
                Some(_) => continue,
                None => break None,
            }
        }
    })
    .await;

    // The scene ran: a proof was lost on the BLE leg.
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "scene: the first LinkProof to A must be dropped"
    );
    let content = received
        .unwrap_or_else(|_| {
            panic!("C must receive the message within {DELIVERY_WINDOW:?} despite the lost proof")
        })
        .expect("C events closed before the message arrived");
    assert_eq!(content, payload, "the delivered body matches the sent one");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
}
