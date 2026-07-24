//! SIM-FIND-9: announce вернувшегося peer'а немедленно ре-шлёт in-flight LR
//! (вместо ожидания `RATCHET_LINK_TTL`-fallback'а ≈ 9.3s). Harness — mirror
//! `node_loop_stress.rs` (`MemoryTransport` + `spawn_node`), но broadcast'ы
//! записываются побайтово для ассертов.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_packet::{AnnouncePacket, LinkRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct RecordingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    broadcasts: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for RecordingTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

fn from_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:4242".parse().unwrap())
}

/// LR-broadcast'ы (по успешному парсу `LinkRequest::from_bytes`).
fn lr_broadcasts(all: &[Vec<u8>]) -> Vec<Vec<u8>> {
    all.iter()
        .filter(|b| LinkRequest::from_bytes(b).is_ok())
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_resends_inflight_lr_before_ttl() {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();

    let peer = PrivateIdentity::generate();
    let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();

    let mut config = Config::default();
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retry_grace_secs = 0;
    config.pathfinder.retry_jitter_ms = 0;
    config.pathfinder.retries = 0;

    let cancel = CancellationToken::new();
    let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(256);
    let (commands_tx, commands_rx) = mpsc::channel::<NodeCommand>(64);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(64);

    let broadcasts = Arc::new(Mutex::new(Vec::new()));
    let transport = RecordingTransport {
        rx: transport_rx,
        broadcasts: broadcasts.clone(),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "sim-find-9".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: Store::open_in_memory().expect("in-memory store"),
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(events_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(commands_rx),
    };
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    // 1. Announce peer'а → path table entry (иначе secure-send пойдёт в MISS).
    let announce1 = AnnouncePacket::build(&peer, &peer_dest, [0x01; 10], b"");
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::Announce(announce1)),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 2. 1-1 send (P1b: SendLxmf без channel routed через secure-MLS c
    //    авто-establish) → LR broadcast #1 (LP не отвечаем = «LR потерян»).
    commands_tx
        .send(NodeCommand::SendLxmf {
            send_id: "sf9-1".into(),
            recipient_hash: peer_dest.hash,
            title: Vec::new(),
            content: b"hello".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let lrs_before = lr_broadcasts(&broadcasts.lock().unwrap());
    assert_eq!(lrs_before.len(), 1, "secure-send должен дать ровно один LR");

    // 3. Пауза > LR_ANNOUNCE_RESEND_MIN_GAP (600ms), затем повторный announce
    //    peer'а («вернулся в сеть») → немедленный ре-send того же LR.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let announce2 = AnnouncePacket::build(&peer, &peer_dest, [0x02; 10], b"");
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::Announce(announce2)),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let lrs_after = lr_broadcasts(&broadcasts.lock().unwrap());
    assert_eq!(
        lrs_after.len(),
        2,
        "announce peer'а должен ре-слать in-flight LR задолго до RATCHET_LINK_TTL (10s)"
    );
    assert_eq!(
        lrs_after[0], lrs_after[1],
        "ре-send обязан быть байт-идентичным (тот же link_id — responder идемпотентен)"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;
}
