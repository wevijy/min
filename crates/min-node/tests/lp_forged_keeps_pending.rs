// SPDX-License-Identifier: Apache-2.0
//! `LP-FORGED-DROPS-PENDING-HANDSHAKE`: подделанный `LinkProof` НЕ снимает
//! pending-запись инициатора.
//!
//! `min_packet::link::compute_link_id` — чистый SHA-256 по полям
//! broadcast'нутого `LinkRequest`, поэтому `link_id` вычисляет любой, кто LR
//! слышал; ключей для этого не нужно. Арм `IncomingPacket::LinkProof` снимал
//! запись из pending-карты ДО проверки подписи, а ветка «подпись не сошлась»
//! её не возвращала ⇒ один пакет с мусорной подписью сжигал чужой handshake
//! и печатал пользователю ошибку от имени пира.
//!
//! Рука утверждает, что **исполнила переход**, а не что «не упала», и делает
//! это двумя независимыми показаниями:
//!
//! 1. **Счётчик гейта.** `link_proof_verify_rejected` обязан вырасти ровно на
//!    1 после подделки. Ноль здесь читался бы как «подделка до гейта не
//!    дошла», и остальные ассерты стало бы нельзя читать.
//! 2. **Положительный контроль после подделки.** Следом за подделкой приходит
//!    НАСТОЯЩИЙ LP, подписанный долгосрочным ключом пира, и узел обязан
//!    начать на этом Link'е PQ-апгрейд (`link_pq_upgrade_started`; since
//!    §16.5 D5 of `plans/link-pq-upgrade.md` `LinkEstablished` waits for
//!    `Upgraded`, which this scripted peer never answers). Это и есть
//!    доказательство, что запись пережила подделку: до фикса настоящий LP
//!    попадал в ветку «LP без pending-match» и не делал ничего.
//!
//! Отрицательная половина (`SecureSessionFailed` не эмитится на подделку)
//! стоит рядом, но одна она была бы слабой: «событие не пришло» совпадает с
//! «узел не дожил до арма».
//!
//! Harness — зеркало `announce_resume_lr.rs` (`RecordingTransport` +
//! `node_loop`), барьер на обработку — зеркало `silent_drop_gates_counted.rs`
//! (`PeerConnected` разбирается тем же armом, что и пакеты, и приходит
//! строго после них).

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, Metrics, NodeCommand, NodeContext, NodeEvent};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, MODE_AES256_CBC, RNS_MTU,
};
use min_packet::{AnnouncePacket, LinkRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::E2E_STAGE_TIMEOUT;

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

/// Первый broadcast, который разбирается как `LinkRequest`.
fn first_lr(all: &[Vec<u8>]) -> Option<LinkRequest> {
    all.iter().find_map(|b| LinkRequest::from_bytes(b).ok())
}

/// Ждать, пока предикат по накопленным broadcast'ам не станет `Some`.
async fn wait_broadcast<T>(
    broadcasts: &Arc<Mutex<Vec<Vec<u8>>>>,
    pick: impl Fn(&[Vec<u8>]) -> Option<T>,
) -> Option<T> {
    tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        loop {
            if let Some(v) = pick(&broadcasts.lock().unwrap().clone()) {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .ok()
}

/// Ждать события, удовлетворяющего предикату, среди уже собранных.
async fn wait_event(
    events: &Arc<Mutex<Vec<NodeEvent>>>,
    pred: impl Fn(&NodeEvent) -> bool,
) -> Option<NodeEvent> {
    tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        loop {
            if let Some(ev) = events.lock().unwrap().iter().find(|e| pred(e)).cloned() {
                return ev;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .ok()
}

/// Настоящий LP: подписан ДОЛГОСРОЧНЫМ ключом пира над тем же transcript'ом,
/// что проверяет `complete_initiated_link`. Зеркало responder-крипто
/// `handlers::handle_incoming_link_request`.
fn genuine_lp(lr: &LinkRequest, responder_long_term: &PrivateIdentity) -> LinkProof {
    let link_id = compute_link_id(lr);
    let ephemeral = PrivateIdentity::generate();
    let responder_x25519_pub = ephemeral.public().encryption_pub_bytes();
    let mut responder_ed25519_pub = [0u8; 32];
    responder_ed25519_pub.copy_from_slice(&responder_long_term.public().to_bytes()[32..]);
    let signalling = signalling_bytes(RNS_MTU, MODE_AES256_CBC);
    let signed = signed_data_for_proof(
        &link_id,
        &responder_x25519_pub,
        &responder_ed25519_pub,
        Some(&signalling),
    );
    LinkProof {
        link_id,
        hops: 0,
        signature: responder_long_term.sign(&signed),
        responder_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,
        responder_mldsa_sig: None,
    }
}

/// Подделка: тот же `link_id` (считается по слышанному LR), мусорная подпись.
/// Ключей у третьей стороны нет и не нужно.
fn forged_lp(lr: &LinkRequest) -> LinkProof {
    LinkProof {
        link_id: compute_link_id(lr),
        hops: 0,
        signature: [0u8; 64],
        responder_x25519_pub: PrivateIdentity::generate().public().encryption_pub_bytes(),
        signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        responder_mlkem_ct: None,
        responder_mldsa_sig: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_lp_does_not_burn_pending_ratchet_link() {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();

    let peer = PrivateIdentity::generate();
    let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();

    // Личность пира уже проверена (бандл подтянут) ⇒ secure-send выпускает
    // handshake-LR, а не LR подтяжки бандла (см. `announce_resume_lr.rs`).
    let store = Store::open_in_memory().expect("in-memory store");
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: peer_dest.hash,
            identity_pub: peer.public().stored_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .expect("посев bound-записи");

    let mut config = Config::default();
    // Собственная визитка не должна тикать в окне прогона.
    config.announce.self_interval_secs = 3600;
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retries = 0;

    let metrics = Arc::new(Metrics::default());
    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (commands_tx, commands_rx) = mpsc::channel::<NodeCommand>(64);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(64);

    let broadcasts = Arc::new(Mutex::new(Vec::new()));
    let transport = RecordingTransport {
        rx: transport_rx,
        broadcasts: Arc::clone(&broadcasts),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "lp-forged".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
        shutdown: Some(cancel.clone()),
        commands: Some(commands_rx),
    };
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    // Копим события в стороне: ассерты ниже читают их несколько раз, а
    // одноразовый `recv` первый же ассерт бы и съел.
    let events = Arc::new(Mutex::new(Vec::<NodeEvent>::new()));
    let events_sink = Arc::clone(&events);
    let collector = tokio::spawn(async move {
        while let Some(ev) = events_rx.recv().await {
            events_sink.lock().unwrap().push(ev);
        }
    });

    // 1. Визитка пира → запись в path-table (без неё secure-send уйдёт в MISS).
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::Announce(AnnouncePacket::build(
                &peer, &peer_dest, [0x01; 10], b"",
            ))),
        })
        .await
        .expect("node_loop жив");

    // 2. Отправка 1-1 → авто-establish → LR в эфир. LP не отвечаем.
    commands_tx
        .send(NodeCommand::SendLxmf {
            send_id: "lp-forged-1".into(),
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
        .expect("node_loop жив");

    let lr = wait_broadcast(&broadcasts, first_lr)
        .await
        .expect("secure-send обязан выпустить LinkRequest");

    // 3. Третья сторона слышала LR ⇒ считает `link_id` сама и шлёт LP с
    //    мусорной подписью.
    let before = metrics.snapshot().link_proof_verify_rejected;
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::LinkProof(forged_lp(&lr))),
        })
        .await
        .expect("node_loop жив");
    // Барьер: `PeerConnected` разбирается тем же armом `select!`, что и
    // пакеты, и строго после подделки ⇒ его приход значит, что подделка
    // ДОобработана. Без барьера ноль в дельте читался бы как «не видно».
    transport_tx
        .send(TransportEvent::PeerConnected(from_addr()))
        .await
        .expect("node_loop жив");
    wait_event(&events, |e| matches!(e, NodeEvent::PeerConnected { .. }))
        .await
        .expect("барьер: узел обязан дообработать подделку");

    let after = metrics.snapshot().link_proof_verify_rejected;
    assert_eq!(
        after - before,
        1,
        "гейт обязан погасить ровно одну подделку; \
         ноль значил бы, что рука до гейта не дотянулась"
    );

    // Ложной ошибки от имени пира быть не должно.
    let false_failure = events
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, NodeEvent::SecureSessionFailed { .. }));
    assert!(
        !false_failure,
        "подделка не имеет права печатать пользователю отказ от имени пира"
    );

    // 4. Положительный контроль: настоящий LP пира ОБЯЗАН поднять Link —
    //    значит pending-запись подделку пережила.
    transport_tx
        .send(TransportEvent::Packet {
            from: from_addr(),
            packet: Box::new(IncomingPacket::LinkProof(genuine_lp(&lr, &peer))),
        })
        .await
        .expect("node_loop жив");

    // §16.5 D5: a genuine LP starts the upgrade on the proved Link.
    let started = tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        while metrics.snapshot().link_pq_upgrade_started == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        started.is_ok(),
        "настоящий LP после подделки обязан поднять Link; \
         его отсутствие = pending-запись сожжена подделкой"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
    collector.abort();
}
