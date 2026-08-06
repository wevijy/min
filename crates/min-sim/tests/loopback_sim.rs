//! SIM-1 S1 — детерминированный 2-node loopback через `SimNet`.
//!
//! Повторяет сценарий "Стенда-А"/`path_request_answer_2node.rs` (A и B
//! announce'ятся друг другу, A шлёт LXMF, B получает byte-equal payload), но
//! поверх `min_sim::SimInterface` + виртуального времени вместо реального
//! TCP-сокета и wall-clock ожиданий.
//!
//! `#[tokio::test(start_paused = true)]` **без** `flavor = "multi_thread"` —
//! детерминизм `SimNet` (seeded RNG + порядок доставки) опирается на
//! single-threaded планирование (см. `min_sim` crate-level docs).

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{LinkModel, LossModel, MtuPolicy, Scenario, SimNet, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn fast_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

/// Пара узлов A(alice, initiator)/B(bob, responder) поверх одного `SimNet`,
/// готовая к сценарию announce→announce→SendLxmf→LxmfReceived.
struct Pair {
    net: SimNet,
    join_a: tokio::task::JoinHandle<anyhow::Result<()>>,
    join_b: tokio::task::JoinHandle<anyhow::Result<()>>,
    cancel_a: CancellationToken,
    cancel_b: CancellationToken,
    cmd_tx: mpsc::Sender<NodeCommand>,
    eva_rx: mpsc::Receiver<NodeEvent>,
    evb_rx: mpsc::Receiver<NodeEvent>,
    bob_dest_hash: [u8; ADDRESS_LEN],
    alice_dest_hash: [u8; ADDRESS_LEN],
}

async fn spawn_pair(seed: u64, link: LinkModel) -> Pair {
    let scenario = Scenario {
        seed,
        nodes: 2,
        topology: Topology::Direct,
        default_link: link,
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        duration_ms: 30_000,
        workload: Workload::None,
    };
    let (net, mut ifaces) = scenario.build().expect("валидный Direct-сценарий");
    let iface_b = ifaces.pop().expect("scenario builds 2 ifaces (b)");
    let iface_a = ifaces.pop().expect("scenario builds 2 ifaces (a)");

    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    let store_a = Store::open_in_memory().unwrap();
    let store_b = Store::open_in_memory().unwrap();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);

    let ctx_a = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let ctx_b = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };

    let join_a = tokio::spawn(async move { node_loop(iface_a, ctx_a).await });
    let join_b = tokio::spawn(async move { node_loop(iface_b, ctx_b).await });

    Pair {
        net,
        join_a,
        join_b,
        cancel_a,
        cancel_b,
        cmd_tx,
        eva_rx,
        evb_rx,
        bob_dest_hash,
        alice_dest_hash,
    }
}

async fn wait_announce(rx: &mut mpsc::Receiver<NodeEvent>, dest_hash: [u8; ADDRESS_LEN]) {
    loop {
        match rx.recv().await {
            Some(NodeEvent::AnnounceReceived {
                destination_hash, ..
            }) if destination_hash == dest_hash => break,
            Some(_) => continue,
            None => panic!("events closed до announce"),
        }
    }
}

async fn wait_lxmf(rx: &mut mpsc::Receiver<NodeEvent>) -> (Vec<u8>, bool) {
    loop {
        match rx.recv().await {
            Some(NodeEvent::LxmfReceived {
                content, verified, ..
            }) => break (content, verified),
            Some(_) => continue,
            None => panic!("events closed до LxmfReceived"),
        }
    }
}

async fn shutdown(pair: Pair) {
    pair.cancel_a.cancel();
    pair.cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), pair.join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), pair.join_b).await;
}

fn send_lxmf_cmd(
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    content: Vec<u8>,
) -> NodeCommand {
    NodeCommand::SendLxmf {
        send_id,
        recipient_hash,
        title: Vec::new(),
        content,
        ttl_secs: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
    }
}

/// loss_p=0.0: announce HIT в обе стороны, один `SendLxmf` доходит
/// byte-equal и verified. Аналог `path_request_answer_2node.rs`, но через
/// `SimNet` + виртуальное время вместо реального TCP.
#[tokio::test(start_paused = true)]
async fn loopback_delivers_lxmf_with_ideal_link() {
    let link = LinkModel {
        latency_ms: 20,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 8192,
        mtu_policy: MtuPolicy::Drop,
    };
    let mut pair = spawn_pair(1, link).await;

    tokio::time::timeout(
        Duration::from_secs(15),
        wait_announce(&mut pair.eva_rx, pair.bob_dest_hash),
    )
    .await
    .expect("alice видит bob announce");
    tokio::time::timeout(
        Duration::from_secs(15),
        wait_announce(&mut pair.evb_rx, pair.alice_dest_hash),
    )
    .await
    .expect("bob видит alice announce");

    let payload = b"sim-loopback hello".to_vec();
    pair.cmd_tx
        .send(send_lxmf_cmd(
            "sim-1".to_string(),
            pair.bob_dest_hash,
            payload.clone(),
        ))
        .await
        .unwrap();

    let (content, verified) =
        tokio::time::timeout(Duration::from_secs(15), wait_lxmf(&mut pair.evb_rx))
            .await
            .expect("bob получил LxmfReceived");
    assert_eq!(content, payload, "payload byte-equal через SimNet loopback");
    assert!(
        verified,
        "signature verified (alice уже в path_table у bob)"
    );

    let report = pair.net.report();
    assert!(report.delivered >= 1, "SimReport.delivered >= 1");
    assert_eq!(report.lost, 0, "loss_p=0.0 ⇒ ноль потерь в отчёте");

    shutdown(pair).await;
}

/// loss_p=0.3: канал реально теряет пакеты (sanity на `SimReport.lost`), а
/// доставка LXMF всё равно происходит — но НЕ через protocol-level ARQ
/// (opportunistic `SendLxmf` после HIT — один DataPacket, без watchdog/retry
/// на уровне `node_loop`, в отличие от Link-based session-establish с
/// `RATCHET_LINK_TTL`), а через **test-level** наивный resend (эмулирует
/// "юзер жмёт отправить ещё раз"). Настоящий protocol-level retry для
/// plain LXMF поверх lossy-канала — carry S2 (см. `min_sim` crate docs).
#[tokio::test(start_paused = true)]
#[ignore = "P1b secure-1-1 (6f416c4) убрал opportunistic-путь — премисса naive-resend \
            больше не выполняется (pending_secure_send + establish-TTL 30s под loss); \
            переписать под secure-семантику после стабилизации PQ-BODY-1"]
async fn loopback_delivers_lxmf_despite_lossy_link_with_resend() {
    let link = LinkModel {
        latency_ms: 20,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.3 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 8192,
        mtu_policy: MtuPolicy::Drop,
    };
    let mut pair = spawn_pair(7, link).await;

    // Announce ретраится периодическим тиком (self_interval_secs=1) сам по
    // себе — окно 30s даёт ~30 попыток на направление, с запасом переживает
    // loss_p=0.3 на обеих announce-ветках.
    tokio::time::timeout(
        Duration::from_secs(30),
        wait_announce(&mut pair.eva_rx, pair.bob_dest_hash),
    )
    .await
    .expect("alice видит bob announce несмотря на потери");
    tokio::time::timeout(
        Duration::from_secs(30),
        wait_announce(&mut pair.evb_rx, pair.alice_dest_hash),
    )
    .await
    .expect("bob видит alice announce несмотря на потери");

    let payload = b"sim-lossy hello".to_vec();
    let mut delivered = false;
    for attempt in 0..8u32 {
        pair.cmd_tx
            .send(send_lxmf_cmd(
                format!("sim-lossy-{attempt}"),
                pair.bob_dest_hash,
                payload.clone(),
            ))
            .await
            .unwrap();

        if let Ok((content, verified)) =
            tokio::time::timeout(Duration::from_millis(500), wait_lxmf(&mut pair.evb_rx)).await
        {
            assert_eq!(content, payload, "payload byte-equal (попытка {attempt})");
            assert!(verified, "signature verified (попытка {attempt})");
            delivered = true;
            break;
        }
    }
    assert!(
        delivered,
        "хотя бы одна из 8 попыток должна пройти при loss_p=0.3 (P(все потеряны)≈8e-5)"
    );

    let report = pair.net.report();
    assert!(
        report.lost > 0,
        "loss_p=0.3 должен реально терять пакеты (sanity: RNG-seed не залип на 'всегда доставить')"
    );

    shutdown(pair).await;
}
