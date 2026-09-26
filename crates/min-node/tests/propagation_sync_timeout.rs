// SPDX-License-Identifier: Apache-2.0
//! `PROP-NODE-KEY-TOFU` (`LINK-PQ-ALL-LEGS`): **клиент не забирает почту у
//! узла, чей адрес не выводится из его ML-DSA-ключа** — и говорит об этом
//! вслух, а не висит.
//!
//! # Что сцена делает и почему именно так
//!
//! В отрицательной руке клиент B настроен на **delivery**-адрес узла C, а не
//! на его propagation-адрес. Это не выдумка ради теста, а штатная ошибка
//! конфигурации (`propagation.node_dest_hex` вбивается hex'ом руками) — и
//! одновременно та форма, в которой подменённый адрес хранилища выглядит для
//! клиента: адрес есть, ключи за ним есть, а вот **вывести
//! `lxmf.propagation` этого узла из его доказанного ML-DSA-ключа и получить
//! настроенный адрес нельзя**.
//!
//! До `LINK-PQ-ALL-LEGS` клиент поднимал сюда классический Link, называл себя
//! `LINKIDENTIFY`, слал `/get` — и получал молчание: тройной гейт узла не
//! проходил по `is_prop_link`, а REQUEST молча отбрасывался
//! (`PKT-F10d-G1-SYNC-NO-TIMEOUT`). Исход был, но приходил он через окно
//! ожидания ответа, уже потратив эфир и назвав узлу наш адрес.
//!
//! Теперь плечо `/get` fail-closed и постквантовое, и сверка адреса с ключом
//! идёт **до** первого пакета: у клиента уже есть привязанная личность узла,
//! адрес из неё не сходится с настроенным, и синк кончается названной
//! причиной, не отправив ничего.
//!
//! Контрольная рука — та же сцена с правильным адресом: синк обязан дойти до
//! `Requested`, то есть `/get` уезжает по апгрейднутому Link'у. Без неё
//! «никогда не синкать» прошло бы отрицательную руку, и плечо молча
//! закрылось бы целиком.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::PropagationSyncStatus;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Чем кончился синк: `reason = None` значит, что первым его состоянием стал
/// `Requested`, то есть `/get` уехал.
struct Outcome {
    requested: bool,
    reason: Option<String>,
    /// Справка об исполнении: сработал ли переключатель ключа
    /// (`LinkPqUpgraded`) до исхода. Без неё «`/get` уехал» было бы утверждением
    /// о маршруте, который никто не наблюдал.
    upgraded: bool,
}

/// Поднять пару «клиент B — узел-хранилище C» и попросить почту.
///
/// `point_at_delivery` выбирает, какой адрес C записан клиенту в
/// `propagation.node_dest_hex`: его delivery-адрес (не выводится из ML-DSA как
/// адрес хранилища) или его настоящий propagation-адрес.
async fn ask_for_mail(point_at_delivery: bool) -> Outcome {
    // node-C: настоящая нода-хранилище. Именно настоящая: без
    // `my_propagation_dest` отвечающей половины апгрейда у неё нет, и отказ
    // приходил бы по неподтверждённому объявлению (замер 2026-09-21:
    // `AnnounceUnacked`) — то есть по тому, что узел молчит, а не по тому,
    // что адрес не сходится с ключом.
    let node = PrivateIdentity::generate();
    let node_pub = node.public();
    let c_lxmf = Destination::single_input(&node_pub, "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node_pub, "lxmf", &["propagation"]).unwrap();
    let c_db = tmp_db("c");
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, _evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf.clone(),
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    let asked_for = if point_at_delivery {
        c_lxmf.hash
    } else {
        c_prop.hash
    };

    let bob = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let b_db = tmp_db("b");
    let mut b_config = Config::default();
    b_config.propagation.node_dest_hex = Some(hex::encode(asked_for));

    // У B есть ПРИВЯЗАННАЯ к ML-DSA личность C — та, из которой выводится
    // адрес хранилища. Она и есть прибор: с ней вопрос «этот ли адрес у этого
    // ключа» решается до LR, и отрицательная рука стоит ноль пакетов.
    {
        let b_store = Store::open(&b_db, None).unwrap();
        b_store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: asked_for,
                identity_pub: node_pub.hybrid_bytes().expect("hybrid pub"),
                next_hop: None,
                hops: 1,
                last_seen_ms: min_store::now_ms(),
                prekey: None,
            })
            .unwrap();
    }

    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: b_config,
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx),
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    // Без визитки синк ответил бы «путь неизвестен» — это другой исход, и он
    // мимо проверяемого класса.
    let wait_announce = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == asked_for => break,
                Some(_) => continue,
                None => panic!("B events закрыты до визитки C"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_announce)
        .await
        .expect("B услышал визитку нужного адреса C");

    cmd_tx
        .send(NodeCommand::SyncPropagation)
        .await
        .expect("команда синка ушла в node_loop");

    let mut upgraded = false;
    let wait_outcome = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::LinkPqUpgraded { .. }) => {
                    upgraded = true;
                    continue;
                }
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Requested,
                }) => break None,
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                })
                | Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::NoNode { reason },
                }) => break Some(reason),
                Some(_) => continue,
                None => panic!("B events закрыты до исхода синка"),
            }
        }
    };
    let reason = tokio::time::timeout(Duration::from_secs(90), wait_outcome)
        .await
        .expect("исход синка назван, а не бесконечное ожидание");

    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();

    Outcome {
        requested: reason.is_none(),
        reason,
        upgraded,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_address_is_not_its_mldsa_key_gets_no_request() {
    let outcome = ask_for_mail(true).await;
    assert!(
        !outcome.requested,
        "`/get` не должен уезжать узлу, чей адрес не выводится из его ML-DSA-ключа"
    );
    assert!(
        !outcome.upgraded,
        "отказ обязан случиться ДО апгрейда, а не после него"
    );
    let reason = outcome
        .reason
        .expect("отрицательная рука обязана назвать причину");
    assert!(
        reason.contains("ResponderAddrMismatch"),
        "причина обязана назвать несходящийся адрес отвечающего, получено: {reason}"
    );
}

/// Контрольная: тот же узел, та же привязанная личность, снят ровно один
/// рычаг — адрес настроен правильный. `/get` обязан уехать, и уехать он может
/// только по апгрейднутому Link'у: классического плеча у синка больше нет.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_node_at_its_own_address_gets_the_request() {
    let outcome = ask_for_mail(false).await;
    assert!(
        outcome.requested,
        "правильный адрес ⇒ `/get` уехал; получено {:?}",
        outcome.reason
    );
    assert!(
        outcome.upgraded,
        "справка об исполнении: `/get` обязан уехать ПОСЛЕ смены ключа,          иначе рука зелёная потому, что путь не исполнялся"
    );
}
