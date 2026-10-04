// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-INSTRUMENT`, шаг 1: счётчики приёма конверта на ноде.
//!
//! У `ingest_propagation_envelope` три прод-входа: Resource по Link'у
//! (`node/recv_resource.rs`), одиночный пакет к propagation-destination'у и
//! link-пакет (`handlers.rs`). До этого исход приёма уходил только в `tracing`,
//! и «B принял тело от пира» в сцене симулятора было нечем прочитать.
//!
//! Рука на КАЖДЫЙ вход: новый конверт даёт `prop_ingest_stored + 1`, повтор
//! тех же байт — `prop_ingest_duplicate + 1`. Вход, не проведённый к счётчику,
//! краснеет своим шагом, и сообщение называет вход. Отдельно — отказы F2
//! (штамп и допуск): их поля должны двигаться тоже, иначе «ноль отказов» в
//! сцене пира читался бы как «тело прошло».
//!
//! Нода — полный `node_loop` за TCP-сервером; заливающий — inline-драйвер,
//! как в `propagation_resource_upload_e2e.rs`: он сам гонит LR→LP→пакеты и
//! Resource, поэтому байты конверта и порядок входов задаёт тест.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, PropagationAdmission};
use min_node::link_initiator::{build_direct_link_request, complete_initiated_link};
use min_node::link_state::LinkRole;
use min_node::resource_session::ResourceLinkContext;
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_packet::{DataPacket, CONTEXT_NONE};
use min_store::Store;
use min_transport::{IncomingPacket, TcpAnnounceClient};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Цена штампа ноды. Тестовая: перебор должен быть мгновенным, а проверка
/// штампа — настоящей (`enforce_stamps` остаётся включённым).
const STAMP_COST: u32 = 4;

/// Сколько ждать, пока `node_loop` дообработает шаг. На loopback шаг занимает
/// миллисекунды; окно — только потолок, после которого шаг объявляется красным.
const STEP_DEADLINE: Duration = Duration::from_secs(10);

/// Исходы приёма, которые меряет эта задача.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Ingest {
    stored: u64,
    duplicate: u64,
    refused_stamp: u64,
    refused_admission: u64,
}

fn ingest_of(s: &MetricsSnapshot) -> Ingest {
    Ingest {
        stored: s.prop_ingest_stored,
        duplicate: s.prop_ingest_duplicate,
        refused_stamp: s.prop_ingest_refused_stamp,
        refused_admission: s.prop_ingest_refused_admission,
    }
}

/// Нода за TCP-сервером и её счётчики.
struct Node {
    addr: String,
    prop_hash: [u8; ADDRESS_LEN],
    prop_pub64: [u8; 64],
    metrics: Arc<Metrics>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

async fn spawn_node(tag: &str, admission: PropagationAdmission) -> Node {
    let me = PrivateIdentity::generate();
    let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let prop = Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap();
    let prop_hash = prop.hash;
    let prop_pub64 = me.public().to_bytes();

    let mut config = Config::default();
    config.propagation.enabled = true;
    config.propagation.enforce_stamps = true;
    config.propagation.stamp_cost = STAMP_COST;
    config.propagation.admission = admission;

    let server = min_transport::serve("127.0.0.1:0", None)
        .await
        .expect("serve bind");
    let addr = server.local_addr.to_string();
    let metrics = Arc::new(Metrics::default());
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    // Полосу событий дренируем: переполненная полоса не меняет счётчиков, но
    // тест не должен опираться и на это.
    tokio::spawn(async move { while ev_rx.recv().await.is_some() {} });
    let cancel = CancellationToken::new();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: format!("pn-{tag}"),
        me,
        my_lxmf_dest: lxmf,
        my_propagation_dest: Some(prop),
        store: Store::open(tmp_db(tag), None).unwrap(),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move { node_loop(server, ctx).await });
    Node {
        addr,
        prop_hash,
        prop_pub64,
        metrics,
        cancel,
        join,
    }
}

/// Конверт `ver=3` (без штампа) либо оплаченный `ver=4` для случайного
/// адресата. Тело уникально по `tag`, значит и `transient_id` тоже.
fn envelope(tag: &str, stamped: bool) -> Vec<u8> {
    let bob = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let lxmf = min_lxmf::build(&alice, bob_dest, 1_700.0, tag.as_bytes());
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let x25519 = bob.public().encryption_pub_bytes();
    if !stamped {
        return min_ratchet::offline_envelope::seal_offline_envelope(
            &bob_dest, &x25519, &ek, &lxmf,
        )
        .expect("seal ver=3");
    }
    let mut env = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
        &bob_dest, &x25519, &ek, &lxmf,
    )
    .expect("seal ver=4 body");
    let material = min_node::stamp::envelope_stamp_material(&env);
    env.extend_from_slice(&min_node::stamp::generate_envelope_stamp(
        &material, STAMP_COST,
    ));
    env
}

/// Драйвер заливающего: TCP-клиент, поднятый к ноде Link и Resource-контекст.
struct Uploader {
    client: TcpAnnounceClient,
    link_id: [u8; 16],
    key: [u8; 64],
    resource: ResourceLinkContext,
}

impl Uploader {
    async fn connect(node: &Node) -> Self {
        let mut client = TcpAnnounceClient::connect(&node.addr, None)
            .await
            .expect("connect to node");
        let built = build_direct_link_request(node.prop_hash, node.prop_pub64);
        client.send_link_request(&built.lr).await.expect("send LR");
        let key = loop {
            match client.recv_packet(STEP_DEADLINE).await {
                Ok(Some(IncomingPacket::LinkProof(lp))) => {
                    break complete_initiated_link(&built.pending, &lp).expect("LP validates");
                }
                Ok(Some(_)) => continue,
                Ok(None) => panic!("нода не ответила LinkProof"),
                Err(e) => panic!("recv LP: {e:?}"),
            }
        };
        let link_id = built.pending.expected_link_id;
        Self {
            client,
            link_id,
            key,
            resource: ResourceLinkContext::new(key, link_id, LinkRole::Initiator),
        }
    }

    async fn send_single(&mut self, node: &Node, env: &[u8]) {
        let packet = DataPacket::new(node.prop_hash, env.to_vec(), CONTEXT_NONE);
        self.client.send_data(&packet).await.expect("send single");
    }

    async fn send_link_packet(&mut self, env: &[u8]) {
        let sealed = min_crypto::seal_link(
            &self.key,
            &self.link_id,
            LinkRole::Initiator.tx_dir(),
            0,
            env,
        );
        let packet = DataPacket::new_for_link(self.link_id, sealed, CONTEXT_NONE);
        self.client
            .send_data(&packet)
            .await
            .expect("send link packet");
    }

    /// Начать Resource с конвертом. `nonce` разводит случайные поля двух
    /// передач одних и тех же байт: хеш Resource'а тогда разный, и нода
    /// обязана дойти до приёма конверта, а не отбросить передачу как повтор.
    async fn start_resource(&mut self, env: &[u8], nonce: u8) {
        let (ctx, adv) = self
            .resource
            .start_send_tracked(
                env,
                &[0xA0, nonce, 0xA2, 0xA3],
                &[0xC0, nonce, 0xC2, 0xC3],
                format!("upload-{nonce}"),
                i64::from(nonce),
            )
            .expect("start_send envelope")
            .expect("not queued");
        self.client
            .send_data(&DataPacket::new_for_link(self.link_id, adv, ctx))
            .await
            .expect("send ADV");
    }

    /// Гнать обмен (REQ ↔ parts Resource'а) и ждать, пока счётчики ноды не
    /// станут `want`. Возвращает последнее увиденное значение: при провале
    /// шага сообщение показывает, до чего дошло.
    async fn pump_until(&mut self, node: &Node, want: Ingest) -> Ingest {
        let deadline = tokio::time::Instant::now() + STEP_DEADLINE;
        loop {
            let seen = ingest_of(&node.metrics.snapshot());
            if seen == want || tokio::time::Instant::now() >= deadline {
                return seen;
            }
            if let Ok(Some(IncomingPacket::Data(dp))) =
                self.client.recv_packet(Duration::from_millis(50)).await
            {
                let out = self
                    .resource
                    .on_link_packet(dp.context, &dp.encrypted_token, 0.0);
                for (ctx, payload) in out.sends {
                    let _ = self
                        .client
                        .send_data(&DataPacket::new_for_link(self.link_id, payload, ctx))
                        .await;
                }
            }
        }
    }
}

async fn stop(node: Node) {
    node.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
}

/// Каждый из трёх входов двигает `stored` на новом конверте и `duplicate` на
/// повторе. Шаги идут по одному, и после каждого сверяется ВЕСЬ набор полей:
/// лишнее движение (дубль, засчитанный как новый, или отказ) видно так же,
/// как отсутствие движения.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_ingest_entry_counts_stored_and_duplicate() {
    let node = spawn_node("sites", PropagationAdmission::Open).await;
    let mut up = Uploader::connect(&node).await;
    assert_eq!(
        ingest_of(&node.metrics.snapshot()),
        Ingest::default(),
        "до заливки счётчики обязаны быть нулями"
    );

    let single = envelope("via-single-packet", true);
    let link = envelope("via-link-packet", true);
    let resource = envelope("via-resource", true);
    let mut want = Ingest::default();

    // Вход 1: одиночный пакет к propagation-destination'у.
    up.send_single(&node, &single).await;
    want.stored += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "одиночный пакет: новый конверт не засчитан как Stored"
    );
    up.send_single(&node, &single).await;
    want.duplicate += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "одиночный пакет: повтор не засчитан как Duplicate"
    );

    // Вход 2: link-пакет по Link'у к propagation-destination'у.
    up.send_link_packet(&link).await;
    want.stored += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(
        seen, want,
        "link-пакет: новый конверт не засчитан как Stored"
    );
    up.send_link_packet(&link).await;
    want.duplicate += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(seen, want, "link-пакет: повтор не засчитан как Duplicate");

    // Вход 3: Resource по тому же Link'у — плечо, которым заливает клиент и,
    // по решению F9, будет заливать пир.
    up.start_resource(&resource, 1).await;
    want.stored += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(seen, want, "Resource: новый конверт не засчитан как Stored");
    up.start_resource(&resource, 2).await;
    want.duplicate += 1;
    let seen = up.pump_until(&node, want).await;
    assert_eq!(seen, want, "Resource: повтор не засчитан как Duplicate");

    stop(node).await;
}

/// F2: отказы по штампу и по допуску двигают каждый своё поле и не трогают
/// `stored`. Две ноды, потому что допуск проверяется РАНЬШЕ штампа: на
/// приватной ноде неоплаченный конверт отвергся бы допуском, и отказ по
/// штампу там не наблюдаем.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stamp_and_admission_refusals_have_their_own_counters() {
    // Открытая нода, цена > 0: `ver=3` без штампа не оплачен.
    let open = spawn_node("refuse-stamp", PropagationAdmission::Open).await;
    let mut up = Uploader::connect(&open).await;
    up.send_single(&open, &envelope("unpaid", false)).await;
    let want = Ingest {
        refused_stamp: 1,
        ..Ingest::default()
    };
    let seen = up.pump_until(&open, want).await;
    assert_eq!(
        seen, want,
        "неоплаченный конверт не засчитан как отказ по штампу"
    );
    stop(open).await;

    // Приватная нода с пустым списком: не пускают никого, оплата не спасает.
    let private = spawn_node("refuse-admission", PropagationAdmission::AllowList).await;
    let mut up = Uploader::connect(&private).await;
    up.send_single(&private, &envelope("paid-but-private", true))
        .await;
    let want = Ingest {
        refused_admission: 1,
        ..Ingest::default()
    };
    let seen = up.pump_until(&private, want).await;
    assert_eq!(seen, want, "отказ по допуску не засчитан своим полем");
    stop(private).await;
}
