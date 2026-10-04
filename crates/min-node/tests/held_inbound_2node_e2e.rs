// SPDX-License-Identifier: Apache-2.0
//! `A5-OPPORTUNISTIC-HOLD-LIMITS`: **придержанное входящее дожидается визитки
//! отправителя.**
//!
//! Приём придерживает сообщение, когда отправителя нечем проверить, — и с
//! `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG` придерживает в том числе от того, кого
//! не знает ВОВСЕ. Но подтянуть бандл незнакомца в тот момент не с чего:
//! `pq_readiness` отдаёт `Unknown`, пока нет ни адреса, ни core-ключа. Попытка
//! подтяжки стояла ровно одна — на месте приёма, — и для этого случая она
//! заведомо пустая. Приехавшая позже визитка не запускала ничего, и придержанное
//! лежало до конца процесса: очередь без двигателя.
//!
//! Сцена одна, рук две, и различаются они ТОЛЬКО тем, когда поднимается узел
//! отправителя:
//!
//! | рука | когда Алиса в эфире | что доказывает |
//! |---|---|---|
//! | `sender_arrives_later` | ПОСЛЕ письма | тот самый разрыв: письмо придержано незнакомцем, визитка приезжает позже |
//! | `sender_already_known` | ДО письма | **контроль**: сцена вообще способна доставить — исход второй руки не «стенд не работает» |
//!
//! Контрольная рука обязательна: без неё молчание в первой руке одинаково
//! читалось бы и как «двигателя нет», и как «сцена не складывается».
//!
//! Письмо в эфир кладёт САМ тест — третьим TCP-клиентом, без узла. Так порядок
//! «письмо раньше визитки» задаётся, а не выпрашивается у планировщика: узел
//! Алисы в этот момент ещё не существует.
//!
//! Honest-boundary: провод — loopback-TCP; радио и BLE — два физических
//! устройства. Крипто, кодеки, подтяжка бандла и вся проводка узла настоящие.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport, Transport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Визитку шлём часто: сцена меряет не период announce, а то, случится ли
/// хоть что-нибудь после его прихода.
fn fast_announce() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

/// Сколько ждём доставки после того, как визитка отправителя уже в эфире.
///
/// Внутри окна: приём визитки, тик двигателя (500 мс), Link, запрос бандла и
/// ~7 КБ Resource'ом по loopback. Контрольная рука проходит эту же цепочку и
/// укладывается, поэтому таймаут в другой руке — наблюдение, а не нетерпение.
const DELIVERY_WINDOW: Duration = Duration::from_secs(45);

/// Узел Алисы: клиент к Бобу. Своего письма он не шлёт — его работа только
/// отдать бандл по запросу и показать визитку.
async fn spawn_alice(
    bob_addr: &str,
    db: std::path::PathBuf,
    me: PrivateIdentity,
    my_dest: min_identity::Destination,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<Result<(), std::convert::Infallible>> {
    let client = connect_persistent(bob_addr, None)
        .await
        .expect("alice connect");
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me,
        my_lxmf_dest: my_dest,
        my_propagation_dest: None,
        store: Store::open(db, None).unwrap(),
        seconds: 0,
        config: fast_announce(),
        events_tx: None,
        shutdown: Some(cancel),
        commands: None,
    };
    let ta = MultiTransport::new(vec![Iface::Client(client)]);
    tokio::spawn(async move { node_loop(ta, ctx).await })
}

#[derive(Debug)]
struct SceneOutcome {
    /// Тело письма, дошедшее до UI Боба.
    delivered: Option<Vec<u8>>,
    /// Подпись отправителя проверена. Без этого «дошло» означало бы пустой
    /// пузырь: SEC-5 срезает тело у непроверенного.
    verified: bool,
}

/// `alice_first = true` — узел Алисы поднят ДО письма (контроль);
/// `false` — письмо приходит от того, о ком Боб не знает ничего.
async fn run_hold_scene(tag: &str, alice_first: bool) -> SceneOutcome {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    // Письмо строим ЗАРАНЕЕ, пока ключ Алисы ещё у теста: дальше он уедет в её
    // узел, и подписать что-либо от её имени станет нечем.
    let body = b"written before you knew me".to_vec();
    let raw = min_lxmf::build_with_fields(&alice, bob_dest, 1_700_000_000.0, &body, None, None);
    // TASK-170 §8: a single packet opens only under a pair. Bob holds one
    // from Alice, as after her transfer; knowing her card is a separate
    // question, and it is the one this scene asks.
    let letter = common::seal_under_scene_pair(&bob.public(), &alice_dest, &raw).to_bytes();
    let store_b = Store::open(tmp_db(&format!("b-{tag}")), None).unwrap();
    store_b
        .pair_secrets_save(&common::scene_inbound_pairs(&bob, &[alice_dest]).to_bytes())
        .expect("bob's pair sidecar");

    // --- Боб: сервер, о Алисе не знает ничего ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    let cancel_a = CancellationToken::new();
    let alice_db = tmp_db(&format!("a-{tag}"));

    // Третий клиент — сам тест. Он и кладёт письмо в эфир, поэтому порядок
    // «письмо раньше визитки» не зависит от планировщика.
    let injector = connect_persistent(&bob_addr, None)
        .await
        .expect("injector connect");
    let injector = MultiTransport::new(vec![Iface::Client(injector)]);

    let ja = if alice_first {
        let j = spawn_alice(&bob_addr, alice_db, alice, alice_lxmf, cancel_a.clone()).await;
        // Ждём, пока визитка Алисы точно дойдёт до Боба: рука на то и
        // контрольная, что в ней отправитель ИЗВЕСТЕН к моменту письма.
        tokio::time::sleep(Duration::from_secs(3)).await;
        injector.broadcast(letter).await;
        j
    } else {
        // Боб получает письмо от того, о ком не знает ничего.
        tokio::time::sleep(Duration::from_secs(1)).await;
        injector.broadcast(letter).await;
        // Пауза достаточна, чтобы приём успел придержать письмо и (не) найти
        // повод подтянуть бандл. Только после этого отправитель появляется.
        tokio::time::sleep(Duration::from_secs(3)).await;
        spawn_alice(&bob_addr, alice_db, alice, alice_lxmf, cancel_a.clone()).await
    };

    let got = tokio::time::timeout(DELIVERY_WINDOW, async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::LxmfReceived {
                    source_hash,
                    content,
                    verified,
                    ..
                }) if source_hash == alice_dest => break (content, verified),
                Some(_) => continue,
                None => panic!("события Боба закрылись до доставки"),
            }
        }
    })
    .await;

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), jb).await;

    match got {
        Ok((content, verified)) => SceneOutcome {
            delivered: Some(content),
            verified,
        },
        Err(_) => SceneOutcome {
            delivered: None,
            verified: false,
        },
    }
}

/// Тот самый разрыв: письмо пришло раньше визитки автора. До двигателя
/// придержанного оно так и лежало в RAM до конца процесса — визитка,
/// приехавшая через секунду, не запускала НИЧЕГО.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_letter_held_from_a_stranger_is_delivered_once_his_card_arrives() {
    let out = run_hold_scene("later", false).await;
    assert_eq!(
        out.delivered.as_deref(),
        Some(&b"written before you knew me"[..]),
        "визитка отправителя приехала, а придержанное письмо так и не разобрано — \
         у очереди придержанных нет двигателя"
    );
    assert!(
        out.verified,
        "тело дошло непроверенным — значит это пустой пузырь после SEC-5, \
         а не разобранное после привязки письмо"
    );
}

/// **Контрольная рука.** Тот же провод, то же письмо, тот же приём — но
/// отправитель известен ещё до письма, и подтяжка стартует прямо на приёме.
/// Без неё молчание первой руки нельзя было бы отличить от «сцена не
/// складывается вовсе».
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn the_same_letter_from_an_already_known_sender_arrives_without_the_driver() {
    let out = run_hold_scene("known", true).await;
    assert_eq!(
        out.delivered.as_deref(),
        Some(&b"written before you knew me"[..]),
        "контроль провалился: сцена не доставляет даже известного отправителя — \
         вторая рука ничего не меряет"
    );
    assert!(out.verified);
}
