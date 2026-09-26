// SPDX-License-Identifier: Apache-2.0
//! `ANNOUNCE-CAP-HIT-NOT-COUNTED`: полосовой кап собственных визиток стал
//! виден в метриках.
//!
//! Механизм существовал и работал, но наружу выходил только `warn!`/`debug!`.
//! В замере это выглядело так: 621 срабатывание капа при
//! `announce_suppressed = 0`, а в контрфакте зеркально — 0 срабатываний при
//! 586. Одноимённый счётчик считал ДРУГОЕ подавление — входящие чужие
//! визитки, погашенные SEC-10 per-source лимитером. Прибор был, но отвечал
//! про другой механизм; ноль без различителя читается как «не было».
//!
//! Сцена — один узел без пиров. Пиры тут не нужны и намеренно не заводятся:
//! `can_send` спрашивается ДО `broadcast`, поэтому кап срабатывает независимо
//! от того, есть ли кому слушать. Рычаг ровно один — объявленная полоса.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, Metrics, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{discard_scene_dirs, tmp_db, E2E_SHUTDOWN_WAIT};

/// Сколько ждём срабатывания. Визитка тикает раз в секунду, так что окно
/// даёт капу несколько попыток; «не успели посмотреть» и «не сработало»
/// различаются именно запасом.
const OBSERVE: Duration = Duration::from_secs(6);

/// Прогнать узел с заданной полосой и вернуть оба счётчика.
async fn counters_for(capacity_bps: u64) -> (u64, u64) {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let db = tmp_db("solo");

    let mut config = Config::default();
    config.announce.self_interval_secs = 1;
    config.announce.capacity_bps = capacity_bps;

    let metrics = Arc::new(Metrics::default());
    let (ev_tx, _ev_rx) = mpsc::channel::<NodeEvent>(256);
    let cancel = CancellationToken::new();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "solo".into(),
        me,
        my_lxmf_dest: my_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db, None).unwrap(),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let transport = MultiTransport::new(vec![Iface::Server(server)]);
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    // Ждём первого срабатывания, но не дольше окна: узлу, у которого кап не
    // должен бить, ждать нечего, и он честно выжигает окно целиком.
    let deadline = tokio::time::Instant::now() + OBSERVE;
    while tokio::time::Instant::now() < deadline {
        if metrics.snapshot().announce_tx_capped > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    cancel.cancel();
    let joined = tokio::time::timeout(E2E_SHUTDOWN_WAIT, join).await;
    assert!(joined.is_ok(), "узловая петля не вышла после cancel()");

    let snap = metrics.snapshot();
    discard_scene_dirs(&[db]);
    (snap.announce_tx_capped, snap.announce_rx_rate_limited)
}

/// Полоса объявлена настолько узкой, что в 2% от неё не влезает ни одна
/// визитка ⇒ собственные announce не уходят, и счётчик это ГОВОРИТ.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_announce_blocked_by_the_bandwidth_cap_is_counted() {
    let (tx_capped, rx_rate_limited) = counters_for(1).await;
    assert!(
        tx_capped > 0,
        "кап сработал, но в метриках его нет — ровно тот ноль, что читается как «не было»"
    );
    assert_eq!(
        rx_rate_limited, 0,
        "входящих визиток в сцене нет вовсе; ненулевой счётчик означал бы, \
         что два разных механизма снова слиты в один"
    );
}

/// Контрольная рука: та же сцена, полоса по умолчанию. Без неё «считать всегда»
/// прошло бы тест выше, и счётчик мерил бы не кап, а тики визитки.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_node_counts_nothing_when_the_band_is_wide() {
    let (tx_capped, rx_rate_limited) = counters_for(Config::default().announce.capacity_bps).await;
    assert_eq!(
        tx_capped, 0,
        "при широкой полосе капу срабатывать не на чем"
    );
    assert_eq!(rx_rate_limited, 0, "и входящих визиток по-прежнему нет");
}
