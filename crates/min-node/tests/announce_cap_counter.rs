// SPDX-License-Identifier: Apache-2.0
//! `ANNOUNCE-CAP-HIT-NOT-COUNTED`: the band cap on our own announces became
//! visible in metrics.
//!
//! The mechanism existed and worked, but only `warn!`/`debug!` reached the outside.
//! In a measurement this looked like this: 621 cap hits with
//! `announce_suppressed = 0`, and in the mirrored control arm, 0 hits with
//! 586. The same-named counter counted a DIFFERENT suppression: incoming foreign
//! announces dropped by the SEC-10 per-source limiter. The instrument existed but answered
//! about another mechanism; a zero without a discriminator reads as "did not happen".
//!
//! The scene is one node without peers. Peers are not needed here and are deliberately not added:
//! `can_send` is asked BEFORE `broadcast`, so the cap fires regardless
//! of whether anyone is listening. There is exactly one lever: the declared band.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::{node_loop, EventSink, Metrics, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{discard_scene_dirs, tmp_db, E2E_SHUTDOWN_WAIT};

/// How long we wait for a hit. An announce ticks once per second, so the window
/// gives the cap several attempts; "did not get to look" and "did not fire"
/// are told apart precisely by the margin.
const OBSERVE: Duration = Duration::from_secs(6);

/// Run the node with the given band and return both counters.
async fn counters_for(capacity_bps: u64) -> (u64, u64) {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let db = tmp_db("solo");

    // TASK-626, class "announce": the subject is the cap on the node's own announces.
    let mut config = common::met_by_announce();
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

    // Wait for the first hit, but no longer than the window: a node whose cap must not
    // fire has nothing to wait for and honestly burns the whole window.
    let deadline = tokio::time::Instant::now() + OBSERVE;
    while tokio::time::Instant::now() < deadline {
        if metrics.snapshot().announce_tx_capped > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    cancel.cancel();
    let joined = tokio::time::timeout(E2E_SHUTDOWN_WAIT, join).await;
    assert!(joined.is_ok(), "the node loop did not exit after cancel()");

    let snap = metrics.snapshot();
    discard_scene_dirs(&[db]);
    (snap.announce_tx_capped, snap.announce_rx_rate_limited)
}

/// The band is declared so narrow that not even 2% of it fits any
/// announce, so our own announces are not sent, and the counter SAYS so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_announce_blocked_by_the_bandwidth_cap_is_counted() {
    let (tx_capped, rx_rate_limited) = counters_for(1).await;
    assert!(
        tx_capped > 0,
        "the cap fired, but its metric is missing: exactly the zero that reads as 'did not happen'"
    );
    assert_eq!(
        rx_rate_limited, 0,
        "there are no incoming cards in the scene at all; a non-zero counter would mean \
         that two different mechanisms have been merged into one again"
    );
}

/// Control arm: the same scene with the default band. Without it, "count always"
/// would pass the test above, and the counter would measure the announce ticks, not the cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_node_counts_nothing_when_the_band_is_wide() {
    let (tx_capped, rx_rate_limited) =
        // TASK-626, class "announce": the subject is the cap on the node's own announces.
        counters_for(common::met_by_announce().announce.capacity_bps).await;
    assert_eq!(
        tx_capped, 0,
        "with a wide band the cap has nothing to trigger on"
    );
    assert_eq!(rx_rate_limited, 0, "and there are still no incoming cards");
}
