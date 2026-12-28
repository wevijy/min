// SPDX-License-Identifier: Apache-2.0
//! TASK-914: a message sent into a Wi-Fi that has just gone, with Bluetooth
//! to the same contact alive.
//!
//! The phones of 2026-12-28: the contact switched Wi-Fi off in Min, this side
//! heard of it ~15 s later, and a message sent in between came over Bluetooth
//! after 33–42 s. Its early retry (TASK-889) went into the dead Wi-Fi too, and
//! the next one stood at the 30 s deadline.
//!
//! Scene: two contacts met by card, so no announce ties the neighbour's two
//! addresses together; what knows it is the "nearby" exchange. The session is
//! raised over Wi-Fi, then the Bluetooth edge comes up, then the Wi-Fi edge
//! goes silent. The edges lose nothing by chance.

use std::time::Duration;

use min_node::config::Config;
use min_node::NodeEvent;
use min_sim::{
    plain_send_lxmf, spawn_scenario, KnownPeer, LinkModel, LossModel, NodeId, Scenario, SimRun,
    SpawnArgs, Topology, Workload,
};
use min_transport::InterfaceKind;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// From the drop to the ends hearing of it, as on the phones.
const DETECT: Duration = Duration::from_secs(15);
/// From the send to the ends hearing of the drop.
const KNOWN_AFTER: Duration = Duration::from_secs(13);
/// A new Link over Bluetooth, its post-quantum upgrade and the message.
const RESENT_WITHIN: Duration = Duration::from_secs(2);
/// Far enough apart for each message to be on its own.
const CALM: Duration = Duration::from_secs(40);
const WINDOW: Duration = Duration::from_secs(90);

fn config(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c.outbox.tick_interval_secs = 1;
    c
}

fn lossless(mut link: LinkModel) -> LinkModel {
    link.loss = LossModel::Uniform { p: 0.0 };
    link
}

/// Drives the run for `window`, or until `node` receives a message.
async fn received(run: &mut SimRun, node: NodeId, window: Duration) -> Option<Duration> {
    let start = tokio::time::Instant::now();
    tokio::time::timeout(window, async {
        while let Some((who, _, ev)) = run.next_event().await {
            if who == node && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                return Some(start.elapsed());
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

async fn send(run: &SimRun, from: NodeId, to: NodeId, id: &str) {
    let peer = run.nodes[to.0 as usize].dest_hash;
    run.nodes[from.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf(id, peer, b"still there?".to_vec()))
        .await
        .expect("sender alive");
}

/// How long the message sent into the silent Wi-Fi took.
async fn sent_into_a_silent_wifi(from: NodeId, to: NodeId, latency_ms: u64) -> Option<Duration> {
    let scenario = Scenario {
        seed: 914,
        nodes: 2,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: LinkModel::preset_ble(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    let mut wifi = lossless(LinkModel::preset_wifi_adhoc());
    wifi.latency_ms = latency_ms;
    run.net.connect_via(A, B, wifi, InterfaceKind::Auto);
    for (n, (from, to)) in [(A, B), (B, A), (A, B), (B, A)].into_iter().enumerate() {
        let _ = received(&mut run, NodeId(u32::MAX), CALM).await;
        send(&run, from, to, &format!("before-{n}")).await;
        let came = received(&mut run, to, WINDOW).await;
        assert!(came.is_some(), "scene: message {n} must arrive over Wi-Fi");
    }
    let ble = lossless(LinkModel::preset_ble());
    run.net.connect_via(A, B, ble, InterfaceKind::Ble);
    let _ = received(&mut run, NodeId(u32::MAX), CALM).await;

    run.net
        .disconnect_via_detected_after(A, B, InterfaceKind::Auto, DETECT);
    let _ = received(&mut run, NodeId(u32::MAX), DETECT - KNOWN_AFTER).await;
    send(&run, from, to, "late").await;
    let took = received(&mut run, to, WINDOW).await;
    run.shutdown().await;
    took
}

/// The latencies are the two ways out: on a fast Wi-Fi the Link's probe finds
/// the contact over Bluetooth before the loss is known, on a slow one nothing
/// is known until then.
#[tokio::test(start_paused = true)]
async fn a_message_sent_into_a_lost_wifi_goes_over_bluetooth_once_the_loss_is_known() {
    for latency_ms in [3, 60] {
        for (from, to) in [(A, B), (B, A)] {
            let took = sent_into_a_silent_wifi(from, to, latency_ms).await;
            assert!(
                took.is_some_and(|t| t <= KNOWN_AFTER + RESENT_WITHIN),
                "Wi-Fi of {latency_ms} ms, {from:?} to {to:?}: took {took:?}, \
                 the loss was known {KNOWN_AFTER:?} after the send"
            );
        }
    }
}
