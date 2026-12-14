// SPDX-License-Identifier: Apache-2.0
//! TASK-435: a phone relays by the interface a frame leaves on.
//!
//! The scene is a line A — R — C: A and C are ends with no relay, R is a
//! phone (`Platform::HasBattery`) with relay on. A sends C one message; it
//! can arrive only through R. R's power reading is pushed once and kept
//! fresh for the whole run.
//!
//! Arms, registered before the run:
//! - `ble_ble_off_wifi` — both edges BLE, R off any Wi-Fi network (on
//!   metered mobile data), battery above the threshold. Before TASK-435 the
//!   gate demanded Wi-Fi for every interface, and nothing crossed R
//!   (measured 2026-10-21 on the old gate: this arm red, the other two
//!   green); after, BLE needs the battery alone.
//! - `ble_ble_on_wifi` — the same on an unmetered Wi-Fi: the scene itself
//!   delivers when the gate is open, before and after.
//! - `ble_tcp_metered` — R's edge to C is TCP and R is on metered data
//!   without the setting: no relay, before and after (the control).
//! - `ble_tcp_metered_allowed` — the same with the setting on: relays.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::power::{BatteryReading, Platform, RelayPrefs};
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{plain_send_lxmf, LinkModel, LossModel, MtuPolicy, NodeId, SimNet};
use min_store::Store;
use min_transport::InterfaceKind;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const A: NodeId = NodeId(0);
const R: NodeId = NodeId(1);
const C: NodeId = NodeId(2);

/// Virtual time the message may take to cross R.
const DELIVERY_WINDOW: Duration = Duration::from_secs(180);

struct Node {
    dest_hash: [u8; ADDRESS_LEN],
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

fn link() -> LinkModel {
    LinkModel {
        latency_ms: 20,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn spawn_node(name: &str, iface: min_sim::SimInterface, relay_phone: bool) -> Node {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let dest_hash = my_lxmf_dest.hash;
    let mut config = Config::default();
    // TASK-592: the nodes are built by hand and meet by announce.
    min_sim::met_by_announce(&mut config);
    config.announce.self_interval_secs = 2;
    config.outbox.tick_interval_secs = 1;
    if relay_phone {
        config.transport.mode = TransportMode::On;
        config.power.platform = Platform::HasBattery;
        // One push for the whole run: staleness is not under test here.
        config.power.stale_after_mins = 600;
    }
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel(4096);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let ctx = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: Store::open_in_memory().unwrap(),
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(iface, ctx).await });
    Node {
        dest_hash,
        cmd_tx,
        ev_rx,
        cancel,
        join,
    }
}

/// R's pushed network state and the one setting the arms vary.
struct Reading {
    metered: bool,
    tcp_over_metered: bool,
    /// TASK-652 p.6: R's battery, off the charger.
    battery_percent: u8,
    /// TASK-652 p.6: R's threshold.
    min_battery_percent: u8,
}

/// TASK-652 p.6: the threshold the app sets until the user picks one
/// (`RelayConditions.DEFAULT_THRESHOLD`).
const ANDROID_DEFAULT_THRESHOLD: u8 = 20;

/// Runs one arm; `true` iff C received A's message within the window.
async fn delivered(r_to_c: InterfaceKind, reading: Reading) -> bool {
    let net = SimNet::new(435);
    let ifaces: Vec<_> = (0..3).map(|_| net.add_node().1).collect();
    net.connect_via(A, R, link(), InterfaceKind::Ble);
    net.connect_via(R, C, link(), r_to_c);
    let mut nodes: Vec<Node> = ifaces
        .into_iter()
        .zip([("a", false), ("r", true), ("c", false)])
        .map(|(iface, (name, relay))| spawn_node(name, iface, relay))
        .collect();
    nodes[R.0 as usize]
        .cmd_tx
        .send(NodeCommand::SetPowerState {
            reading: BatteryReading {
                charging: false,
                battery_percent: reading.battery_percent,
                metered: reading.metered,
                local_day: 0,
                relayed_metered_today: 0,
            },
            prefs: RelayPrefs {
                only_when_charging: false,
                min_battery_percent: reading.min_battery_percent,
                // TASK-666: the setting is now a daily budget; this scene
                // relays one message, far under it.
                metered_budget_bytes: if reading.tcp_over_metered {
                    u64::MAX
                } else {
                    0
                },
            },
        })
        .await
        .expect("power push");
    // Announces cross R, if anything does.
    tokio::time::sleep(Duration::from_secs(20)).await;
    let to = nodes[C.0 as usize].dest_hash;
    nodes[A.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf("m0", to, b"over the phone".to_vec()))
        .await
        .expect("send");
    let deadline = tokio::time::sleep(DELIVERY_WINDOW);
    tokio::pin!(deadline);
    let mut got = false;
    let c = &mut nodes[C.0 as usize];
    while !got {
        tokio::select! {
            _ = &mut deadline => break,
            ev = c.ev_rx.recv() => match ev {
                Some(NodeEvent::LxmfReceived { .. }) => got = true,
                Some(_) => {}
                None => break,
            },
        }
    }
    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    got
}

fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

const OFF_WIFI: Reading = Reading {
    metered: true,
    tcp_over_metered: false,
    battery_percent: 80,
    min_battery_percent: 50,
};

#[test]
fn ble_ble_off_wifi_relays_on_battery_alone() {
    let got = paused().block_on(delivered(InterfaceKind::Ble, OFF_WIFI));
    assert!(
        got,
        "a phone off Wi-Fi above the threshold did not relay BLE → BLE"
    );
}

#[test]
fn ble_ble_on_wifi_relays() {
    let on_wifi = Reading {
        metered: false,
        ..OFF_WIFI
    };
    let got = paused().block_on(delivered(InterfaceKind::Ble, on_wifi));
    assert!(got, "the scene does not deliver even with the gate open");
}

#[test]
fn ble_tcp_on_metered_data_does_not_relay_without_the_setting() {
    let got = paused().block_on(delivered(InterfaceKind::Tcp, OFF_WIFI));
    assert!(
        !got,
        "a phone on metered data relayed onto TCP without the setting"
    );
}

/// The live control of the TCP arm above: the same scene relays once the
/// setting is on, so its `false` is the policy and not a dead edge.
#[test]
fn ble_tcp_on_metered_data_relays_with_the_setting() {
    let allowed = Reading {
        tcp_over_metered: true,
        ..OFF_WIFI
    };
    let got = paused().block_on(delivered(InterfaceKind::Tcp, allowed));
    assert!(
        got,
        "the TCP-over-metered setting did not open the TCP egress"
    );
}

/// TASK-652 p.6: at the app's default threshold a phone off the charger
/// relays BLE → BLE above it and not below it. Campaigns run every node as
/// `NoBattery`, the first case; how many phones are in the second is a
/// fact of the field, not of the model.
#[test]
fn the_default_threshold_splits_relaying_phones() {
    let at = |battery_percent| Reading {
        battery_percent,
        min_battery_percent: ANDROID_DEFAULT_THRESHOLD,
        ..OFF_WIFI
    };
    let above = paused().block_on(delivered(InterfaceKind::Ble, at(25)));
    let below = paused().block_on(delivered(InterfaceKind::Ble, at(10)));
    assert_eq!((above, below), (true, false), "(25 %, 10 %) relayed");
}
