// SPDX-License-Identifier: Apache-2.0
//! TASK-812: an incoming message keeps how it reached the phone — the
//! interface its delivering packet came over and the Reticulum header hops
//! it carried — so "Message info" can say «Wi-Fi, через 1 узел».
//!
//! Two arms, registered before the first run:
//!
//! - **Relayed.** A — R — B in a line over Wi-Fi (AutoInterface edges), R
//!   a relay. A writes B. At B the event and the inbox row say Wi-Fi, one
//!   hop. Red means the receive path does not stamp the row, or stamps it
//!   with the wrong interface or the hops of another packet.
//! - **Direct.** A — B over Bluetooth. The row says Bluetooth, no hops: the
//!   control that the instrument tells interfaces and hop counts apart.
//! - **Mail node.** A — C — B, C a storage node and not a relay; B is away
//!   when A writes and collects from C when back. The row says a mail node
//!   handed it over: hops to C are not hops to the sender.
//!
//! Nothing of it goes on the wire: the stamp is the receiver's own reading
//! of the packet it got.

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, EdgeKind, KnownPeer, LinkModel, MediumModel, NodeId, PropagationRoles,
    Scenario, ScheduledAction, ScheduledEvent, SpawnArgs, Topology, Workload,
};
use min_store::inbox::{Arrival, ArrivalLink};

const A: NodeId = NodeId(0);
/// A writes from here, after the nodes have met.
const WRITE_AT_MS: u64 = 10_000;
/// Past the end of every arm: only makes the recipient durable, so its
/// store can be read beside it (`SimRun::open_store`).
const NEVER_MS: u64 = 3_600_000;
/// How long the text may take: a path, a Link and its upgrade over two hops.
const WINDOW: Duration = Duration::from_secs(240);

fn config(relay: Option<NodeId>, id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 10;
    c.outbox.tick_interval_secs = 1;
    if relay == Some(id) {
        c.transport.mode = TransportMode::On;
    }
    c
}

fn scenario(nodes: u32, to: NodeId, link: LinkModel, medium: MediumModel) -> Scenario {
    Scenario {
        seed: 812,
        nodes,
        topology: Topology::Line,
        default_link: link,
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: WRITE_AT_MS,
                action: ScheduledAction::Send {
                    who: A,
                    to,
                    payload_bytes: 64,
                },
            },
            ScheduledEvent {
                at_ms: NEVER_MS,
                action: ScheduledAction::NodeLock { id: to },
            },
        ],
        medium: Some(medium),
        propagation: None,
        known_peers: vec![
            KnownPeer { who: A, peer: to },
            KnownPeer { who: to, peer: A },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// What the recipient knows of the text's arrival: from the live event, and
/// from its inbox row read back from the store.
#[derive(Debug, PartialEq)]
struct Seen {
    event: Option<Arrival>,
    row: Option<Arrival>,
}

/// Run the scene; `None` when the text never arrived.
async fn arrival(scenario: Scenario, to: NodeId, relay: Option<NodeId>) -> Option<Seen> {
    let config_fn = |id: NodeId| config(relay, id);
    arrival_with(scenario, to, &config_fn, WINDOW).await
}

/// [`arrival`] with the nodes' configs given and the time watched.
async fn arrival_with(
    scenario: Scenario,
    to: NodeId,
    config_fn: &dyn Fn(NodeId) -> Config,
    window: Duration,
) -> Option<Seen> {
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn,
    })
    .expect("spawn");
    let from = run.nodes[A.0 as usize].dest_hash;
    let mut event = None;
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if let (true, NodeEvent::LxmfReceived { arrival, .. }) = (node == to, ev) {
                return Some(arrival);
            }
        }
        None
    };
    if let Ok(Some(got)) = tokio::time::timeout(window, watch).await {
        event = Some(got);
    }
    let rows = run
        .open_store(to)
        .expect("the recipient is durable")
        .expect("its store opens")
        .inbox_list(10)
        .expect("inbox list");
    run.shutdown().await;
    let event = event?;
    let row = rows
        .iter()
        .find(|r| r.from_hash == from)
        .expect("the row of the text");
    Some(Seen {
        event,
        row: row.arrival,
    })
}

fn wifi() -> (LinkModel, MediumModel) {
    let medium = MediumModel {
        edge_kind: EdgeKind::Auto,
        ..MediumModel::preset_wifi_adhoc()
    };
    (LinkModel::preset_wifi_adhoc(), medium)
}

fn ble() -> (LinkModel, MediumModel) {
    let medium = MediumModel {
        edge_kind: EdgeKind::Ble,
        ..MediumModel::preset_ble()
    };
    (LinkModel::preset_ble(), medium)
}

/// AC: a text relayed once over Wi-Fi is recorded at the recipient as
/// Wi-Fi, one hop — in the live event and in the inbox row.
#[tokio::test(start_paused = true)]
async fn a_relayed_message_records_one_hop_and_wifi() {
    let (relay, to) = (NodeId(1), NodeId(2));
    let (link, medium) = wifi();
    let seen = arrival(scenario(3, to, link, medium), to, Some(relay))
        .await
        .expect("the relayed text never arrived");
    let one_hop_wifi = Some(Arrival {
        link: ArrivalLink::Wifi,
        hops: 1,
        mail_node: false,
    });
    assert_eq!(
        seen,
        Seen {
            event: one_hop_wifi,
            row: one_hop_wifi,
        }
    );
}

/// The control: a text straight over Bluetooth is Bluetooth, no hops.
#[tokio::test(start_paused = true)]
async fn a_direct_message_records_no_hops_and_bluetooth() {
    let to = NodeId(1);
    let (link, medium) = ble();
    let seen = arrival(scenario(2, to, link, medium), to, None)
        .await
        .expect("the direct text never arrived");
    let direct_ble = Some(Arrival {
        link: ArrivalLink::Ble,
        hops: 0,
        mail_node: false,
    });
    assert_eq!(
        seen,
        Seen {
            event: direct_ble,
            row: direct_ble,
        }
    );
}

/// B leaves after its start-of-session sync, so the path to C is known
/// when it returns (as `mailbox_sim`).
const MAIL_LEAVE_AT_MS: u64 = 4_000;
/// A writes while B is away; the message waits out the establish window
/// and goes to C.
const MAIL_SEND_AT_MS: u64 = 10_000;
/// B is back and collects.
const MAIL_BACK_AT_MS: u64 = 300_000;
/// Virtual time watched in all: B back, with room to collect.
const MAIL_WINDOW: Duration = Duration::from_secs(600);

/// The app's node: no name on the air, no answer on the permanent address;
/// the storage node announces itself.
fn mail_config(id: NodeId) -> Config {
    let mut c = Config::default();
    min_sim::met_by_announce(&mut c);
    c.announce.self_interval_secs = 2;
    if id == NodeId(1) {
        c.propagation.file_disk_reserve_bytes = 0;
    } else {
        c.announce.personal = false;
        c.announce.answers_permanent = false;
    }
    c
}

/// AC (maintainer 2026-12-16): a message a mail node handed over says so, instead
/// of a hop count to that node. This scene runs the Resource receive path
/// (`recv_resource`) that the live arms above do not.
#[tokio::test(start_paused = true)]
async fn a_message_from_a_mail_node_says_so() {
    let (c, b) = (NodeId(1), NodeId(2));
    let at = |at_ms, action| ScheduledEvent { at_ms, action };
    let scenario = Scenario {
        seed: 812,
        nodes: 3,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            at(MAIL_LEAVE_AT_MS, ScheduledAction::NodeOffline { id: b }),
            at(
                MAIL_SEND_AT_MS,
                ScheduledAction::Send {
                    who: A,
                    to: b,
                    payload_bytes: 64,
                },
            ),
            at(MAIL_BACK_AT_MS, ScheduledAction::NodeOnline { id: b }),
            at(NEVER_MS, ScheduledAction::NodeLock { id: b }),
        ],
        medium: None,
        propagation: Some(PropagationRoles::single(c, vec![A, b])),
        known_peers: vec![KnownPeer { who: A, peer: b }, KnownPeer { who: b, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let seen = arrival_with(scenario, b, &mail_config, MAIL_WINDOW)
        .await
        .expect("the mailed text never arrived");
    let kind = |a: Option<Arrival>| a.map(|a| (a.link, a.mail_node));
    let from_mail_node = Some((ArrivalLink::Tcp, true));
    assert_eq!(
        (kind(seen.event), kind(seen.row)),
        (from_mail_node, from_mail_node),
        "{seen:?}"
    );
}
