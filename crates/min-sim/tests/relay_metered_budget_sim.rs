// SPDX-License-Identifier: Apache-2.0
//! TASK-666: over mobile data a phone relays other people's traffic onto
//! TCP within a daily budget, not without limit and not never.
//!
//! The scene is a line A — R — C: A's edge to R is BLE, R's edge to C is
//! TCP. R is a phone (`Platform::HasBattery`) on metered data with relay
//! on; A and C are ends with no relay. A sends C one message after another,
//! each waiting to arrive; after each R is pushed its power state again and
//! answers with what it relayed over the metered network today
//! (`NodeEvent::RelayMeteredToday`).
//!
//! Registered before the run:
//! - A's messages cross R while R's count is under the budget (the live
//!   control), and stop once it is reached; the count at the stop is at
//!   least the budget and over it by no more than one frame.
//! - R's own message to C still goes after the stop, and does not move the
//!   count.
//! - A push of the next local day starts the count again, and A's message
//!   crosses R again.

#![allow(clippy::print_stdout)]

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

/// R's daily budget for other people's bytes over the metered network. The
/// first message raises A's Link to C across R, and its post-quantum
/// handshake alone is several KB (measured 8.6 KB spent before it was done
/// under an 8 KiB budget); the budget leaves room for it and a run of
/// messages after.
const BUDGET: u64 = 64 * 1024;

/// The local day of the measured part of the run. The warm-up runs on the
/// day before it, under an unlimited budget, so the announces that make the
/// line known do not eat the measured day.
const DAY: u32 = 20_429;

/// How long one message may take to cross R.
const MESSAGE_WINDOW: Duration = Duration::from_secs(30);

/// More messages than the budget can carry: the stop must come before.
const MAX_MESSAGES: usize = 200;

/// One relayed frame at most: R has one TCP neighbour, so one frame is the
/// most a single relay decision can add past the budget.
const ONE_FRAME: u64 = min_packet::mtu::MTU as u64;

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
        // Pushes come after every message; staleness is not under test.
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

/// Push R's power state for `local_day` under `budget` and return what R
/// says it relayed over the metered network that day.
async fn push(r: &mut Node, local_day: u32, budget: u64) -> u64 {
    r.cmd_tx
        .send(NodeCommand::SetPowerState {
            reading: BatteryReading {
                charging: false,
                battery_percent: 80,
                metered: true,
                local_day,
                relayed_metered_today: 0,
            },
            prefs: RelayPrefs {
                only_when_charging: false,
                min_battery_percent: 20,
                metered_budget_bytes: budget,
            },
        })
        .await
        .expect("power push");
    let answer = async {
        loop {
            match r.ev_rx.recv().await {
                Some(NodeEvent::RelayMeteredToday {
                    local_day: d,
                    bytes,
                }) => {
                    assert_eq!(d, local_day, "the answer names the pushed day");
                    break bytes;
                }
                Some(_) => {}
                None => panic!("R's events closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("R answers the push")
}

/// `who` sends `to` one message; whether `to` received it in the window.
async fn crosses(nodes: &mut [Node], who: NodeId, to: NodeId, id: String) -> bool {
    let to_hash = nodes[to.0 as usize].dest_hash;
    nodes[who.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf(&id, to_hash, id.clone().into_bytes()))
        .await
        .expect("send");
    let deadline = tokio::time::sleep(MESSAGE_WINDOW);
    tokio::pin!(deadline);
    let rx = &mut nodes[to.0 as usize].ev_rx;
    loop {
        tokio::select! {
            _ = &mut deadline => return false,
            ev = rx.recv() => match ev {
                Some(NodeEvent::LxmfReceived { content, .. }) if content == id.as_bytes() => {
                    return true
                }
                Some(_) => {}
                None => return false,
            },
        }
    }
}

/// What the run saw, for the report and the assertions.
#[derive(Debug, Default)]
struct Run {
    /// R's count after each of A's messages, and whether it crossed.
    messages: Vec<(bool, u64)>,
    /// R's own message after the stop crossed; R's count before and after.
    own: Option<(bool, u64, u64)>,
    /// A's message on the next day crossed; R's count after it.
    next_day: Option<(bool, u64)>,
}

async fn run() -> Run {
    let net = SimNet::new(666);
    let ifaces: Vec<_> = (0..3).map(|_| net.add_node().1).collect();
    net.connect_via(A, R, link(), InterfaceKind::Ble);
    net.connect_via(R, C, link(), InterfaceKind::Tcp);
    let mut nodes: Vec<Node> = ifaces
        .into_iter()
        .zip([("a", false), ("r", true), ("c", false)])
        .map(|(iface, (name, relay))| spawn_node(name, iface, relay))
        .collect();
    let mut out = Run::default();
    // Warm-up on the day before, unlimited: announces cross R both ways.
    push(&mut nodes[R.0 as usize], DAY - 1, u64::MAX).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    let start = push(&mut nodes[R.0 as usize], DAY, BUDGET).await;
    assert_eq!(start, 0, "a new day starts from nothing");
    for i in 0..MAX_MESSAGES {
        let got = crosses(&mut nodes, A, C, format!("a{i}")).await;
        let spent = push(&mut nodes[R.0 as usize], DAY, BUDGET).await;
        out.messages.push((got, spent));
        if !got {
            break;
        }
    }
    if out.messages.last().is_some_and(|(got, _)| !got) {
        let before = push(&mut nodes[R.0 as usize], DAY, BUDGET).await;
        let got = crosses(&mut nodes, R, C, "r-own".to_string()).await;
        let after = push(&mut nodes[R.0 as usize], DAY, BUDGET).await;
        out.own = Some((got, before, after));
        let _ = push(&mut nodes[R.0 as usize], DAY + 1, BUDGET).await;
        let got = crosses(&mut nodes, A, C, "a-next-day".to_string()).await;
        let spent = push(&mut nodes[R.0 as usize], DAY + 1, BUDGET).await;
        out.next_day = Some((got, spent));
    }
    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
    out
}

fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

/// TASK-666 AC#2.
#[test]
fn relay_stops_over_metered_after_the_daily_budget() {
    let run = paused().block_on(run());
    let crossed = run.messages.iter().filter(|(got, _)| *got).count();
    println!(
        "budget {BUDGET} B: {} messages sent, {crossed} crossed; R's count after each: {:?}",
        run.messages.len(),
        run.messages.iter().map(|(_, b)| *b).collect::<Vec<_>>()
    );
    println!("own message after the stop: {:?}", run.own);
    println!("next day: {:?}", run.next_day);
    assert!(
        crossed > 0,
        "no message of A crossed R under the budget: the scene measured nothing"
    );
    let Some(&(false, at_stop)) = run.messages.last() else {
        panic!(
            "all {} messages crossed R: relay did not stop after the budget \
             (R's last count {:?})",
            run.messages.len(),
            run.messages.last().map(|(_, b)| b)
        );
    };
    assert!(
        (BUDGET..=BUDGET + ONE_FRAME).contains(&at_stop),
        "relay stopped at {at_stop} B, budget {BUDGET} B, one frame {ONE_FRAME} B"
    );
    let (own_crossed, before, after) = run.own.expect("the own message was sent");
    assert!(own_crossed, "R's own message did not go after the stop");
    assert_eq!(before, after, "R's own message moved the count");
    let (next_crossed, next_spent) = run.next_day.expect("the next day was pushed");
    assert!(
        next_crossed,
        "A's message did not cross R on the next day: the count did not start again"
    );
    assert!(next_spent > 0, "the next day's relay was not counted");
}
