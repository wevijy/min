// SPDX-License-Identifier: Apache-2.0
//! TASK-598: a contact is found on the rendezvous address of the pair.
//!
//! Scene: a line, the sender at one end, the target at the other, every node
//! between a relay. Nobody announces a personal address. The two ends know
//! each other's identity beforehand, as after an exchange of contact cards,
//! and the arm decides who holds the pair's rendezvous secret.
//!
//! Without the secret the sender floods a `LinkRequest` to the target's
//! permanent address and a relay drops the `LinkProof`, never having seen the
//! key that signed it (plan §0.1 P6). With it the sender asks for a path to
//! the pair's address first; the answer carries the key of that address past
//! the relays, and the Link goes up on it.

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::SecretBytes;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::PktCtx;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const SENDER: NodeId = NodeId(0);

/// The pair's secret, the same bytes at both ends.
const SECRET: [u8; 32] = [0x5A; 32];

/// When the sender's one text goes out: the secrets are in place by then.
const SEND_AT_MS: u64 = 5_000;

/// How long a text may take: several rounds of path request, Link and
/// post-quantum upgrade over three hops.
const WINDOW: Duration = Duration::from_secs(90);

/// Which ends hold the pair's secret when the text goes out.
#[derive(Clone, Copy, PartialEq)]
enum Arm {
    /// Both ends: the pair as the exchange of cards leaves it.
    Both,
    /// Neither: the pair as it was before rendezvous addresses.
    Neither,
    /// The target deleted the sender; the sender still holds the secret.
    TargetForgotSender,
}

/// What one run saw.
#[derive(Debug)]
struct Round {
    /// The text reached the target.
    received: bool,
    announces: u64,
    path_requests: u64,
    path_responses: u64,
    link_proofs: u64,
    proofs: u64,
}

async fn round(nodes: u32, arm: Arm) -> Round {
    let target = NodeId(nodes - 1);
    let scenario = Scenario {
        seed: 7,
        nodes,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::Send {
                who: SENDER,
                to: target,
                payload_bytes: 64,
            },
        }],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: target,
            },
            KnownPeer {
                who: target,
                peer: SENDER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        if id != SENDER && id != target {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line");
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    let (sender_addr, target_addr) = (address(SENDER), address(target));
    if arm != Arm::Neither {
        for (who, peer_hash) in [(SENDER, target_addr), (target, sender_addr)] {
            run.nodes[who.0 as usize]
                .cmd_tx
                .send(NodeCommand::SetRendezvousSecret {
                    peer_hash,
                    secret: SecretBytes::from(SECRET),
                })
                .await
                .expect("SetRendezvousSecret accepted");
        }
    }
    if arm == Arm::TargetForgotSender {
        run.nodes[target.0 as usize]
            .cmd_tx
            .send(NodeCommand::ForgetContact {
                peer_hash: sender_addr,
            })
            .await
            .expect("ForgetContact accepted");
    }

    let mut received = false;
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if node == target && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                received = true;
                break;
            }
        }
    };
    let _ = tokio::time::timeout(WINDOW, watch).await;
    let report = run.net.report();
    run.shutdown().await;
    let sent = |ctx: PktCtx| report.tx_by_ctx.get(&ctx).copied().unwrap_or(0);
    Round {
        received,
        announces: sent(PktCtx::Announce),
        path_requests: sent(PktCtx::PathRequest),
        path_responses: sent(PktCtx::PathResponse),
        link_proofs: sent(PktCtx::LinkProof),
        proofs: sent(PktCtx::ProofPacket) + sent(PktCtx::ProofLxmf),
    }
}

/// TASK-598 AC#1. Two neighbours that know each other, no personal announce:
/// with the pair's secret the text arrives by a path request to the pair's
/// address. The same pair without the secret asks for no path at all — so
/// the request seen here is the rendezvous one.
#[tokio::test(start_paused = true)]
async fn delivery_via_rendezvous_address() {
    let with = round(2, Arm::Both).await;
    assert!(with.received, "the text arrives: {with:?}");
    assert_eq!(
        with.announces, 0,
        "an unasked announce on the air: {with:?}"
    );
    assert!(with.path_requests > 0, "nobody asked for a path: {with:?}");
    assert!(with.path_responses > 0, "nobody answered: {with:?}");

    let without = round(2, Arm::Neither).await;
    assert!(without.received, "neighbours need no path: {without:?}");
    assert_eq!(
        without.path_requests, 0,
        "a known neighbour is not asked for by its permanent address: {without:?}"
    );
}

/// TASK-598 AC#2. A known contact behind two relays that never heard its
/// announce: with the pair's secret the text arrives. The arm without the
/// secret is the defect this cures — the relays drop the `LinkProof`.
#[tokio::test(start_paused = true)]
async fn known_contact_behind_relays_without_announce() {
    let with = round(4, Arm::Both).await;
    assert!(with.received, "the text crosses two relays: {with:?}");
    assert_eq!(
        with.announces, 0,
        "an unasked announce on the air: {with:?}"
    );

    let without = round(4, Arm::Neither).await;
    assert!(
        !without.received,
        "the scene no longer shows the defect it is here for: {without:?}"
    );
    assert_eq!(without.path_requests, 0, "{without:?}");
}

/// TASK-598 AC#3. The target deleted the sender. The sender still holds the
/// secret and asks; nothing answers — no path, no `LinkProof`, no proof of
/// delivery — though the two are direct neighbours.
#[tokio::test(start_paused = true)]
async fn blocked_peer_gets_no_path_and_no_proof() {
    let blocked = round(2, Arm::TargetForgotSender).await;
    assert!(blocked.path_requests > 0, "the sender asked: {blocked:?}");
    assert_eq!(blocked.path_responses, 0, "{blocked:?}");
    assert_eq!(blocked.link_proofs, 0, "{blocked:?}");
    assert_eq!(blocked.proofs, 0, "{blocked:?}");
    assert!(!blocked.received, "{blocked:?}");
}
