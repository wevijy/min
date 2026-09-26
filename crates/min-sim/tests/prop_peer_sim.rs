// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-INSTRUMENT`: structural gates of the layer-3 scenes
//! (`plans/prop-peer-sync.md` §3.3, §3.4, §6.0).
//!
//! The scenes measure one thing: whether an envelope crosses from node A to
//! node B by the peer hop. That reading is only honest while two properties
//! hold, and these tests hold them:
//!
//! - **no bypass.** Sender S and recipient R never hear each other's announce,
//!   and without peering the envelope stops at A (`peering = "off"` delivers
//!   nothing while A did store the upload). This counterfactual stays true
//!   after layer 3, so it is a permanent gate, not a baseline.
//! - **the peers can find each other.** A path to a peer comes only from its
//!   card (decision F1(b)), so A must hear B's propagation announce — directly
//!   in `prop_peer_sync.toml`, through the relay T in
//!   `prop_peer_sync_transit.toml`. The transit claim has a live control: with
//!   T's relay role removed, the card no longer arrives.
//!
//! The baseline before layer 3 (0 deliveries in every arm) is a campaign, not
//! a test: `docs/prereg_prop_peer_sync_baseline_2026-09-19.txt`.

use std::collections::HashMap;
use std::time::Duration;

use min_node::NodeEvent;
use min_sim::{
    load_scenario_value, run_once, set_toml_path, LoadedScenario, NodeId, RunOnceArgs, TraceLevel,
};

const SYNC: &str = include_str!("../scenarios/prop_peer_sync.toml");
const TRANSIT: &str = include_str!("../scenarios/prop_peer_sync_transit.toml");
const ECHO: &str = include_str!("../scenarios/prop_peer_echo.toml");
const MESH_K3: &str = include_str!("../scenarios/prop_peer_mesh_k3.toml");

/// Observation window for announce reachability. Nodes announce every 2 s,
/// so each audible destination is heard many times over.
const LISTEN_MS: u64 = 60_000;

/// An audible destination must be heard at least this often in the window —
/// the proof that the listening node's receive path ran, which gives its
/// zeros their meaning.
const HEARD_AT_LEAST: usize = 5;

/// Roles of one scene: sender, its node, the peer node, recipient.
#[derive(Clone, Copy)]
struct Cast {
    sender: u32,
    node_a: u32,
    node_b: u32,
    recipient: u32,
}

const SYNC_CAST: Cast = Cast {
    sender: 0,
    node_a: 1,
    node_b: 2,
    recipient: 3,
};

const TRANSIT_CAST: Cast = Cast {
    sender: 0,
    node_a: 1,
    node_b: 3,
    recipient: 4,
};

const ECHO_CAST: Cast = Cast {
    sender: 0,
    node_a: 1,
    node_b: 2,
    recipient: 4,
};

/// Load a scene with scalar `--set` levers applied exactly as `run_campaign`
/// applies them.
fn load(scene: &str, levers: &[(&str, &str)]) -> LoadedScenario {
    let mut value: toml::Value = toml::from_str(scene).expect("scene TOML parses");
    for (path, raw) in levers {
        set_toml_path(&mut value, path, raw).expect("lever applies");
    }
    load_scenario_value(value).expect("scene loads")
}

fn paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
}

/// Who heard whose announce during the window.
#[derive(Debug)]
struct Heard {
    /// (receiver, announced destination) → accepted announces.
    counts: HashMap<(u32, Vec<u8>), usize>,
    /// Delivery destination of each node, indexed by node id.
    delivery: Vec<Vec<u8>>,
    /// Propagation destination of each node, `None` for non-nodes.
    propagation: Vec<Option<Vec<u8>>>,
}

impl Heard {
    fn count(&self, receiver: u32, destination: &[u8]) -> usize {
        self.counts
            .get(&(receiver, destination.to_vec()))
            .copied()
            .unwrap_or(0)
    }

    /// How often `receiver` heard the delivery announce of `speaker`.
    fn delivery(&self, receiver: u32, speaker: u32) -> usize {
        self.count(receiver, &self.delivery[speaker as usize])
    }

    /// How often `receiver` heard the propagation card of `node`.
    fn card(&self, receiver: u32, node: u32) -> usize {
        let dest = self.propagation[node as usize]
            .as_ref()
            .unwrap_or_else(|| panic!("node {node} has no propagation role in this scene"));
        self.count(receiver, dest)
    }
}

/// Spawn the scene without driving its workload and tally accepted
/// announces for `LISTEN_MS` of virtual time.
fn listen(loaded: &LoadedScenario) -> Heard {
    let config_fn = |id: NodeId| min_sim::runner::node_config(loaded, id);
    paused_runtime().block_on(async {
        let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("scene spawns");
        let mut delivery = vec![Vec::new(); run.nodes.len()];
        let mut propagation = vec![None; run.nodes.len()];
        for handle in &run.nodes {
            delivery[handle.id.0 as usize] = handle.dest_hash.to_vec();
            propagation[handle.id.0 as usize] = handle.propagation_dest_hash.map(|d| d.to_vec());
        }
        let mut counts = HashMap::new();
        let window = tokio::time::sleep(Duration::from_millis(LISTEN_MS));
        tokio::pin!(window);
        loop {
            tokio::select! {
                _ = &mut window => break,
                ev = run.next_event() => {
                    let Some((node, _t, event)) = ev else { break };
                    if let NodeEvent::AnnounceReceived { destination_hash, .. } = event {
                        *counts.entry((node.0, destination_hash.to_vec())).or_insert(0) += 1;
                    }
                }
            }
        }
        run.shutdown().await;
        Heard {
            counts,
            delivery,
            propagation,
        }
    })
}

/// The two structural claims every peer-sync scene makes.
fn assert_peers_meet_and_endpoints_stay_apart(scene: &str, cast: Cast) {
    let Cast {
        sender,
        node_a,
        node_b,
        recipient,
    } = cast;
    let heard = listen(&load(scene, &[]));

    // Execution proof: each endpoint hears its own node, so its zeros below
    // come from a receive path that ran.
    assert!(
        heard.delivery(sender, node_a) >= HEARD_AT_LEAST
            && heard.delivery(recipient, node_b) >= HEARD_AT_LEAST,
        "the endpoints must hear their own nodes for the zeros to mean anything: {heard:?}"
    );
    assert_eq!(
        (
            heard.delivery(sender, recipient),
            heard.delivery(recipient, sender)
        ),
        (0, 0),
        "S and R heard each other: the scene has a transport path S↔R, and a \
         delivery would not prove the peer hop"
    );
    assert!(
        heard.card(node_a, node_b) >= HEARD_AT_LEAST,
        "A never heard B's card ({}×): with no path request to a peer (F1(b)) \
         A has no way to reach B",
        heard.card(node_a, node_b)
    );
    assert!(
        heard.card(node_b, node_a) >= HEARD_AT_LEAST,
        "B never heard A's card ({}×): the mutual arm would be one-sided",
        heard.card(node_b, node_a)
    );
}

#[test]
fn adjacent_peers_meet_and_endpoints_stay_apart() {
    assert_peers_meet_and_endpoints_stay_apart(SYNC, SYNC_CAST);
}

#[test]
fn transit_peers_meet_through_the_relay_and_endpoints_stay_apart() {
    assert_peers_meet_and_endpoints_stay_apart(TRANSIT, TRANSIT_CAST);
}

/// Live control of the transit arm: the card crosses T only because T
/// relays. Without the relay role A still hears T itself (the receive path
/// ran) but never B's card, so the arm does exercise a relayed peer.
#[test]
fn transit_card_needs_the_relay() {
    let Cast { node_a, node_b, .. } = TRANSIT_CAST;
    let transit_node = 2;
    let mut loaded = load(TRANSIT, &[]);
    assert_eq!(
        loaded.relays,
        vec![transit_node],
        "scene relays through T only"
    );
    loaded.relays.clear();
    let heard = listen(&loaded);
    assert!(
        heard.delivery(node_a, transit_node) >= HEARD_AT_LEAST,
        "A must hear its neighbour T for the zero to mean anything: {heard:?}"
    );
    assert_eq!(
        heard.card(node_a, node_b),
        0,
        "B's card reached A without T relaying it: the transit arm is not transit"
    );
}

/// Counters of one node, or of the whole scene when summed.
fn per_node(
    out: &min_sim::runner::RunOnce,
    f: impl Fn(&min_node::MetricsSnapshot) -> u64,
) -> Vec<u64> {
    out.summary.node_metrics.iter().map(f).collect()
}

fn run(loaded: &LoadedScenario, trace: TraceLevel) -> min_sim::runner::RunOnce {
    paused_runtime()
        .block_on(run_once(RunOnceArgs { loaded, trace }))
        .expect("run")
}

/// `PROP-PEER-SYNC-DRIVER`: the positive reading of the acceptance scene. The
/// envelope crosses A→B over the peer hop and reaches R, and the counters say
/// which step did it — one round, one body, one `Accepted`.
///
/// The counterfactual of this arm is the permanent `peering = "off"` gate
/// below: same scene, no peers, nothing delivered.
#[test]
fn the_peer_hop_carries_the_envelope_to_the_other_nodes_client() {
    let loaded = load(SYNC, &[]);
    let out = run(&loaded, TraceLevel::Off);
    let e2e = out.summary.e2e.as_ref().expect("workload set ⇒ e2e report");
    let stored = per_node(&out, |m| m.prop_ingest_stored);
    let sent = per_node(&out, |m| m.prop_peer_bodies_sent);
    let accepted = per_node(&out, |m| m.prop_peer_bodies_accepted);
    let no_path = per_node(&out, |m| m.prop_peer_no_path);

    assert_eq!(
        (e2e.sent, e2e.delivered),
        (1, 1),
        "the one envelope reached R across the peer hop: stored {stored:?}"
    );
    assert_eq!(
        stored[SYNC_CAST.node_a as usize], 1,
        "A stored the upload from S: {stored:?}"
    );
    assert_eq!(
        stored[SYNC_CAST.node_b as usize], 1,
        "B stored the body A pushed — the peer hop itself: {stored:?}"
    );
    assert_eq!(
        (
            sent[SYNC_CAST.node_a as usize],
            accepted[SYNC_CAST.node_a as usize]
        ),
        (1, 1),
        "execution proof: A sent exactly one body and read exactly one \
         verdict for it: sent {sent:?}, accepted {accepted:?}"
    );
    assert_eq!(
        no_path.iter().sum::<u64>(),
        0,
        "the cards of adjacent peers arrive, so no round stopped for want of \
         a route: {no_path:?}"
    );
    // The peer hop is one-way in this scene: B begins no round and sends
    // nothing back, so the delivery above cost exactly one Link.
    //
    // This is **not** a reading of decision F4(б), although it was written as
    // one. The counterfactual that makes `PeerOrigins::is_from` answer `false`
    // leaves this arm green and reddens five arms in `peer_sync::tests`
    // (`target/gate-logs/cf-cf3-origins-off.log`): with `started = 0` B never
    // had a page after its cursor at all, so its copy had left the queue (R is
    // B's client) before B's next tick. The F4 skip is measured at unit level;
    // what this line measures is the absence of a second Link.
    let started = per_node(&out, |m| m.prop_peer_sync_started);
    assert_eq!(
        (
            sent[SYNC_CAST.node_b as usize],
            started[SYNC_CAST.node_b as usize]
        ),
        (0, 0),
        "B paid a round back over the peer hop: sent {sent:?}, rounds \
         {started:?}"
    );
}

/// `plans/prop-peer-sync.md` §3.4, read through the offer it was written for
/// (`PROP-OFFER-WIRE`): the echo C→B, which appears when the edge comes up at
/// 200 s, must be **answered** by B and must not come back into its queue.
///
/// Before the offer the echo arrived as a body and `prop_ingest_duplicate`
/// proved the path ran. Now B answers the offer with an empty mask and no body
/// moves, so the execution proof is `prop_peer_offer_empty`: without it a
/// scene where C never reached B would read exactly the same.
#[test]
fn an_echo_offered_after_the_edge_comes_up_does_not_re_enter_the_queue() {
    let loaded = load(ECHO, &[]);
    let out = run(&loaded, TraceLevel::Off);
    let e2e = out.summary.e2e.as_ref().expect("workload set ⇒ e2e report");
    let stored = per_node(&out, |m| m.prop_ingest_stored);
    let duplicate = per_node(&out, |m| m.prop_ingest_duplicate);
    let empty = per_node(&out, |m| m.prop_peer_offer_empty);

    assert_eq!(e2e.delivered, 1, "R got the envelope once: {stored:?}");
    assert_eq!(
        stored.iter().sum::<u64>(),
        3,
        "three stores and no more — A from S, B and C from A. A fourth is the \
         echo landing back in a queue: {stored:?}"
    );
    assert!(
        empty.iter().sum::<u64>() >= 1,
        "execution proof: the echo was offered to a node that already knew the \
         envelope and came back as an empty mask. Zero here means the edge at \
         200 s carried nothing, and the line above proves nothing: {empty:?}"
    );
    assert_eq!(
        duplicate.iter().sum::<u64>(),
        0,
        "the offer stops the echo before its body moves; a duplicate ingest \
         means a body went to a node that had the envelope: {duplicate:?}"
    );
}

/// **Decision F1(б):** the route to a peer comes from its card or not at all.
/// With T no longer relaying, B's card never reaches A — and A, which has mail
/// for B, must count the peer as unreachable instead of asking the network
/// where it is.
///
/// The live control is the same scene with peering off: A's own path requests
/// are counted in both arms, and the arm that has a peer must not send one
/// more than the arm that has none.
#[test]
fn a_peer_without_a_card_is_counted_and_never_searched_for() {
    let node_a = TRANSIT_CAST.node_a;
    let mut silent = load(TRANSIT, &[]);
    silent.relays.clear();
    let out = run(&silent, TraceLevel::Packets);

    let no_path = per_node(&out, |m| m.prop_peer_no_path);
    let sent = per_node(&out, |m| m.prop_peer_bodies_sent);
    let started = per_node(&out, |m| m.prop_peer_sync_started);
    assert!(
        started[node_a as usize] >= 1 && no_path[node_a as usize] >= 1,
        "execution proof: A had mail for its peer and reached the decision — \
         started {started:?}, no_path {no_path:?}"
    );
    assert_eq!(
        sent[node_a as usize], 0,
        "with no card there is no session, so no body can have gone: {sent:?}"
    );
    // The two write-offs are counted apart on purpose: a peer nobody has a key
    // for costs no packet (`NoPath`), a Link that stood up and fell does
    // (`LinkFailed`). Read together they would hide which of the two happened.
    let link_failed = per_node(&out, |m| m.prop_peer_link_failed);
    assert_eq!(
        link_failed[node_a as usize], 0,
        "the round was written off as a failed Link, not as a peer without a \
         route: {link_failed:?}"
    );

    let mut without_peers = load(TRANSIT, &[("propagation.peering", "off")]);
    without_peers.relays.clear();
    let control = run(&without_peers, TraceLevel::Packets);
    assert_eq!(
        path_requests_from(&control, node_a),
        0,
        "control: with no peers at all A asks for no route in this scene, so \
         the count below is about the peer and nothing else"
    );
    assert_eq!(
        path_requests_from(&out, node_a),
        0,
        "A broadcast a path request while looking for its peer: F1(б) says the \
         route comes from the card, and a request tells every neighbour which \
         propagation node this one is peered with (risk R1)"
    );
}

/// How many `PathRequest` packets `node` put on the air in this run.
fn path_requests_from(out: &min_sim::runner::RunOnce, node: u32) -> usize {
    out.trace
        .iter()
        .filter(|r| {
            matches!(
                r.event,
                min_sim::trace::TraceEvent::Pkt {
                    from,
                    class: min_sim::trace::PktClass::PathRequest,
                    ..
                } if from == node
            )
        })
        .count()
}

/// The permanent counterfactual of all three scenes: with `peering = "off"`
/// the envelope reaches A and stops there. `sent = 1` and A's
/// `prop_ingest_stored = 1` prove the send and the upload ran, so the zero
/// delivery is the absence of the peer hop and not of the whole chain.
#[test]
fn without_peering_the_envelope_stops_at_the_first_node() {
    for (name, scene, cast) in [
        ("prop_peer_sync", SYNC, SYNC_CAST),
        ("prop_peer_sync_transit", TRANSIT, TRANSIT_CAST),
        ("prop_peer_echo", ECHO, ECHO_CAST),
    ] {
        let loaded = load(scene, &[("propagation.peering", "off")]);
        let roles = loaded
            .scenario
            .propagation
            .as_ref()
            .expect("scene has nodes");
        assert!(
            roles.nodes.iter().all(|role| role.peers.is_empty()),
            "{name}: the lever left peers in place"
        );
        let out = paused_runtime()
            .block_on(run_once(RunOnceArgs {
                loaded: &loaded,
                trace: TraceLevel::Off,
            }))
            .expect("run");
        let e2e = out.summary.e2e.expect("workload set ⇒ e2e report");
        let stored: Vec<u64> = out
            .summary
            .node_metrics
            .iter()
            .map(|m| m.prop_ingest_stored)
            .collect();
        assert_eq!(e2e.sent, 1, "{name}: the scene sends exactly once");
        assert_eq!(
            stored[cast.node_a as usize], 1,
            "{name}: the upload to A did not happen, so the zero below would \
             not be about the peer hop: stored per node {stored:?}"
        );
        assert_eq!(
            stored.iter().sum::<u64>(),
            1,
            "{name}: without peering only A may store the envelope: {stored:?}"
        );
        assert_eq!(
            e2e.delivered, 0,
            "{name}: delivered without peering — the scene has a bypass around \
             the peer hop, and its deliveries would not measure layer 3"
        );
    }
}

/// Number of propagation nodes in `prop_peer_mesh_k3.toml`.
const MESH_K: u64 = 3;

/// Envelopes this test drives through the mesh. The scene itself schedules
/// sixteen — one round's page — because the campaign of §3.5 measures the
/// fan-out at the page's own size. A gate wants the same shape at a price it
/// can pay every commit, and every count below is proportional to this number,
/// so two carry the claim as well as sixteen.
const MESH_ENVELOPES: u64 = 2;

/// `plans/prop-peer-sync.md` §3.5 and **decision F4(б)**, read behaviourally.
///
/// Without an offer phase a node pushed every row after a peer's cursor to
/// that peer, whatever the peer already held: `k-1` bodies out of the node the
/// envelope entered and `k-2` out of each of those, so `(k-1)^2` per envelope
/// with F4 and `k(k-1)` without. With `PROP-OFFER-WIRE` the peer answers the
/// offer first, so only the first copy of each envelope moves as a body:
/// `k-1` per envelope. The `(k-1)(k-2)` pushes that used to land as
/// duplicates are now offered and declined — `offer_ids - offer_wanted`.
///
/// This is the arm task-109 did not have. There the F4 counterfactual
/// (`PeerOrigins::is_from` always `false`) left every simulator scene green,
/// because in `prop_peer_sync.toml` node B never had a page after its cursor
/// at all. Here every node has one; F4 is now read in the offers, where a node
/// that skips the origin offers `(k-1)(k-2)` ids it cannot place, and one that
/// does not offers `k-1` more per envelope.
///
/// The execution proof is `prop_ingest_stored`: `k` stores per envelope means
/// every node ended up holding it, so the body count is a completed cascade
/// and not a window that ran out.
#[test]
fn a_mesh_pushes_each_row_to_every_peer_except_the_one_it_came_from() {
    let mut loaded = load(MESH_K3, &[]);
    loaded.scenario.schedule.truncate(MESH_ENVELOPES as usize);
    let out = run(&loaded, TraceLevel::Off);

    let stored: Vec<u64> = per_node(&out, |m| m.prop_ingest_stored);
    let sent: u64 = per_node(&out, |m| m.prop_peer_bodies_sent).iter().sum();
    let duplicate: u64 = per_node(&out, |m| m.prop_ingest_duplicate).iter().sum();
    let offered: u64 = per_node(&out, |m| m.prop_peer_offer_ids).iter().sum();
    let wanted: u64 = per_node(&out, |m| m.prop_peer_offer_wanted).iter().sum();

    assert_eq!(
        stored.iter().sum::<u64>(),
        MESH_ENVELOPES * MESH_K,
        "execution proof: every node must end up holding every envelope, or \
         the body count below is a cascade cut short by the window: {stored:?}"
    );
    assert_eq!(
        sent,
        MESH_ENVELOPES * (MESH_K - 1),
        "bodies on the peer fabric: one per node that lacked the envelope. \
         {} is the pre-offer push, where every peer got every row",
        MESH_ENVELOPES * (MESH_K - 1) * (MESH_K - 1)
    );
    assert_eq!(
        duplicate, 0,
        "a body arrived where the envelope already was — the offer let \
         through what it exists to stop (`PROP-OFFER-WIRE`, §3.5)"
    );
    assert_eq!(
        (offered - wanted, offered),
        (
            MESH_ENVELOPES * (MESH_K - 1) * (MESH_K - 2),
            MESH_ENVELOPES * (MESH_K - 1) * (MESH_K - 1)
        ),
        "(declined, offered) ids: the declined ones are the bodies the offer \
         saved; {} offered would mean F4 stopped skipping the origin",
        MESH_ENVELOPES * MESH_K * (MESH_K - 1)
    );
}
