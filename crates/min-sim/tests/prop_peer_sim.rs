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
