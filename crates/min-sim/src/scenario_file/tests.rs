// SPDX-License-Identifier: Apache-2.0
use super::*;

const LINE3: &str = r#"
schema_version = 1
name = "line3"
seed = 11
nodes = 3
duration_ms = 20000

[topology]
kind = "line"

[link]
preset = "tcp_lan"
latency_ms = 10

[workload]
kind = "uniform"
warmup_ms = 15000
period_ms = 2000
payload_bytes = 64
pairs = "fixed"
fixed = [[0, 2]]

[node_config]
relay = [1]
self_announce_interval_secs = 1
"#;

#[test]
fn line3_roundtrip() {
    let loaded = load_scenario_str(LINE3).unwrap();
    assert_eq!(loaded.name, "line3");
    assert_eq!(loaded.relays, vec![1]);
    assert_eq!(loaded.announce_interval_secs, Some(1));
    assert!(matches!(loaded.scenario.topology, Topology::Line));
    assert_eq!(loaded.scenario.default_link.latency_ms, 10);
    assert!(matches!(
        loaded.scenario.workload,
        Workload::Uniform {
            period_ms: 2000,
            ..
        }
    ));
}

#[test]
fn unknown_field_is_rejected() {
    let bad = LINE3.replace("[node_config]", "[node_config]\ntypo_field = 1");
    assert!(matches!(
        load_scenario_str(&bad),
        Err(ScenarioFileError::Toml(_))
    ));
}

#[test]
fn wrong_schema_version_rejected() {
    let bad = LINE3.replace("schema_version = 1", "schema_version = 99");
    assert!(matches!(
        load_scenario_str(&bad),
        Err(ScenarioFileError::UnsupportedVersion { found: 99 })
    ));
}

#[test]
fn positions_kind_builds_graph_and_overrides() {
    let toml_str = r#"
schema_version = 1
name = "geo"
seed = 1
nodes = 3
duration_ms = 10000

[topology]
kind = "positions"

[radio]
max_range_m = 100.0
positions = [[0.0, 0.0], [60.0, 0.0], [120.0, 0.0]]

[radio.link]
preset = "wifi_adhoc"
"#;
    let loaded = load_scenario_str(toml_str).unwrap();
    // AC (120 m) outside radius 100 — only the chain 0-1, 1-2.
    let Topology::Graph { edges } = &loaded.scenario.topology else {
        panic!("positions → Graph");
    };
    assert_eq!(edges.len(), 2);
    assert_eq!(loaded.scenario.link_overrides.len(), 2);
    assert_eq!(loaded.positions.as_ref().unwrap().len(), 3);
}

/// S2: without `rate` — the former treatment (period per network), with `per_node` —
/// period per participant. The default must stay the same: otherwise all
/// scenes of the repo would silently change the load.
#[test]
fn workload_rate_defaults_to_per_network() {
    let loaded = load_scenario_str(LINE3).unwrap();
    assert!(matches!(
        loaded.scenario.workload,
        Workload::Uniform {
            rate: RateScaling::PerNetwork,
            ..
        }
    ));
    let per_node = LINE3.replace(
        "pairs = \"fixed\"",
        "rate = \"per_node\"\npairs = \"fixed\"",
    );
    let loaded = load_scenario_str(&per_node).unwrap();
    assert!(matches!(
        loaded.scenario.workload,
        Workload::Uniform {
            rate: RateScaling::PerNode,
            ..
        }
    ));
}

#[test]
fn unknown_workload_rate_is_rejected() {
    let bad = LINE3.replace(
        "pairs = \"fixed\"",
        "rate = \"per_hour\"\npairs = \"fixed\"",
    );
    assert!(matches!(
        load_scenario_str(&bad),
        Err(ScenarioFileError::UnknownKind(_))
    ));
}

const GEO_BASE: &str = r#"
schema_version = 1
name = "geo"
seed = 4
nodes = 30
duration_ms = 10000

[topology]
kind = "positions"

[radio]
max_range_m = 30.0

[radio.link]
preset = "ble"
"#;

/// S3: the layout is generated from a density, not laid out by hand.
#[test]
fn layout_generator_builds_positions() {
    let toml_str = GEO_BASE.replace(
        "max_range_m = 30.0",
        "max_range_m = 30.0\nlayout = \"uniform_disc\"\nradius_m = 60.0",
    );
    let loaded = load_scenario_str(&toml_str).unwrap();
    assert_eq!(loaded.positions.as_ref().unwrap().len(), 30);
    // A radius twice the range ⇒ the crowd is sparse: some pairs are out of
    // audibility, there is no full graph.
    let Topology::Graph { edges } = &loaded.scenario.topology else {
        panic!("positions → Graph");
    };
    assert!(edges.len() < 30 * 29 / 2, "edges {}", edges.len());
    assert!(!edges.is_empty(), "the crowd must not shatter into dust");
}

#[test]
fn layout_and_positions_are_mutually_exclusive() {
    let both = GEO_BASE.replace(
        "max_range_m = 30.0",
        "max_range_m = 30.0\nlayout = \"grid\"\nspacing_m = 5.0\npositions = [[0.0, 0.0]]",
    );
    assert!(matches!(
        load_scenario_str(&both),
        Err(ScenarioFileError::Invalid(_))
    ));
    // Neither of the two — also an error, not an empty scene.
    assert!(matches!(
        load_scenario_str(GEO_BASE),
        Err(ScenarioFileError::Invalid(_))
    ));
}

#[test]
fn layout_requires_its_own_parameter() {
    let no_radius = GEO_BASE.replace(
        "max_range_m = 30.0",
        "max_range_m = 30.0\nlayout = \"uniform_disc\"",
    );
    assert!(matches!(
        load_scenario_str(&no_radius),
        Err(ScenarioFileError::Invalid(_))
    ));
    let bad_kind = GEO_BASE.replace(
        "max_range_m = 30.0",
        "max_range_m = 30.0\nlayout = \"spiral\"\nradius_m = 10.0",
    );
    assert!(matches!(
        load_scenario_str(&bad_kind),
        Err(ScenarioFileError::UnknownKind(_))
    ));
}

/// `NAN-IN-GEO-KEEPS-THE-EDGE`: `nan`/`inf` in the scenario are rejected by a
/// DOOR, not surfaced as a panic of the draw.
///
/// Why this is a problem at all, and not "nobody would write it like that": TOML 1.0
/// knows the literal `nan`, `serde` accepts it, `NaN` fails **both**
/// branches of the range cut-off (`d > max_range_m` and `max_range_m <= 0.0`)
/// and therefore KEEPS the edge, and `NaN.clamp(0.0, 1.0)` returns `NaN`
/// (measured 2026-09-01, `rand` 0.8: `gen_bool(NaN)` panics
/// `InvalidProbability`). Before the fix the scene loaded without a word,
/// and the refusal arrived a thousand lines away from the typo.
///
/// The arm enumerates both doors — the radio profile and the channel parameters —
/// because the non-number enters the model through them differently: the first
/// spoils the geometry, the second goes straight into the draw.
#[test]
fn non_finite_numbers_are_rejected_at_the_door() {
    let with_layout = GEO_BASE.replace(
        "max_range_m = 30.0",
        "max_range_m = 30.0\nlayout = \"uniform_disc\"\nradius_m = 60.0",
    );
    // Execution proof: the base scene without non-numbers loads — otherwise
    // all refusals below would prove only that the scene is broken.
    assert!(
        load_scenario_str(&with_layout).is_ok(),
        "base does not load"
    );

    let poisons = [
        ("max_range_m = 30.0", "max_range_m = nan"),
        ("max_range_m = 30.0", "max_range_m = inf"),
        ("radius_m = 60.0", "radius_m = nan"),
        ("preset = \"ble\"", "preset = \"ble\"\nloss_p = nan"),
        ("preset = \"ble\"", "preset = \"ble\"\ndup_p = nan"),
        ("preset = \"ble\"", "preset = \"ble\"\nreorder_p = nan"),
    ];
    let mut refused = 0;
    for (from, to) in poisons {
        let bad = with_layout.replace(from, to);
        assert_ne!(bad, with_layout, "substitution {to} did not take effect");
        match load_scenario_str(&bad) {
            Err(ScenarioFileError::Invalid(msg)) => {
                assert!(
                    msg.contains("not a finite number"),
                    "refused for another reason: {msg}"
                );
                refused += 1;
            }
            other => panic!("{to} accepted by the loader: {other:?}"),
        }
    }
    assert_eq!(refused, poisons.len(), "fewer examined than submitted");

    // Explicit positions — a separate door: there the non-number spoils the distance, not the
    // profile.
    let explicit = GEO_BASE
        .replace(
            "max_range_m = 30.0",
            "max_range_m = 30.0\npositions = [[0.0, nan]]",
        )
        .replace("nodes = 30", "nodes = 1");
    assert!(matches!(
        load_scenario_str(&explicit),
        Err(ScenarioFileError::Invalid(_))
    ));
}

/// `LINK-MTU-INERT-ON-FRAGMENT-PRESETS`: `link.mtu` under `Fragment`
/// is refused, because no point of the model reads it there.
///
/// Both halves are mandatory: without the second (the same `mtu` under `drop`
/// passes) the refusal would be compatible with "`mtu` may no longer be set at all",
/// and that is a different prohibition.
#[test]
fn mtu_on_a_fragment_preset_is_refused_as_a_dead_knob() {
    let fragment = LINE3.replace("preset = \"tcp_lan\"", "preset = \"ble\"\nmtu = 100");
    assert_ne!(fragment, LINE3, "substitution did not take effect");
    match load_scenario_str(&fragment) {
        Err(ScenarioFileError::Invalid(msg)) => assert!(
            msg.contains("frag_payload"),
            "the refusal does not name the live lever: {msg}"
        ),
        other => panic!("dead lever accepted: {other:?}"),
    }

    let with_policy = LINE3.replace(
        "preset = \"tcp_lan\"",
        "preset = \"ble\"\nmtu = 100\nmtu_policy = \"drop\"",
    );
    let loaded = load_scenario_str(&with_policy).expect("under drop MTU is live");
    assert_eq!(loaded.scenario.default_link.mtu, 100);
    assert_eq!(loaded.scenario.default_link.mtu_policy, MtuPolicy::Drop);
}

/// The geometry depends on the seed — otherwise a multi-seed campaign over
/// density would sweep one and the same scene.
#[test]
fn layout_scene_follows_scenario_seed() {
    let with_layout = GEO_BASE.replace(
        "max_range_m = 30.0",
        "max_range_m = 30.0\nlayout = \"uniform_disc\"\nradius_m = 60.0",
    );
    let a = load_scenario_str(&with_layout).unwrap();
    let b = load_scenario_str(&with_layout.replace("seed = 4", "seed = 5")).unwrap();
    assert_ne!(a.positions, b.positions);
}

#[test]
fn relay_all_marks_every_node() {
    let all = LINE3.replace("relay = [1]", "relay_all = true");
    assert_eq!(load_scenario_str(&all).unwrap().relays, vec![0, 1, 2]);
    let both = LINE3.replace("relay = [1]", "relay = [1]\nrelay_all = true");
    assert!(matches!(
        load_scenario_str(&both),
        Err(ScenarioFileError::Invalid(_))
    ));
}

const PROP3: &str = r#"
schema_version = 1
name = "prop3"
seed = 1
nodes = 3
duration_ms = 1000

[topology]
kind = "line"

[propagation]
node = 1
clients = [0]

[node_config]
known_peers = [[0, 2], [2, 0]]
"#;

/// PKT-F9b: roles and acquaintances travel from TOML into the scenario. Without this
/// the propagation scene would be described only by a Rust literal, that is, would live
/// in the test, not in the scenario set.
#[test]
fn propagation_section_parses_roles_and_known_peers() {
    let loaded = load_scenario_str(PROP3).unwrap();
    let roles = loaded.scenario.propagation.expect("section set");
    assert_eq!(roles, PropagationRoles::single(NodeId(1), vec![NodeId(0)]));
    assert_eq!(
        loaded.scenario.known_peers,
        vec![
            KnownPeer {
                who: NodeId(0),
                peer: NodeId(2)
            },
            KnownPeer {
                who: NodeId(2),
                peer: NodeId(0)
            },
        ]
    );
}

/// The counterfactual arm is switched by a scalar: `--set propagation.enabled=false`
/// must remove the role entirely, leaving the rest of the scene untouched.
#[test]
fn propagation_disabled_removes_the_role_but_keeps_the_scene() {
    let mut value: toml::Value = toml::from_str(PROP3).unwrap();
    set_toml_path(&mut value, "propagation.enabled", "false").unwrap();
    let loaded = load_scenario_value(value).unwrap();
    assert!(loaded.scenario.propagation.is_none());
    assert_eq!(loaded.scenario.known_peers.len(), 2);
}

#[test]
fn propagation_roles_are_range_checked() {
    let out_of_range = PROP3.replace("node = 1", "node = 7");
    assert!(matches!(
        load_scenario_str(&out_of_range),
        Err(ScenarioFileError::Scenario(
            ScenarioError::PropagationOutOfRange { .. }
        ))
    ));
    let self_client = PROP3.replace("clients = [0]", "clients = [1]");
    assert!(matches!(
        load_scenario_str(&self_client),
        Err(ScenarioFileError::Scenario(
            ScenarioError::PropagationNodeIsItsOwnClient { .. }
        ))
    ));
    let self_peer = PROP3.replace("known_peers = [[0, 2], [2, 0]]", "known_peers = [[0, 0]]");
    assert!(matches!(
        load_scenario_str(&self_peer),
        Err(ScenarioFileError::Scenario(
            ScenarioError::KnownPeerSelf { .. }
        ))
    ));
}

/// TASK-170 (e): `[node_config.bundle_serve]` reaches every node's
/// config, keys left out keep their defaults, and an unknown key is an
/// error rather than a limit silently left at its default.
#[test]
fn bundle_serve_limits_parse_and_reach_the_node_config() {
    let toml = LINE3.replace(
        "[workload]",
        "[node_config.bundle_serve]\nwindow_secs = 60\nclient_bytes = 70000\n\n[workload]",
    );
    let loaded = load_scenario_str(&toml).expect("bundle_serve parses");
    let config = crate::runner::node_config(&loaded, NodeId(1));
    assert_eq!(config.bundle_serve.window_secs, 60);
    assert_eq!(config.bundle_serve.client_bytes, 70_000);
    assert_eq!(
        config.bundle_serve.node_bytes,
        min_node::config::DEFAULT_BUNDLE_SERVE_NODE_BYTES
    );
    let unknown = LINE3.replace(
        "[workload]",
        "[node_config.bundle_serve]\nwindow = 60\n\n[workload]",
    );
    assert!(load_scenario_str(&unknown).is_err());
}

/// TASK-170 (m″): `clock_shift` parses with a signed shift, and a missing
/// shift is an error rather than a clock put right.
#[test]
fn clock_shift_parses_a_signed_shift_and_requires_it() {
    let ok = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 0\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = 259200000\n\n\
             [[schedule]]\nat_ms = 60000\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = -5\n\n[workload]",
    );
    let loaded = load_scenario_str(&ok).expect("the action parses");
    assert!(matches!(
        loaded.scenario.schedule.as_slice(),
        [
            ScheduledEvent {
                at_ms: 0,
                action: ScheduledAction::ClockShift {
                    id: NodeId(2),
                    wall_shift_ms: 259_200_000
                },
            },
            ScheduledEvent {
                at_ms: 60_000,
                action: ScheduledAction::ClockShift {
                    id: NodeId(2),
                    wall_shift_ms: -5
                },
            },
        ]
    ));

    let no_shift = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 0\naction = \"clock_shift\"\nnode = 2\n\n[workload]",
    );
    assert!(load_scenario_str(&no_shift).is_err());
}

/// TASK-170: the restart and lock actions parse, `forget_pairs` and
/// `forget_prekeys` default to keeping what they name, and the nodes
/// they name are the durable ones.
#[test]
fn restart_and_lock_actions_parse_and_name_the_durable_nodes() {
    let ok = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 1000\naction = \"node_lock\"\nnode = 1\n\n\
             [[schedule]]\nat_ms = 2000\naction = \"node_restart\"\nnode = 1\n\n\
             [[schedule]]\nat_ms = 3000\naction = \"node_restart\"\nnode = 2\nforget_pairs = true\nforget_prekeys = true\n\n\
             [[schedule]]\nat_ms = 4000\naction = \"node_unlock\"\nnode = 1\n\n[workload]",
    );
    let loaded = load_scenario_str(&ok).expect("the actions parse");
    assert!(matches!(
        loaded.scenario.schedule.as_slice(),
        [
            ScheduledEvent {
                action: ScheduledAction::NodeLock { id: NodeId(1) },
                ..
            },
            ScheduledEvent {
                action: ScheduledAction::NodeRestart {
                    id: NodeId(1),
                    forget_pairs: false,
                    forget_prekeys: false,
                    backup_prekeys: false,
                    restore_prekeys: false,
                },
                ..
            },
            ScheduledEvent {
                action: ScheduledAction::NodeRestart {
                    id: NodeId(2),
                    forget_pairs: true,
                    forget_prekeys: true,
                    backup_prekeys: false,
                    restore_prekeys: false,
                },
                ..
            },
            ScheduledEvent {
                action: ScheduledAction::NodeUnlock { id: NodeId(1) },
                ..
            },
        ]
    ));
    let mut durable: Vec<_> = loaded.scenario.durable_nodes().into_iter().collect();
    durable.sort_by_key(|id| id.0);
    assert_eq!(durable, [NodeId(1), NodeId(2)]);

    let backup = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 1000\naction = \"node_restart\"\nnode = 2\nbackup_prekeys = true\n\n\
             [[schedule]]\nat_ms = 2000\naction = \"node_restart\"\nnode = 2\nrestore_prekeys = true\n\n[workload]",
    );
    let loaded = load_scenario_str(&backup).expect("backup and restore parse");
    assert!(matches!(
        loaded.scenario.schedule.as_slice(),
        [
            ScheduledEvent {
                action: ScheduledAction::NodeRestart {
                    backup_prekeys: true,
                    restore_prekeys: false,
                    forget_prekeys: false,
                    ..
                },
                ..
            },
            ScheduledEvent {
                action: ScheduledAction::NodeRestart {
                    backup_prekeys: false,
                    restore_prekeys: true,
                    ..
                },
                ..
            },
        ]
    ));
    let both = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 1000\naction = \"node_restart\"\nnode = 2\nforget_prekeys = true\nrestore_prekeys = true\n\n[workload]",
    );
    assert!(matches!(
        load_scenario_str(&both),
        Err(ScenarioFileError::Invalid(msg)) if msg.contains("restore_prekeys")
    ));

    let no_node = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 1000\naction = \"node_restart\"\n\n[workload]",
    );
    assert!(matches!(
        load_scenario_str(&no_node),
        Err(ScenarioFileError::Invalid(msg)) if msg.contains("node")
    ));
}

/// TASK-170 (p): `group_role` names the admin, the target and the role,
/// and a missing target or role is a parse error rather than a default.
#[test]
fn group_role_parses_and_requires_its_target_and_role() {
    let ok = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 9000\naction = \"group_role\"\nnode = 0\npeer = 2\nrole = 1\n\n[workload]",
    );
    let loaded = load_scenario_str(&ok).expect("group_role parses");
    assert!(matches!(
        loaded.scenario.schedule.as_slice(),
        [ScheduledEvent {
            at_ms: 9000,
            action: ScheduledAction::GroupRole {
                who: NodeId(0),
                target: NodeId(2),
                role: 1
            },
        }]
    ));
    for (missing, raw) in [
        ("peer", "node = 0\nrole = 1"),
        ("role", "node = 0\npeer = 2"),
    ] {
        let bad = LINE3.replace(
            "[workload]",
            &format!("[[schedule]]\nat_ms = 9000\naction = \"group_role\"\n{raw}\n\n[workload]"),
        );
        assert!(
            matches!(load_scenario_str(&bad), Err(ScenarioFileError::Invalid(ref msg)) if msg.contains(missing)),
            "{missing} is required"
        );
    }
    let self_role = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 9000\naction = \"group_role\"\nnode = 0\npeer = 0\nrole = 1\n\n[workload]",
    );
    assert!(load_scenario_str(&self_role).is_err());
}

/// `SIM-MEET-OVER-AIR`: a new schedule action is parsed, and its
/// mandatory field is demanded. `peer` is optional at the schema level
/// (other actions do not have it), so forgetting it must be an error of
/// PARSING — otherwise a silent default "node 0" would result, and the acquaintance
/// would go to the wrong peer.
#[test]
fn meet_over_air_parses_and_requires_its_peer() {
    let ok = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 8000\naction = \"meet_over_air\"\nnode = 0\npeer = 2\n\n[workload]",
    );
    let loaded = load_scenario_str(&ok).expect("meet_over_air parses");
    assert!(matches!(
        loaded.scenario.schedule.as_slice(),
        [ScheduledEvent {
            at_ms: 8000,
            action: ScheduledAction::MeetOverAir {
                who: NodeId(0),
                peer: NodeId(2)
            },
        }]
    ));

    let no_peer = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 8000\naction = \"meet_over_air\"\nnode = 0\n\n[workload]",
    );
    assert!(matches!(
        load_scenario_str(&no_peer),
        Err(ScenarioFileError::Invalid(msg)) if msg.contains("peer")
    ));

    let self_meet = LINE3.replace(
        "[workload]",
        "[[schedule]]\nat_ms = 8000\naction = \"meet_over_air\"\nnode = 0\npeer = 0\n\n[workload]",
    );
    assert!(matches!(
        load_scenario_str(&self_meet),
        Err(ScenarioFileError::Scenario(ScenarioError::SelfLoop { .. }))
    ));
}

/// `PROP-PEER-SYNC-INSTRUMENT`: two peer nodes, each with its own client.
const PEERS4: &str = r#"
schema_version = 1
name = "peers4"
seed = 1
nodes = 4
duration_ms = 1000

[topology]
kind = "line"

[propagation]
[[propagation.nodes]]
node = 1
clients = [0]
peers = [2]
[[propagation.nodes]]
node = 2
clients = [3]
peers = [1]
"#;

fn role(node: u32, clients: &[u32], peers: &[u32]) -> PropagationNodeRole {
    PropagationNodeRole {
        node: NodeId(node),
        clients: clients.iter().map(|c| NodeId(*c)).collect(),
        peers: peers.iter().map(|p| NodeId(*p)).collect(),
    }
}

fn roles_with(peering: Option<&str>) -> Result<Option<PropagationRoles>, ScenarioFileError> {
    let mut value: toml::Value = toml::from_str(PEERS4).unwrap();
    if let Some(arm) = peering {
        set_toml_path(&mut value, "propagation.peering", arm).unwrap();
    }
    load_scenario_value(value).map(|l| l.scenario.propagation)
}

/// A section with two nodes parses, and the lever's default is the lists as in the file.
#[test]
fn two_propagation_nodes_parse_with_their_peers() {
    let roles = roles_with(None).unwrap().expect("section set");
    assert_eq!(roles.nodes, vec![role(1, &[0], &[2]), role(2, &[3], &[1])]);
    assert_eq!(roles.node_serving(NodeId(3)), Some(NodeId(2)));
    assert_eq!(roles.role_of(NodeId(0)), None, "client is not a node");
}

/// Three arms of one file: the lever changes ONLY the peer lists. Each arm is checked
/// whole, not one cell: `one_sided`, which also randomly cleared the first node,
/// would coincide with `off`.
#[test]
fn peering_lever_sets_the_peers_of_each_node() {
    let arms = [
        ("mutual", vec![role(1, &[0], &[2]), role(2, &[3], &[1])]),
        ("one_sided", vec![role(1, &[0], &[2]), role(2, &[3], &[])]),
        ("off", vec![role(1, &[0], &[]), role(2, &[3], &[])]),
    ];
    for (arm, want) in arms {
        let roles = roles_with(Some(arm)).unwrap().expect("section set");
        assert_eq!(roles.nodes, want, "arm peering = {arm}");
    }
    // A typo in the lever is an error, not a silent default arm; it is caught
    // also on a disabled role.
    assert!(matches!(
        roles_with(Some("both")),
        Err(ScenarioFileError::UnknownKind(_))
    ));
    let mut value: toml::Value = toml::from_str(PEERS4).unwrap();
    set_toml_path(&mut value, "propagation.enabled", "false").unwrap();
    set_toml_path(&mut value, "propagation.peering", "offf").unwrap();
    assert!(matches!(
        load_scenario_value(value),
        Err(ScenarioFileError::UnknownKind(_))
    ));
}

/// Old scenes with one node load into the former form, and the same scene
/// rewritten in the new form gives an equal `Scenario::propagation`.
#[test]
fn single_node_scenes_load_into_the_same_roles() {
    let single = PropagationRoles::single(NodeId(1), vec![NodeId(0)]);
    // TASK-802: the recipient of both scenes is the node's client too.
    let scenes = PropagationRoles::single(NodeId(1), vec![NodeId(0), NodeId(2)]);
    for (name, text) in [
        (
            "propagation_offline",
            include_str!("../../scenarios/propagation_offline.toml"),
        ),
        (
            "prop_fanout_concurrency",
            include_str!("../../scenarios/prop_fanout_concurrency.toml"),
        ),
    ] {
        let loaded = load_scenario_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            loaded.scenario.propagation.as_ref(),
            Some(&scenes),
            "{name}"
        );
    }
    let rewritten = PROP3.replace(
        "[propagation]\nnode = 1\nclients = [0]",
        "[propagation]\n[[propagation.nodes]]\nnode = 1\nclients = [0]",
    );
    assert_ne!(rewritten, PROP3, "substitution did not take effect");
    let loaded = load_scenario_str(&rewritten).unwrap();
    assert_eq!(loaded.scenario.propagation, Some(single));
}

/// Errors of the form and of role validation. Each substitution is first checked
/// to have worked: otherwise the "error" could come from the original
/// file, not from the substituted defect.
#[test]
fn propagation_peer_roles_are_validated() {
    let bad = |from: &str, to: &str| {
        let text = PEERS4.replacen(from, to, 1);
        assert_ne!(text, PEERS4, "substitution {to:?} did not take effect");
        load_scenario_str(&text)
    };
    // Peer-client: node 3 is B's client, not a node. The back-reference B→A is removed,
    // otherwise the `mutual` reciprocity check would have fired first.
    let peer_is_client =
        PEERS4
            .replacen("peers = [2]", "peers = [3]", 1)
            .replacen("peers = [1]", "peers = []", 1);
    assert!(matches!(
        load_scenario_str(&peer_is_client),
        Err(ScenarioFileError::Scenario(
            ScenarioError::PropagationPeerIsNotANode { .. }
        ))
    ));
    assert!(matches!(
        bad("peers = [2]", "peers = [1, 2]"),
        Err(ScenarioFileError::Scenario(
            ScenarioError::PropagationNodeIsItsOwnPeer { .. }
        ))
    ));
    assert!(matches!(
        bad("clients = [3]", "clients = [0]"),
        Err(ScenarioFileError::Scenario(
            ScenarioError::PropagationClientOfTwoNodes { .. }
        ))
    ));
    assert!(matches!(
        bad(
            "node = 2\nclients = [3]\npeers = [1]",
            "node = 1\nclients = [3]\npeers = [2]"
        ),
        Err(ScenarioFileError::Scenario(
            ScenarioError::PropagationDuplicateNode { .. }
        ))
    ));
    // "mutual" with a one-sided list — a false name of the arm.
    assert!(matches!(
        bad("clients = [3]\npeers = [1]", "clients = [3]"),
        Err(ScenarioFileError::Invalid(msg)) if msg.contains("one_sided")
    ));
    // Both forms at once — ambiguous.
    assert!(matches!(
        bad("[propagation]\n", "[propagation]\nnode = 1\n"),
        Err(ScenarioFileError::Invalid(_))
    ));
    // one_sided without peers at the first node would coincide with off.
    let mut value: toml::Value = toml::from_str(
        &PEERS4
            .replacen("peers = [2]", "peers = []", 1)
            .replacen("peers = [1]", "peers = []", 1),
    )
    .unwrap();
    set_toml_path(&mut value, "propagation.peering", "one_sided").unwrap();
    assert!(matches!(
        load_scenario_value(value),
        Err(ScenarioFileError::Invalid(_))
    ));
}

#[test]
fn set_toml_path_overrides_scalar() {
    let mut value: toml::Value = toml::from_str(LINE3).unwrap();
    set_toml_path(&mut value, "seed", "77").unwrap();
    set_toml_path(&mut value, "link.loss_p", "0.25").unwrap();
    let loaded = load_scenario_value(value).unwrap();
    assert_eq!(loaded.scenario.seed, 77);
    assert!(matches!(
        loaded.scenario.default_link.loss,
        LossModel::Uniform { p } if (p - 0.25).abs() < 1e-9
    ));
}

/// TASK-652 p.2: `[medium] edge_kind` names the interface of the scene's
/// edges; the scene built from it gives a node its neighbours under that
/// address variant. Red without the key: the neighbours are `Tcp`.
#[tokio::test(start_paused = true)]
async fn medium_edge_kind_gives_the_edges_their_interface() {
    use min_transport::{InterfaceKind, Transport, TransportEvent};
    let text = format!("{LINE3}\n[medium]\npreset = \"ble\"\nedge_kind = \"ble\"\n");
    let loaded = load_scenario_str(&text).unwrap();
    assert_eq!(
        loaded.scenario.medium.map(|m| m.edge_kind),
        Some(crate::medium::EdgeKind::Ble)
    );
    let (_net, mut ifaces) = loaded.scenario.build().unwrap();
    let mut heard = Vec::new();
    while let Ok(Some(TransportEvent::PeerConnected(addr))) =
        tokio::time::timeout(std::time::Duration::from_millis(10), ifaces[1].recv()).await
    {
        heard.push(InterfaceKind::of(&addr));
    }
    assert_eq!(
        heard,
        vec![InterfaceKind::Ble, InterfaceKind::Ble],
        "node 1's neighbours"
    );
    // The frames carry it too: what node 0 sends, node 1 gets from a BLE
    // address, not only the edge table says so.
    let frame =
        min_packet::PathRequest::new([0x5D; min_identity::ADDRESS_LEN], [0xA5; 16]).to_bytes();
    assert_eq!(
        ifaces[0].broadcast(frame).await,
        1,
        "node 0 has one neighbour"
    );
    let from = loop {
        match tokio::time::timeout(std::time::Duration::from_secs(1), ifaces[1].recv()).await {
            Ok(Some(TransportEvent::Packet { from, .. })) => break Some(from),
            Ok(Some(_)) => {}
            _ => break None,
        }
    };
    assert_eq!(
        from.map(|a| InterfaceKind::of(&a)),
        Some(InterfaceKind::Ble),
        "the frame's sender address"
    );

    let bad = format!("{LINE3}\n[medium]\npreset = \"ble\"\nedge_kind = \"radio\"\n");
    assert!(
        load_scenario_str(&bad).is_err(),
        "an unknown kind is refused"
    );
}

/// TASK-652 pp. 5, 7: the `[medium]` keys reach the model the scene runs.
/// Each is set against its preset's default (TASK-741: the BLE preset runs
/// the field's reassembler).
#[test]
fn medium_keys_reach_the_model() {
    let text = format!(
        "{LINE3}\n[medium]\npreset = \"ble\"\nbroadcast_per_peer = true\nfield_reassembly = false\n"
    );
    let medium = load_scenario_str(&text)
        .unwrap()
        .scenario
        .medium
        .expect("[medium]");
    assert_eq!(
        (medium.broadcast_per_peer, medium.field_reassembly),
        (true, false),
        "(broadcast_per_peer, field_reassembly)"
    );
}

/// TASK-741 (decision): a scene on the BLE medium runs the field's
/// reassembler unless it says otherwise; the other media lose a frame as a
/// whole.
#[test]
fn the_ble_medium_runs_the_field_reassembler_by_default() {
    let by_preset: Vec<(&str, bool)> = ["ble", "wifi_adhoc", "lora"]
        .into_iter()
        .map(|preset| {
            let text = format!("{LINE3}\n[medium]\npreset = \"{preset}\"\n");
            let medium = load_scenario_str(&text)
                .unwrap()
                .scenario
                .medium
                .expect("[medium]");
            (preset, medium.field_reassembly)
        })
        .collect();
    assert_eq!(
        by_preset,
        vec![("ble", true), ("wifi_adhoc", false), ("lora", false)],
        "(preset, field_reassembly)"
    );
}
