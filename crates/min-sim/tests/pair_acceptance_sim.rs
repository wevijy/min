// SPDX-License-Identifier: Apache-2.0
//! TASK-170 acceptance in `min-sim` (`plans/pq-pair-envelope.md` §10,
//! "Acceptance in `min-sim`"): a pair between two nodes that only meet through a
//! relay.
//!
//! Scene: A(0) — relay R(1) — B(2), `line`, R is a transport relay and not an
//! addressee. A creates a group with B and sends group messages. Every send
//! to B goes through `pair::send::seal_for_peer`: the first one — the Welcome
//! at `group_create`, 30 s — carries a pair, B acks it, and later sends go as
//! one packet under the pair. Each group message is three LXMF frames; A
//! also sends eleven at 31 s, which this file does not classify.
//!
//! # Scene (a), measured 2026-10-04, seeds 1–3 identical
//!
//! | arm | delivered | carried (direct) | ack at B | confirmed at A | A's single LXMF frames | opened at B |
//! |---|---|---|---|---|---|---|
//! | base | 2 | 1 | 1, single packet via R | 1 | 17, widest 471 B | 17 |
//! | B sends no ack | 2 | 4 | — | 0 | 0 | 0 |
//! | no ack, no re-ack on Link | 2 | 5 | — | 0 | 0 | 0 |
//! | no direct leg (`carry_direct` refuses) | **0** | 0 | — | 0 | 0 | 0 |
//!
//! The scene has no propagation node, so it is also scene (l) of the spec:
//! the first send rides a Resource on a direct classic Link, and without
//! that leg nothing is delivered.
//!
//! Delivery alone does not tell the ack arms apart: without the ack every send
//! rides the carrying envelope again, on a classic Link raised to B (the
//! re-ack goes only over an upgraded Link, so it does not rescue the first
//! ack here). The reading is the path: with the ack, every LXMF frame A puts
//! on the air is a single packet B opens under the pair.
//!
//! # Scene (g), measured 2026-10-04, seeds 1–3 identical
//!
//! Three group messages (120, 150, 180 s); the hook loses the first packet
//! of class `DataOther` addressed to A, which is B's ack relayed by R.
//!
//! | arm | delivered | carried (direct) | acks at B | confirmed at A | A's single LXMF frames | opened at B |
//! |---|---|---|---|---|---|---|
//! | base | 3 | 3: Welcome, the 31 s frames, message 1 | 2 (30.5 s lost, 120.5 s) | 1 | 6: messages 2 and 3 | 6 |
//! | B does not ack a pair it holds (`AlreadyKnown` ⇒ `AckThrottled`) | 3 | 5 | 1 | 0 | 0 | 0 |
//!
//! Again delivery holds in both arms; the ack's repeat is what turns the
//! sends after it into single packets.

//! # Scene (b′), measured 2026-10-04, seeds 1–3 identical
//!
//! The pair is confirmed at the Welcome; B goes offline at 100 s, A sends at
//! 120 s, B comes back at 600 s.
//!
//! The spec's 1-1 does not reach the pair: A has a path to B, so the 1-1
//! waits for a Link, the outbox retries the Link request (120, 150, 190, 250,
//! 380 s) and delivers over it at 600 s. `pair_dead` = 0 there holds
//! trivially, so the liveness half is measured with a group message, which
//! does go under the pair (three single frames at 120 s, lost).
//!
//! | arm | 1-1: delivered, `pair_dead` | group, until 400 s: `pair_dead`, resent | group, to 900 s: delivered, `pair_dead`, resent |
//! |---|---|---|---|
//! | base | 1, 0 | 0, 0 | 1, 1, 1 (a second pair confirmed) |
//! | no liveness (`verdict` ignores `alive`) | 1, 0 | **1, 1** | **0**, 1, 1 |
//!
//! Without liveness the verdict comes in B's silence and spends the resend
//! while B is away, so the message never arrives. With it, B's announce on
//! return is the life that starts the verdict, and the resend reaches B.
//!
//! # Scene (s), measured 2026-10-04, seeds 1–3 identical over three runs
//!
//! Group messages at 120 and 140 s; the hook loses the three proofs of the
//! first on R → A. The life after its send is the proof of the second.
//! Built so before TASK-230, when B's announce stamps ran on the host's wall
//! clock: with the announce as the only life the verdict came at 150–561 s
//! or not at all, run to run on one seed. Now the announce alone carries the
//! verdict to a wait past one of B's first announces after the send, at
//! 150-160 s on every run (`an_announce_is_life_on_the_scene_clock`).
//!
//! | arm | events at B | proofs lost | `pair_dead`, resent | acks at B |
//! |---|---|---|---|---|
//! | no loss | 2 | 0 | 0, 0 | 1 (30.5 s) |
//! | proofs lost | 2 | 3 | 1, 1 | 2 (30.5, 150.0 s) |
//! | proofs lost, no dedup at B (`Sighting::Repeat`, `Ok(None)` pass) | **3** | 3 | 1, 1 | 2 |
//!
//! The second ack is B taking the resend's new pair: the copy reached B,
//! and the dedup is what keeps the events at two. The spec's "rows 1" has no
//! reading here: the sim's stores are in memory and gone at the stop.
//!
//! # Scene (r), second half, measured 2026-10-04, seeds 1–3 identical
//!
//! m at 120 s, five more at 125–145 s; the hook loses m's three frames on
//! R → B. The five land, their proofs are life after m's send.
//!
//! | arm | events at B | frames lost | decrypt refused at B | `pair_dead`, resent |
//! |---|---|---|---|---|
//! | no loss | 6 | 0 | 0 | 0, 0 |
//! | m lost | 6 | 3 | 0 | 1, 1 |
//! | m lost, resent as the same MLS frame | **5** | 3 | **1 (`past`)** | 1, 1 |
//!
//! A catch-up is encrypted afresh at the ratchet's head; the frame as sent
//! holds a generation five behind, past openmls' out-of-order tolerance.
//!
//! # Scene (r), first half, measured 2026-10-04, seeds 1–3 identical
//!
//! m at 120 s, its three frames lost on R → B; A makes B an admin at 125 s
//! (`group_role`), and the Commit reaches B at 125.0 s. B restarts without
//! its pairs at 130 s and again, keeping them, at 150 s (135 s and 170 s
//! before TASK-478 made A's wait 12 s over one relay). The first resend
//! rides a Resource over a new Link at 133–135 s; the pair ack, not a packet
//! proof, is what proves it, and the hook loses that one ack on R → A, so m
//! goes again at 166 s, after the second restart emptied B's memory of it.
//! Rows are read from B's store file after the stop (`RunReport::group_rows`).
//!
//! | arm | events at B | rows at B | decrypt refused at B | `pair_dead`, resent |
//! |---|---|---|---|---|
//! | base | 1 | 1 | 0 | 2, 2 |
//! | resent as the same MLS frame | **0** | **0** | **2 (`epoch`)** | 2, 2 |
//! | no UNIQUE (`body_mac` salted per insert) | **2** | **2** | 0 | 2, 2 |
//!
//! The frame as sent is of the epoch before the Commit, which B no longer
//! holds; the catch-up rides no epoch. With the second copy past B's
//! restart, the one row is the store's UNIQUE, not the in-memory set.
//!
//! # Scene (m″), measured 2026-10-04, seeds 1–3 identical
//!
//! B's wall clock runs three days ahead from the start (`clock_shift`), so
//! its first epoch is issued three days in the future; the clock is put
//! right at 60 s and B restarts at 61 s. With the group, A creates it at
//! 90 s and sends at 150 s.
//!
//! | arm | epoch at B, 90 s | with the group: delivered, epoch at B, part B future at A |
//! |---|---|---|
//! | restart | 2 | 1 (150 002 ms), 2, 0 |
//! | no restart | 1 | — |
//! | restart, no reissue (`rotate_if_due` without `issued_at > now + skew`) | **1** | **0**, 1, 15 |
//!
//! Without the reissue the stale epoch's `valid_until` is past A's ceiling
//! (`part_b_ceiling`), so A refuses every part B B serves and the Welcome
//! never leaves: worse than the spec's "rotation put off by three days".
//!
//! # Scene (d), measured 2026-10-04, seeds 1–3 identical
//!
//! The pair forms at the Welcome; every clock jumps to 19 d 23 h at 100 s
//! (m1 at 120 s) and to 20 d 1 h at 200 s (m2 at 220 s), past the day A
//! keeps in hand before the pair's 21 days run out.
//!
//! | arm | delivered at | acks at B | m1 | carried (direct) | epoch at B |
//! |---|---|---|---|---|---|
//! | base | 120 002, 220 026 | 30 517, 220 027 | 3 single frames | 2 | 2 |
//! | no margin (`outbound_confirmed` to `expires_at`) | 120 002, 220 002 | **30 517** | 3 single frames | 1 | 1 |
//!
//! m2 needs a fresh part B: the one A holds is past its use, so A pulls it
//! and B rotates on serving (epoch 2). Delivery holds in both arms; what
//! the margin decides is whether m2 starts a new pair.

//! # Scene (n), measured 2026-10-04, seeds 1–3 identical
//!
//! B is offline from 120 s to 1100 s and every clock jumps past `T` while it
//! is away; B's current part B (epoch 2) is held only by the storage node,
//! and its `valid_until` is behind every clock. A sends at 900 s.
//!
//! | arm | delivered at | cached asked, bound | carried node, direct | epoch at B |
//! |---|---|---|---|---|
//! | base | 1 101 028 | 1, 1 | 1, 1 | 2 |
//! | node serves only while `now < valid_until` | 1 101 036 | 1, **0** | **0**, 2 | **3** |
//!
//! Without the node's answer A waits until B is back and pulls part B from
//! B itself, which rotates on serving: delivery holds, but only because A
//! is online when B returns. The variant sending at 150 s, on the Link that
//! still carried the Welcome, lost the message on a dead pair until the
//! release from the bundle wait kept its resend payload (`min-node`).

//! # Scene (k), measured 2026-10-04, seeds 1–3 identical
//!
//! The spec stages B knowing no bundle of A over five messages; in a group
//! B learns it by the Welcome, and the Welcome is A's first carrying
//! envelope, held at B with its pair. Five group messages follow at
//! 40–60 s.
//!
//! | arm | delivered | held at B | carried | A's frames after 40 s |
//! |---|---|---|---|---|
//! | base | 5 | 1 | 1 | 15 |
//! | held pair not taken on release | 5 | 1 | **2** | 15 |
//!
//! Without the release the first message carries again, and B, which knows
//! A by then, takes that pair: the spec's "5 carrying" assumes B never
//! learns A, which a group cannot stage.

//! # Scene (o), measured 2026-10-04, seeds 1–3 identical
//!
//! No storage node: "no way B → A" is the Welcome's single-packet ack lost
//! on R → A. A raises a Link to B at 60 s for a 1-1 message; group messages
//! at 120 s and 150 s.
//!
//! | arm | delivered | re-acks on a Link at B | single acks at B | carried |
//! |---|---|---|---|---|
//! | base | 2 | 1 | 1 | 2, both before 59 s |
//! | no re-ack on a Link | 2 | 0 | **2** (60 515 ms) | **3** |
//!
//! Without the re-ack A's next send to B at 60 s carries the pair again, and
//! B's ack to it gets through. The group messages ride the upgraded Link as
//! a Resource under the pair, not as single packets: a Link to B is up.

//! # Scene (p), measured 2026-10-04, seeds 1–3 identical
//!
//! Scene (n) with four group messages of 60 000 B at 900–903 s: 240 KB wait
//! for a part B only the storage node holds. The ceiling is one for all
//! peers, `NEEDS_BUNDLE_BYTES_MAX` = 4 MiB; the spec's 16 KB per peer is
//! older.
//!
//! | arm | delivered | dropped (cap) | queued | carried node |
//! |---|---|---|---|---|
//! | base | 4 (1 101 056 ms) | 0 | 5 | 4 |
//! | ceiling 16 KiB | **0** | **4** | 1 | 0 |
//!
//! Queued counts the Welcome too. The four catch-ups go as four envelopes
//! onto the node.
//!
//! Under load (6 runs in parallel, 2026-10-04) B can come back from its
//! restart at 61 s without A's binding on disk (UNCONFIRMED why: the write
//! racing the paused clock is the reading). It then refuses the four node
//! copies as too big to hold from a sender it cannot verify, pulls A's
//! bundle, and takes A's resend at 1 132 090 ms: 11 of 36 seed-runs. Before
//! the Resource path pulled the sender's bundle, those runs delivered 0 —
//! nothing pulled A's bundle once the co-member pre-pull was gone (7 of 12
//! runs red; 0 of 12 with the pre-pull back).
//!
//! # Scene (m), measured 2026-10-04, seeds 1–3, three runs
//!
//! B restarts at 60 s without its pair and prekey sidecars, so it issues
//! a fresh epoch 1 under new keys; A holds the old part B. Group messages
//! at 120, 150, 180 and 240 s.
//!
//! | arm | delivered | SPK stale | pair dead, resent | carried direct |
//! |---|---|---|---|---|
//! | base, 7 of 9 seed-runs | 4 (180.5 s ×3, 240 s) | 1 | 1, 1 | 5–6 |
//! | base, 2 of 9 | 4 (210.5 s ×3, 240 s) | 1 | 2, 3 | 6 |
//! | no dead-SPK detection (`stale_spks` finds none), 2 runs of seed 1 | **0** by 900 s | 0 | 5, 11–14 | 13–18 |
//!
//! The scene is not deterministic run to run; the readings the test checks
//! hold in every run. A has a path to B, so it pulls part B from B itself
//! and never asks the storage node (`bundle_cached_asked` 0): whether the
//! node still holds the old part B is not read here.
//!
//! # Scene (e) at reduced scale, measured 2026-10-04, seed 1, one run per arm
//!
//! A creates a group of 20 nodes new to it, all behind one relay and
//! storage node, and sends at 300 s. 20 is past A's own answers per
//! previous hop and window (16), the spec's 100 too slow for the gate.
//!
//! | arm | delivered | most pulls a member started | bundles the node gave | busy from members |
//! |---|---|---|---|---|
//! | base | 20 | 21 | 220 | 200 |
//! | a held message does not ask the storage node | **16** | 24 | 80 | 113 |
//! | the held sends' loop ignores busy | 20 | 21 | 232 | 212 |
//! | members pull each other's bundles ahead (the kp_req tick, as before) | 20 | **128** | 220 | 320 |
//!
//! The held sends' guard does not show here: with the storage node behind
//! them, held sends bind before their pull dies. It is held by the
//! `min-node` test `an_owners_busy_holds_the_direct_pull_until_the_time_it_named`.
//! At 30 members over 600 s before the fixes: 16 delivered, up to 405
//! pulls per member, about 255 busy answers from each.
//!
//! # Scene (m′), measured 2026-10-04, seeds 1-3, one run per arm
//!
//! B backs up its slots, issues a fresh epoch on a clock 20 h ahead (A
//! binds it), then starts from the backup with the clock right and no
//! pair; A sends four group messages from 120 s.
//!
//! | arm | delivered | SPK found stale | part B refused as a rollback | storage node asked |
//! |---|---|---|---|---|
//! | base | 4 (217–240 s) | 1 | 0 | 0 |
//! | part B with A's challenge refused like any older one | **0** | 1 | 33 | 2 |
//!
//! The spec has A ask the cache first and be refused "only forward"; with a
//! path to B a stale SPK pulls part B from B itself, so the cache is asked
//! only once that pull failed (the counterfactual's 2). Restoring the
//! backup and losing the slots afresh both give a part B older than A's,
//! and the readings do not tell them apart. The other half — B's push
//! replaces the node's row at any `valid_until` — is
//! `a_restored_peers_push_replaces_the_storage_nodes_newer_row`: a third
//! node C asks the storage node while B is offline. Seeds 1–3: C binds from
//! the cache 1, finds the SPK stale 0, delivered 1. Counterfactual (a
//! client push only forward, as a relayed bundle): C binds the row 20 h
//! ahead, finds its SPK stale 1, and delivers only after pulling part B
//! from B.

// The scene prints its readings: they are the content of the measurement.
#![allow(clippy::print_stdout)]

use min_node::{MetricsSnapshot, NodeEvent};
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SimNet, SpawnArgs};
use std::time::Duration;

const A: u32 = 0;
const B: u32 = 2;

/// The originator's frame budget, as a literal: a name would follow the
/// constant and never turn red when the budget moves. 499 since TASK-636 gave
/// back the relay reserve (475 before).
const ORIGINATOR_BUDGET_BYTES: u64 = 499;

// The scenes' group texts are 72 B: a group message under the pair then
// cuts into three frames, two parts and their parity, which the tables
// below were measured with. TASK-348 took the destination out of a single
// packet, and the 64 B the scenes had fit one frame since; 70..=74 B is
// the window for three.

/// (a): two group messages after the group formed.
const SCENE_A: &str = r#"
schema_version = 1
name = "pair_over_relay"
seed = 1
nodes = 3
duration_ms = 240000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[[schedule]]
at_ms = 30000
action = "group_create"
node = 0
members = [2]
name = "pair-scene"

[[schedule]]
at_ms = 120000
action = "group_send"
node = 0
payload_bytes = 72

[[schedule]]
at_ms = 150000
action = "group_send"
node = 0
payload_bytes = 72

[node_config]
self_announce_interval_secs = 5
relay = [1]
personal_announce = true
answers_permanent = true
"#;

/// (g): three group messages; the hook loses the first ack on its last hop.
fn scene_g() -> String {
    SCENE_A.replace("name = \"pair_over_relay\"", "name = \"pair_first_ack_lost\"")
        .replace(
            "[node_config]",
            "[[schedule]]\nat_ms = 180000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n[node_config]",
        )
}

/// (b′): the pair is confirmed at the Welcome, then B goes offline, A sends
/// one 1-1 message to B, and B comes back.
const SCENE_B_PRIME: &str = r#"
schema_version = 1
name = "pair_peer_offline"
seed = 1
nodes = 3
duration_ms = 900000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[[schedule]]
at_ms = 30000
action = "group_create"
node = 0
members = [2]
name = "pair-scene"

[[schedule]]
at_ms = 100000
action = "node_offline"
node = 2

[[schedule]]
at_ms = 120000
action = "send"
node = 0
peer = 2
payload_bytes = 64

[[schedule]]
at_ms = 600000
action = "node_online"
node = 2

[node_config]
self_announce_interval_secs = 5
relay = [1]
personal_announce = true
answers_permanent = true
"#;

/// (b′) with a group message in place of the 1-1: it goes as one packet
/// under the pair while B is offline. `until_ms` ends the scene; B comes back
/// at 600 s only if the scene lasts that long.
fn scene_b_prime_group(until_ms: u64) -> String {
    let scene = SCENE_B_PRIME
        .replace(
            "name = \"pair_peer_offline\"",
            "name = \"pair_peer_offline_group\"",
        )
        .replace(
            "action = \"send\"\nnode = 0\npeer = 2",
            "action = \"group_send\"\nnode = 0",
        )
        .replace("duration_ms = 900000", &format!("duration_ms = {until_ms}"));
    if until_ms > 600_000 {
        return scene;
    }
    scene.replace(
        "[[schedule]]\nat_ms = 600000\naction = \"node_online\"\nnode = 2\n\n",
        "",
    )
}

/// (s): group messages at 120 s and 140 s, the scene to 300 s. The proof of
/// the second is B's sign of life for the first, on virtual time; B's
/// announce stamps run on the wall clock and move by how fast the host runs.
fn scene_two_messages() -> String {
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_lost_proofs\"")
        .replace(
            "at_ms = 150000\naction = \"group_send\"",
            "at_ms = 140000\naction = \"group_send\"",
        )
        .replace("duration_ms = 240000", "duration_ms = 300000")
}

/// (r) second half: m at 120 s, five more messages at 125–145 s, the scene
/// to 300 s.
fn scene_lost_then_five() -> String {
    let five: String = (0..5)
        .map(|i| {
            format!(
                "[[schedule]]\nat_ms = {}\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
                125_000 + i * 5_000
            )
        })
        .collect();
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_lost_message\"")
        .replace(
            "[[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            &five,
        )
        .replace("duration_ms = 240000", "duration_ms = 300000")
}

/// Arm `hook` on the net at `at_ms` of virtual time.
fn arm_at(net: &SimNet, at_ms: u64, hook: impl FnOnce(&SimNet) + Send + 'static) {
    let net = net.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(at_ms)).await;
        hook(&net);
    });
}

/// What one run of a scene showed.
struct Outcome {
    /// `GroupMessageReceived` at B.
    delivered: u32,
    /// 1-1 messages from A that B received (`LxmfReceived` with A's marker).
    delivered_one_to_one: u32,
    /// Node metrics after the stop, indexed by node.
    metrics: Vec<MetricsSnapshot>,
    /// LXMF frames A put on the air itself (`hops == 0`), as `(t_ms, bytes)`.
    a_lxmf_frames: Vec<(u64, u64)>,
    /// When B put a `DataOther` packet on the air: in these scenes it is only
    /// the pair ack (`CONTEXT_PAIR_ACK`, which the trace has no class for).
    b_data_other_at: Vec<u64>,
    /// `DataOther` packets lost on their way to A.
    data_other_lost_to_a: u32,
    /// Delivery proofs lost on their way to A (one per frame, LXMF kind: TASK-351).
    proofs_lost_to_a: u32,
    /// LXMF frames lost on their way to B.
    lxmf_lost_to_b: u32,
    /// When B came up again after the start (`node_up` past 0).
    b_restarted_at: Vec<u64>,
    /// When B's `GroupMessageReceived` events came.
    delivered_at: Vec<u64>,
    /// When B applied a Commit (`GroupCommitApplied`), with its new epoch.
    b_commits_at: Vec<(u64, u64)>,
    /// `group_inbox` rows of each durable node after the stop.
    group_rows: Vec<Option<usize>>,
}

impl Outcome {
    fn widest_a_frame(&self) -> u64 {
        self.a_lxmf_frames
            .iter()
            .map(|&(_, bytes)| bytes)
            .max()
            .unwrap_or(0)
    }
}

fn run_scene(seed: u64, toml: &str, arm: impl FnOnce(&SimNet)) -> Outcome {
    let mut loaded = load_scenario_str(toml).expect("scene parses");
    loaded.scenario.seed = seed;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
            let mut run = spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            arm(&run.net);
            let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
            run.set_trace(trace_tx);

            let mut delivered = 0;
            let mut delivered_at = Vec::new();
            let mut b_commits_at = Vec::new();
            let mut delivered_one_to_one = 0;
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                while let Some((who, at, ev)) = run.next_event().await {
                    if who.0 != B {
                        continue;
                    }
                    match ev {
                        NodeEvent::GroupMessageReceived { .. } => {
                            delivered += 1;
                            delivered_at.push(at);
                        }
                        NodeEvent::GroupCommitApplied { new_epoch, .. } => {
                            b_commits_at.push((at, new_epoch))
                        }
                        NodeEvent::LxmfReceived { content, .. }
                            if content.starts_with(b"s-0-2-") =>
                        {
                            delivered_one_to_one += 1
                        }
                        _ => {}
                    }
                }
            })
            .await;
            let report = run.shutdown().await;

            let mut out = Outcome {
                delivered,
                delivered_one_to_one,
                metrics: report.node_metrics,
                a_lxmf_frames: Vec::new(),
                b_data_other_at: Vec::new(),
                data_other_lost_to_a: 0,
                proofs_lost_to_a: 0,
                lxmf_lost_to_b: 0,
                b_restarted_at: Vec::new(),
                delivered_at,
                b_commits_at,
                group_rows: report.group_rows,
            };
            while let Ok(rec) = trace_rx.try_recv() {
                if let TraceEvent::NodeUp { node: B } = rec.event {
                    if rec.t > 0 {
                        out.b_restarted_at.push(rec.t);
                    }
                    continue;
                }
                let TraceEvent::Pkt {
                    from,
                    to,
                    bytes,
                    ctx,
                    hops,
                    outcome,
                    ..
                } = rec.event
                else {
                    continue;
                };
                match ctx {
                    Some(PktCtx::Lxmf) if from == A && hops == Some(0) => {
                        out.a_lxmf_frames.push((rec.t, bytes))
                    }
                    Some(PktCtx::DataOther) if from == B && hops == Some(0) => {
                        out.b_data_other_at.push(rec.t)
                    }
                    Some(PktCtx::Lxmf) if to == B && outcome == PktOutcome::Loss => {
                        out.lxmf_lost_to_b += 1
                    }
                    Some(PktCtx::ProofLxmf) if to == A && outcome == PktOutcome::Loss => {
                        out.proofs_lost_to_a += 1
                    }
                    Some(PktCtx::DataOther) if to == A && outcome == PktOutcome::Loss => {
                        out.data_other_lost_to_a += 1
                    }
                    _ => {}
                }
            }
            out
        })
}

/// (a) The first send to B carries the pair, B's ack crosses the relay, the
/// next sends go as one packet under the pair. Delivered 2, one pair
/// confirmed at A, and B opened single packets under it.
#[test]
fn a_pair_forms_over_a_relay_and_carries_the_next_sends() {
    for seed in 1..=3 {
        let out = run_scene(seed, SCENE_A, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: delivered={} carry: raised={} direct={} node={} lost={}; \
             ack at B: single={} link={}; confirmed at A={}; opened at B={}; \
             A lxmf frames={:?}",
            out.delivered,
            a.pair_carry_link_raised,
            a.pair_carry_sent_direct,
            a.pair_carry_sent_node,
            a.pair_carry_lost,
            b.pair_ack_sent_single,
            b.pair_ack_sent_link,
            a.pair_ack_confirmed,
            b.pair_envelope_opened,
            out.a_lxmf_frames,
        );
        assert_eq!(out.delivered, 2, "seed {seed}: both group messages reach B");
        assert_eq!(
            out.b_data_other_at.len() as u64,
            b.pair_ack_sent_single + b.pair_alive_sent,
            "seed {seed}: B's only DataOther packets are its single-packet acks \
             and its receipts that the SPK lives (TASK-236)"
        );
        assert_eq!(
            a.pair_ack_confirmed, 1,
            "seed {seed}: one pair, confirmed once"
        );
        assert!(
            a.pair_carry_sent_direct + a.pair_carry_sent_node >= 1,
            "seed {seed}: the pair travelled on a carrying leg"
        );
        assert!(
            b.pair_envelope_opened >= 1,
            "seed {seed}: B opened a single packet under the pair"
        );
        let widest = out.widest_a_frame();
        assert!(
            widest <= ORIGINATOR_BUDGET_BYTES,
            "seed {seed}: A's widest LXMF frame {widest} B is over the budget"
        );
        assert!(
            !out.a_lxmf_frames.is_empty(),
            "seed {seed}: A sent LXMF frames"
        );
        assert_eq!(
            b.pair_envelope_opened,
            out.a_lxmf_frames.len() as u64,
            "seed {seed}: every single LXMF frame of A opened at B under the pair"
        );
    }
}

/// (g) The first ack is lost on the hop R → A: the next send carries the
/// pair again, B acks it again, and the sends after it go as one packet.
/// Delivered 3 of 3, one pair confirmed, two acks from B. B holds the first
/// carry for A's bundle and says its SPK lives before it acks (TASK-236),
/// so the hook takes two packets: that receipt, then the ack.
#[test]
fn a_lost_first_ack_is_repeated_on_the_next_carry() {
    let toml = scene_g();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |net| {
            net.drop_pkts_to_with_ctx(NodeId(A), PktCtx::DataOther, RECEIPT_THEN_ACK)
        });
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: delivered={} carry: raised={} direct={} node={} lost={}; \
             ack at B: single={} link={} at {:?}; lost to A={}; confirmed at A={}; \
             opened at B={}; A lxmf frames={:?}",
            out.delivered,
            a.pair_carry_link_raised,
            a.pair_carry_sent_direct,
            a.pair_carry_sent_node,
            a.pair_carry_lost,
            b.pair_ack_sent_single,
            b.pair_ack_sent_link,
            out.b_data_other_at,
            out.data_other_lost_to_a,
            a.pair_ack_confirmed,
            b.pair_envelope_opened,
            out.a_lxmf_frames,
        );
        assert_eq!(out.delivered, 3, "seed {seed}: all three messages reach B");
        assert_eq!(
            (out.data_other_lost_to_a, b.pair_alive_sent),
            (RECEIPT_THEN_ACK as u32, 1),
            "seed {seed}: the hook lost B's receipt and its first ack on their way to A"
        );
        assert_eq!(
            b.pair_ack_sent_single, 2,
            "seed {seed}: B acked the pair again when it came again"
        );
        assert_eq!(
            a.pair_ack_confirmed, 1,
            "seed {seed}: the second ack confirmed the pair"
        );
        assert!(
            a.pair_carry_sent_direct + a.pair_carry_sent_node >= 2,
            "seed {seed}: the pair travelled again after the lost ack"
        );
        assert_eq!(
            out.b_data_other_at.len() as u64,
            b.pair_ack_sent_single + b.pair_alive_sent,
            "seed {seed}: B's only DataOther packets are its single-packet acks \
             and its receipts that the SPK lives (TASK-236)"
        );
        let second_ack = *out.b_data_other_at.last().expect("B acked");
        assert!(
            !out.a_lxmf_frames.is_empty(),
            "seed {seed}: sends after the second ack went as single packets"
        );
        assert!(
            out.a_lxmf_frames.iter().all(|&(t, _)| t > second_ack),
            "seed {seed}: no single packet before the pair was confirmed"
        );
        assert_eq!(
            b.pair_envelope_opened,
            out.a_lxmf_frames.len() as u64,
            "seed {seed}: every single LXMF frame of A opened at B under the pair"
        );
        assert!(
            out.widest_a_frame() <= ORIGINATOR_BUDGET_BYTES,
            "seed {seed}: A's widest LXMF frame is over the budget"
        );
    }
}

/// When B went offline in the (b′) scenes.
const B_OFFLINE_AT_MS: u64 = 100_000;

/// (b′) B goes offline after the pair is confirmed; A's 1-1 message waits in
/// the outbox and reaches B when B is back, and no pair is declared dead.
/// A has a path to B, so the 1-1 waits for a Link (outbox retries of the Link
/// request, measured) and does not touch the pair: A puts no single LXMF
/// frame on the air after B left.
#[test]
fn an_offline_peer_gets_the_one_to_one_on_return() {
    for seed in 1..=3 {
        let out = run_scene(seed, SCENE_B_PRIME, |_| {});
        let a = &out.metrics[A as usize];
        println!(
            "seed {seed}: 1-1 delivered={} pair_dead={} resent={} confirmed at A={}; \
             A lxmf frames={:?}",
            out.delivered_one_to_one,
            a.pair_dead,
            a.pair_resent,
            a.pair_ack_confirmed,
            out.a_lxmf_frames,
        );
        assert_eq!(out.delivered_one_to_one, 1, "seed {seed}: B got the 1-1");
        assert_eq!(a.pair_dead, 0, "seed {seed}: no pair declared dead");
        assert!(
            out.a_lxmf_frames.iter().all(|&(t, _)| t < B_OFFLINE_AT_MS),
            "seed {seed}: the 1-1 did not go as a single packet"
        );
    }
}

/// (b′), group half, until 400 s: the group message goes under the pair while
/// B is offline and is lost. B stays silent, so no verdict: `pair_dead` = 0
/// at 280 s past `PAIR_PROOF_WAIT`.
#[test]
fn silence_from_an_offline_peer_is_no_verdict() {
    let toml = scene_b_prime_group(400_000);
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        println!(
            "seed {seed}: delivered={} pair_dead={} resent={}; A lxmf frames={:?}",
            out.delivered, a.pair_dead, a.pair_resent, out.a_lxmf_frames,
        );
        assert_eq!(out.delivered, 0, "seed {seed}: B is offline");
        assert!(
            out.a_lxmf_frames.iter().any(|&(t, _)| t > B_OFFLINE_AT_MS),
            "seed {seed}: the message went under the pair while B was offline"
        );
        assert_eq!(a.pair_dead, 0, "seed {seed}: silence is not a verdict");
        assert_eq!(a.pair_resent, 0, "seed {seed}: nothing resent in silence");
    }
}

/// (b′), group half, B back at 600 s: B's announce is life after an unproven
/// send, so the pair is judged dead once and the message goes again on a new
/// pair. Delivered 1. (The verdict is false — the pair was alive and the
/// message was lost to B's absence — and it costs one new pair, not the
/// message.)
#[test]
fn the_group_message_lost_to_an_offline_peer_arrives_on_return() {
    let toml = scene_b_prime_group(900_000);
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        println!(
            "seed {seed}: delivered={} at={:?} pair_dead={} resent={} confirmed={} carry direct={}",
            out.delivered,
            out.delivered_at,
            a.pair_dead,
            a.pair_resent,
            a.pair_ack_confirmed,
            a.pair_carry_sent_direct,
        );
        assert_eq!(out.delivered, 1, "seed {seed}: B got the message on return");
        assert_eq!(a.pair_dead, 1, "seed {seed}: one verdict after B's life");
        assert_eq!(a.pair_resent, 1, "seed {seed}: the message went again");
        assert_eq!(a.pair_ack_confirmed, 2, "seed {seed}: on a second pair");
    }
}

/// The proofs of the group message at 120 s: one per frame, measured. Its
/// 72 B payload makes a 478 B frame (the scene log); it went as three frames
/// while the budget was 475 and goes as one at 499 (TASK-636).
const PROOFS_OF_ONE_MESSAGE: usize = 1;

/// (s) B's proofs of the message at 120 s are lost on R → A, the pair is
/// alive. The proof of the message at 140 s is life after an unproven send,
/// so A judges the pair dead — falsely — and sends the first message again on
/// a new pair. B gets it twice and delivers it once. Arm "no loss": no
/// verdict, no resend.
#[test]
fn lost_proofs_bring_a_false_verdict_and_a_duplicate_delivered_once() {
    let toml = scene_two_messages();
    assert_eq!(toml.matches("group_send").count(), 2, "scene: two messages");
    assert_eq!(
        toml.matches("at_ms = 140000").count(),
        1,
        "scene: second at 140 s"
    );
    for lose_proofs in [false, true] {
        for seed in 1..=3 {
            let out = run_scene(seed, &toml, move |net| {
                if lose_proofs {
                    arm_at(net, 119_000, |net| {
                        net.drop_pkts_to_with_ctx(
                            NodeId(A),
                            PktCtx::ProofLxmf,
                            PROOFS_OF_ONE_MESSAGE,
                        )
                    });
                }
            });
            let a = &out.metrics[A as usize];
            let b = &out.metrics[B as usize];
            println!(
                "lose proofs {lose_proofs} seed {seed}: events at B={} proofs lost={} \
                 pair_dead={} resent={} confirmed={} carry direct={} acks at B={:?}",
                out.delivered,
                out.proofs_lost_to_a,
                a.pair_dead,
                a.pair_resent,
                a.pair_ack_confirmed,
                a.pair_carry_sent_direct,
                out.b_data_other_at,
            );
            assert_eq!(out.delivered, 2, "seed {seed}: each message once at B");
            assert_eq!(
                out.b_data_other_at.len() as u64,
                b.pair_ack_sent_single + b.pair_alive_sent,
                "seed {seed}: B's only DataOther packets are its acks and receipts"
            );
            if lose_proofs {
                assert_eq!(
                    out.proofs_lost_to_a as usize, PROOFS_OF_ONE_MESSAGE,
                    "seed {seed}: the hook lost the first message's proofs"
                );
                assert_eq!(a.pair_dead, 1, "seed {seed}: the false verdict");
                assert_eq!(a.pair_resent, 1, "seed {seed}: the message went again");
                assert_eq!(
                    b.pair_ack_sent_single, 2,
                    "seed {seed}: B took the resend's new pair, so it got the copy"
                );
            } else {
                assert_eq!(out.proofs_lost_to_a, 0, "seed {seed}: nothing lost");
                assert_eq!(a.pair_dead, 0, "seed {seed}: no verdict");
                assert_eq!(a.pair_resent, 0, "seed {seed}: no resend");
            }
        }
    }
}

/// Every refusal B's group decrypt counts.
fn decrypt_failed(m: &MetricsSnapshot) -> u64 {
    m.group_decrypt_failed_past
        + m.group_decrypt_failed_future
        + m.group_decrypt_failed_epoch
        + m.group_decrypt_failed_other
}

/// (r), second half: the frames of m are lost on R → B, the pair is alive.
/// The proofs of five later messages are life after m's unproven send, so A
/// judges the pair dead — falsely — and sends m again as catch-up on a new
/// pair: B delivers all six, refusing none. Arm "no loss": no verdict.
#[test]
fn a_message_lost_on_the_relay_is_caught_up_after_later_ones_land() {
    let toml = scene_lost_then_five();
    assert_eq!(
        toml.matches("group_send").count(),
        6,
        "scene: m and five more"
    );
    for lose_m in [false, true] {
        for seed in 1..=3 {
            let out = run_scene(seed, &toml, move |net| {
                if lose_m {
                    arm_at(net, 119_000, |net| {
                        net.drop_pkts_to_with_ctx(NodeId(B), PktCtx::Lxmf, PROOFS_OF_ONE_MESSAGE)
                    });
                }
            });
            let a = &out.metrics[A as usize];
            let b = &out.metrics[B as usize];
            println!(
                "lose m {lose_m} seed {seed}: events at B={} decrypt failed={} (past {}) \
                 pair_dead={} resent={} confirmed={} acks at B={:?}",
                out.delivered,
                decrypt_failed(b),
                b.group_decrypt_failed_past,
                a.pair_dead,
                a.pair_resent,
                a.pair_ack_confirmed,
                out.b_data_other_at,
            );
            assert_eq!(out.delivered, 6, "seed {seed}: all six at B");
            assert_eq!(decrypt_failed(b), 0, "seed {seed}: B refused nothing");
            if lose_m {
                assert_eq!(
                    out.lxmf_lost_to_b as usize, PROOFS_OF_ONE_MESSAGE,
                    "seed {seed}: the hook lost m's frames, one proof each"
                );
                assert_eq!(a.pair_dead, 1, "seed {seed}: the false verdict");
                assert_eq!(a.pair_resent, 1, "seed {seed}: m went again");
            } else {
                assert_eq!(out.lxmf_lost_to_b, 0, "seed {seed}: nothing lost");
                assert_eq!(a.pair_dead, 0, "seed {seed}: no verdict");
                assert_eq!(a.pair_resent, 0, "seed {seed}: no resend");
            }
        }
    }
}

/// (r), first half: m at 120 s, then A makes B an admin at 125 s — a Commit
/// that reaches B — and B restarts at 130 s without its pairs, before A's wait
/// for the proof of m ends (TASK-478: 12 s over one relay), and again at 150 s; the scene to 400 s.
fn scene_commit_then_dead_pair() -> String {
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_commit_dead\"")
        .replace(
            "[[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            "[[schedule]]\nat_ms = 125000\naction = \"group_role\"\nnode = 0\npeer = 2\nrole = 1\n\n\
             [[schedule]]\nat_ms = 130000\naction = \"node_restart\"\nnode = 2\nforget_pairs = true\n\n\
             [[schedule]]\nat_ms = 150000\naction = \"node_restart\"\nnode = 2\n\n",
        )
        .replace("duration_ms = 240000", "duration_ms = 400000")
}

/// (r), first half: m's frames are lost on R → B, then A's Commit moves B's
/// epoch and B loses its pairs on a restart. A judges the pair dead and sends
/// m as a catch-up on a new pair, encrypted for no epoch: B delivers it. The
/// proofs of that resend are lost, so it goes again after B restarted once
/// more, and B's store, not its memory, keeps it at one event and one row.
#[test]
fn a_message_lost_before_a_commit_is_caught_up_on_a_new_pair() {
    let toml = scene_commit_then_dead_pair();
    assert_eq!(toml.matches("group_role").count(), 1, "scene: one Commit");
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |net| {
            arm_at(net, 119_000, |net| {
                net.drop_pkts_to_with_ctx(NodeId(B), PktCtx::Lxmf, PROOFS_OF_ONE_MESSAGE)
            });
            arm_at(net, 131_000, |net| {
                net.drop_pkts_to_with_ctx(NodeId(A), PktCtx::DataOther, 1)
            });
        });
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: delivered at={:?} commits at B={:?} restarts at B={:?} rows at B={:?} \
             decrypt failed={} (epoch {}) lxmf lost={} acks lost={} pair_dead={} resent={} acks at B={:?}",
            out.delivered_at,
            out.b_commits_at,
            out.b_restarted_at,
            out.group_rows[B as usize],
            decrypt_failed(b),
            b.group_decrypt_failed_epoch,
            out.lxmf_lost_to_b,
            out.data_other_lost_to_a,
            a.pair_dead,
            a.pair_resent,
            out.b_data_other_at,
        );
        assert_eq!(
            out.b_restarted_at,
            [130_000, 150_000],
            "seed {seed}: B restarted twice"
        );
        assert!(
            matches!(out.b_commits_at.as_slice(), [(at, _)] if *at < 130_000),
            "seed {seed}: the Commit reached B before its pair died"
        );
        assert_eq!(
            out.lxmf_lost_to_b as usize, PROOFS_OF_ONE_MESSAGE,
            "seed {seed}: the hook lost m's frames"
        );
        assert_eq!(
            out.data_other_lost_to_a, 1,
            "seed {seed}: the hook lost the first resend's pair ack"
        );
        assert_eq!(a.pair_resent, 2, "seed {seed}: m went twice");
        assert!(
            out.b_data_other_at.last().is_some_and(|&at| at > 150_000),
            "seed {seed}: the second copy came after the second restart: {:?}",
            out.b_data_other_at
        );
        assert_eq!(decrypt_failed(b), 0, "seed {seed}: B refused nothing");
        assert_eq!(out.delivered, 1, "seed {seed}: one event at B");
        assert_eq!(
            out.group_rows[B as usize],
            Some(1),
            "seed {seed}: one row at B"
        );
        assert!(
            out.delivered_at[0] > 130_000,
            "seed {seed}: delivered by the resend after B lost its pair"
        );
    }
}

/// `GROUP-META-RESOURCE-UNTRACKED`: a 1-1 at 60 s gives A an upgraded Link
/// to B, B restarts at 100 s with its pairs and without that Link, and A
/// makes B an admin at 120 s: a Commit past the frame budget, which A sends
/// as a Resource on the Link B forgot. The scene to 600 s.
fn scene_commit_on_a_forgotten_link() -> String {
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_commit_forgotten_link\"")
        .replace(
            "[[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
             [[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            "[[schedule]]\nat_ms = 60000\naction = \"send\"\nnode = 0\npeer = 2\npayload_bytes = 64\n\n\
             [[schedule]]\nat_ms = 100000\naction = \"node_restart\"\nnode = 2\n\n\
             [[schedule]]\nat_ms = 120000\naction = \"group_role\"\nnode = 0\npeer = 2\nrole = 1\n\n",
        )
        .replace("duration_ms = 240000", "duration_ms = 600000")
}

/// The same Commit as a Resource on a live Link: B's Resource proof proves
/// it in the proof registry, and B's announces do not make the pair dead.
#[test]
fn a_commit_proved_as_a_resource_keeps_the_pair() {
    let toml = scene_commit_on_a_forgotten_link().replace(
        "[[schedule]]\nat_ms = 100000\naction = \"node_restart\"\nnode = 2\n\n",
        "",
    );
    assert_eq!(toml.matches("node_restart").count(), 0, "scene: no restart");
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        println!(
            "seed {seed}: commits at B={:?} pair_dead={} A retransmits={}",
            out.b_commits_at, a.pair_dead, a.resource_retransmits,
        );
        assert!(
            out.b_commits_at.iter().any(|&(at, _)| at > 120_000),
            "seed {seed}: B applied the Commit"
        );
        assert_eq!(
            a.pair_dead, 0,
            "seed {seed}: the proved Commit kept the pair"
        );
    }
}

/// TASK-233: B restarts at 100 s and forgets the Link A holds to it; A
/// sends 1-1 every minute from 120 s. Each message waits for its ACK, so
/// the Link probes on the scale of its RTT, A finds it dead in seconds and
/// every message reaches B within the scene. With the 360 s keepalive the
/// Link lived 725 s past B's last packet and the messages arrived together
/// at 790 s.
#[test]
fn messages_after_a_peer_restart_do_not_wait_for_the_link_to_time_out() {
    let mut sends = String::new();
    for at in (120_000..=300_000).step_by(60_000) {
        sends += &format!(
            "[[schedule]]\nat_ms = {at}\naction = \"send\"\nnode = 0\npeer = 2\npayload_bytes = 64\n\n"
        );
    }
    let toml = SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_restart_keepalive\"")
        .replace(
            "[[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
             [[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            &format!(
                "[[schedule]]\nat_ms = 60000\naction = \"send\"\nnode = 0\npeer = 2\npayload_bytes = 64\n\n\
                 [[schedule]]\nat_ms = 100000\naction = \"node_restart\"\nnode = 2\n\n{sends}"
            ),
        )
        .replace("duration_ms = 240000", "duration_ms = 400000");
    assert_eq!(
        toml.matches("action = \"send\"").count(),
        5,
        "scene: five sends"
    );
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        println!(
            "seed {seed}: delivered={} restarts at B={:?} B no session={}",
            out.delivered_one_to_one,
            out.b_restarted_at,
            out.metrics[B as usize].link_data_dropped_no_session,
        );
        assert_eq!(out.b_restarted_at, [100_000], "seed {seed}: B restarted");
        assert_eq!(out.delivered_one_to_one, 5, "seed {seed}: every message");
    }
}

/// A Commit sent as a Resource on a Link B forgot is not lost: B applies it.
#[test]
fn a_commit_on_a_link_the_peer_forgot_reaches_it() {
    let toml = scene_commit_on_a_forgotten_link();
    assert_eq!(toml.matches("group_role").count(), 1, "scene: one Commit");
    assert_eq!(
        toml.matches("node_restart").count(),
        1,
        "scene: one restart"
    );
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: 1-1 delivered={} commits at B={:?} restarts at B={:?} pair_dead={} \
             resent={} A resources started={} retransmits={} B no session={}",
            out.delivered_one_to_one,
            out.b_commits_at,
            out.b_restarted_at,
            a.pair_dead,
            a.pair_resent,
            a.resource_tx_started,
            a.resource_retransmits,
            b.link_data_dropped_no_session,
        );
        assert_eq!(out.b_restarted_at, [100_000], "seed {seed}: B restarted");
        assert!(
            out.b_commits_at.iter().any(|&(at, _)| at > 120_000),
            "seed {seed}: B applied the Commit"
        );
    }
}

/// TASK-230: one group message at 120 s, its proofs lost on R → A, the
/// scene to 400 s; B's announces are the only life after the send.
fn scene_announce_life() -> String {
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_announce_life\"")
        .replace(
            "[[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            "",
        )
        .replace("duration_ms = 240000", "duration_ms = 400000")
}

/// TASK-230: B's announce stamps advance on the scene's clock, so an
/// announce after an unproven send is life on every run: the verdict and
/// the resend's ack land the wait for B's distance (`pair_proof_wait`, TASK-478)
/// past one of B's first announces after the send, at 130-142 s; with the flat
/// 30 s it was 150-160 s. Before TASK-230 they spread over
/// 150-561 s or never came. Which announce is the first life moves run to
/// run on one seed (about 121 or 126 s, measured 2026-10-04; cause
/// UNCONFIRMED), now that the wait runs from it rather than from the send.
#[test]
fn an_announce_is_life_on_the_scene_clock() {
    let toml = scene_announce_life();
    assert_eq!(toml.matches("group_send").count(), 1, "scene: one message");
    for seed in 1..=3 {
        let runs: Vec<Vec<u64>> = (0..2)
            .map(|_| {
                let out = run_scene(seed, &toml, |net| {
                    arm_at(net, 119_000, |net| {
                        net.drop_pkts_to_with_ctx(
                            NodeId(A),
                            PktCtx::ProofLxmf,
                            PROOFS_OF_ONE_MESSAGE,
                        )
                    });
                });
                let a = &out.metrics[A as usize];
                println!(
                    "seed {seed}: proofs lost={} pair_dead={} resent={} acks at B={:?}",
                    out.proofs_lost_to_a, a.pair_dead, a.pair_resent, out.b_data_other_at,
                );
                assert_eq!(out.proofs_lost_to_a as usize, PROOFS_OF_ONE_MESSAGE);
                assert_eq!(a.pair_dead, 1, "seed {seed}: B's announce is life");
                assert_eq!(a.pair_resent, 1, "seed {seed}: the message went again");
                out.b_data_other_at
            })
            .collect();
        for acks in &runs {
            let resend_ack = *acks.last().expect("the resend's ack");
            assert!(
                (130_000..=142_000).contains(&resend_ack),
                "seed {seed}: the verdict a wait past B's first announces after 120 s: {acks:?}"
            );
        }
    }
}

/// (v), (b): B restarts at 100 s, after the pair formed at the Welcome; one
/// group message at 120 s, the scene to 400 s. `forget_pairs`: the restart
/// also loses B's pair sidecar.
fn scene_restart(forget_pairs: bool) -> String {
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_restart\"")
        .replace(
            "[[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            &format!(
                "[[schedule]]\nat_ms = 100000\naction = \"node_restart\"\nnode = 2\nforget_pairs = {forget_pairs}\n\n"
            ),
        )
        .replace("duration_ms = 240000", "duration_ms = 400000")
}

/// (v) B restarts between the pair and the send: its pair survives on disk,
/// the message goes single under it and is delivered, nothing is resent.
#[test]
fn a_pair_survives_a_restart_of_its_receiver() {
    let toml = scene_restart(false);
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        let at_120: Vec<_> = out
            .a_lxmf_frames
            .iter()
            .filter(|(t, _)| *t >= 120_000)
            .collect();
        println!(
            "seed {seed}: restarts at B={:?} events at B={} pair_dead={} resent={} \
             unknown pair at B={} opened at B={} A frames from 120 s={at_120:?}",
            out.b_restarted_at,
            out.delivered,
            a.pair_dead,
            a.pair_resent,
            b.pair_envelope_unknown_pair,
            b.pair_envelope_opened,
        );
        assert_eq!(
            out.b_restarted_at,
            [100_000],
            "seed {seed}: B restarted once"
        );
        assert_eq!(out.delivered, 1, "seed {seed}: the message reached B");
        assert_eq!(
            at_120.len(),
            PROOFS_OF_ONE_MESSAGE,
            "seed {seed}: three single frames"
        );
        assert_eq!(
            b.pair_envelope_unknown_pair, 0,
            "seed {seed}: B knew the pair"
        );
        assert_eq!(
            (a.pair_dead, a.pair_resent),
            (0, 0),
            "seed {seed}: no resend"
        );
    }
}

/// (b) B's pairs are gone after its restart, and B announces: the message
/// under the old pair does not open, the announce is life after it, A
/// judges the pair dead and resends on a new pair — delivered. TASK-231:
/// the restart also took the Link A's carry rode; the resend raises a new
/// one, and B counts the envelope under the pair it lost.
#[test]
fn a_pair_lost_at_the_receiver_is_resent_on_a_new_one() {
    let toml = scene_restart(true);
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: restarts at B={:?} events at B={} pair_dead={} resent={} \
             unknown pair at B={} acks at B={:?} delivered at={:?}",
            out.b_restarted_at,
            out.delivered,
            a.pair_dead,
            a.pair_resent,
            b.pair_envelope_unknown_pair,
            out.b_data_other_at,
            out.delivered_at,
        );
        assert_eq!(
            out.b_restarted_at,
            [100_000],
            "seed {seed}: B restarted once"
        );
        assert_eq!(out.delivered, 1, "seed {seed}: the resend reached B");
        assert!(
            b.pair_envelope_unknown_pair >= 1,
            "seed {seed}: the old pair is gone"
        );
        assert_eq!(
            (a.pair_dead, a.pair_resent),
            (1, 1),
            "seed {seed}: one resend"
        );
    }
}

/// (zh): the pair forms at the Welcome; B restarts at 60 s losing it and is
/// locked at 70 s. m1 at 120 s goes dead and is resent on a new pair, which
/// locked B takes in memory only; B restarts unlocked at 200 s and loses
/// that pair too. m2 at 240 s goes dead and is resent again.
fn scene_locked_transfer() -> String {
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_locked_transfer\"")
        .replace(
            "[[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
             [[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            "[[schedule]]\nat_ms = 60000\naction = \"node_restart\"\nnode = 2\nforget_pairs = true\n\n\
             [[schedule]]\nat_ms = 70000\naction = \"node_lock\"\nnode = 2\n\n\
             [[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
             [[schedule]]\nat_ms = 200000\naction = \"node_restart\"\nnode = 2\n\n\
             [[schedule]]\nat_ms = 240000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
        )
        .replace("duration_ms = 240000", "duration_ms = 400000")
}

/// (zh) B takes a transfer locked — the new pair lives only in memory — and
/// restarts unlocked: the next group message is resent on a new pair and
/// delivered. Readings 2026-10-04, seeds 1–3: delivered at 150 014 and
/// 270 014 ms, `pair_dead` 2, resent 2, unknown pair at B 6. Without the
/// lock the pair reaches the disk: resent 1, unknown 3. With no resend past
/// 200 s, m2 is lost: delivered at 150 014 only.
///
/// The spec's version — the Welcome itself taken locked — cannot run yet:
/// the group joined locked lives in RAM only and the restart loses it
/// (`group_catchup_unheld` 1, delivered 0; TASK-219).
#[test]
fn a_pair_taken_locked_is_lost_on_restart_and_the_next_message_resent() {
    let toml = scene_locked_transfer();
    assert_eq!(
        toml.matches("node_restart").count(),
        2,
        "scene: two restarts"
    );
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: restarts at B={:?} delivered at={:?} pair_dead={} resent={} \
             unknown pair at B={} opened at B={}",
            out.b_restarted_at,
            out.delivered_at,
            a.pair_dead,
            a.pair_resent,
            b.pair_envelope_unknown_pair,
            b.pair_envelope_opened,
        );
        assert_eq!(
            out.b_restarted_at,
            [60_000, 200_000],
            "seed {seed}: two restarts"
        );
        let m2: Vec<_> = out.delivered_at.iter().filter(|t| **t >= 240_000).collect();
        assert_eq!(m2.len(), 1, "seed {seed}: the next message delivered once");
        assert_eq!(out.delivered, 2, "seed {seed}: both messages, once each");
        assert!(a.pair_resent >= 2, "seed {seed}: both messages resent");
    }
}

/// (zh), the spec's version: B locks at 20 s and takes the Welcome locked at
/// 30 s; the process dies and B starts again unlocked at 100 s, never having
/// been unlocked. `journal`: the scene as it stands. The group message at
/// 120 s reaches B only if the group survived the death (TASK-252).
fn scene_locked_welcome() -> String {
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_locked_welcome\"")
        .replace(
            "[[schedule]]\nat_ms = 30000\naction = \"group_create\"",
            "[[schedule]]\nat_ms = 20000\naction = \"node_lock\"\nnode = 2\n\n\
             [[schedule]]\nat_ms = 30000\naction = \"group_create\"",
        )
        .replace(
            "[[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            "[[schedule]]\nat_ms = 100000\naction = \"node_restart\"\nnode = 2\n\n",
        )
}

/// (zh) per the spec: a group joined on a locked store survives a process
/// death before the unlock — the journal row sealed to B's epoch 0 is
/// applied at the start — and the next group message is delivered.
#[test]
fn a_group_joined_locked_survives_a_restart_before_unlock() {
    let toml = scene_locked_welcome();
    assert_eq!(toml.matches("node_lock").count(), 1, "scene: one lock");
    assert_eq!(
        toml.matches("node_restart").count(),
        1,
        "scene: one restart"
    );
    assert_eq!(toml.matches("group_send").count(), 1, "scene: one message");
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: restarts at B={:?} delivered at={:?} catchup_unheld at B={}",
            out.b_restarted_at, out.delivered_at, b.group_catchup_unheld,
        );
        assert_eq!(out.b_restarted_at, [100_000], "seed {seed}: one restart");
        assert_eq!(out.delivered, 1, "seed {seed}: the message delivered once");
        assert_eq!(b.group_catchup_unheld, 0, "seed {seed}: B holds the group");
    }
}

/// Three days, the drift of (m″).
const THREE_DAYS_MS: i64 = 3 * 24 * 60 * 60 * 1000;

/// (m″): B's wall clock runs three days ahead from the start, so its first
/// epoch is issued three days in the future; at 60 s the clock is put right.
/// `restart` — B starts again at 61 s; `group` — A creates the group with B
/// at 90 s and sends at 150 s, the scene to 300 s (else to 90 s).
fn scene_clock_back(restart: bool, group: bool) -> String {
    let mut schedule = format!(
        "[[schedule]]\nat_ms = 0\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = {THREE_DAYS_MS}\n\n\
         [[schedule]]\nat_ms = 60000\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = 0\n\n"
    );
    if restart {
        schedule.push_str("[[schedule]]\nat_ms = 61000\naction = \"node_restart\"\nnode = 2\n\n");
    }
    if group {
        schedule.push_str(
            "[[schedule]]\nat_ms = 90000\naction = \"group_create\"\nnode = 0\nmembers = [2]\nname = \"pair-scene\"\n\n\
             [[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
        );
    }
    format!(
        "schema_version = 1\nname = \"pair_owner_clock_back\"\nseed = 1\nnodes = 3\n\
         duration_ms = {}\n\n[topology]\nkind = \"line\"\n\n[link]\npreset = \"tcp_lan\"\n\n\
         [workload]\nkind = \"none\"\n\n{schedule}\
         [node_config]\nself_announce_interval_secs = 5\nrelay = [1]\npersonal_announce = true\nanswers_permanent = true\n",
        if group { 300_000 } else { 90_000 }
    )
}

/// (m″) at boot: B's clock went back past its epoch's issue, and the start
/// issues a fresh epoch. Without the start nothing rotates by 90 s — the
/// tick is hourly and nobody asks for part B — so the boot is what did it.
#[test]
fn an_owner_whose_clock_went_back_reissues_at_boot() {
    for seed in 1..=3 {
        let restarted = run_scene(seed, &scene_clock_back(true, false), |_| {});
        let kept = run_scene(seed, &scene_clock_back(false, false), |_| {});
        let epoch = |out: &Outcome| out.metrics[B as usize].own_prekey_epoch;
        println!(
            "seed {seed}: restarts at B={:?} epoch at B: restarted={} not restarted={}",
            restarted.b_restarted_at,
            epoch(&restarted),
            epoch(&kept),
        );
        assert_eq!(
            restarted.b_restarted_at,
            [61_000],
            "seed {seed}: B restarted"
        );
        assert_eq!(epoch(&restarted), 2, "seed {seed}: the boot reissued");
        assert_eq!(epoch(&kept), 1, "seed {seed}: nothing else rotated");
    }
}

/// (m″) on the wire: after the reissue A binds B's fresh part B and the
/// Welcome's pair opens under it; the group message is delivered. A part B
/// from the future would be past A's ceiling (`bundle_part_b_future`).
#[test]
fn a_transfer_opens_on_the_epoch_reissued_after_the_clock_went_back() {
    let toml = scene_clock_back(true, true);
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: restarts at B={:?} delivered at={:?} epoch at B={} \
             part B future at A={} acks at B={:?} opened at B={}",
            out.b_restarted_at,
            out.delivered_at,
            b.own_prekey_epoch,
            a.bundle_part_b_future,
            out.b_data_other_at,
            b.pair_envelope_opened,
        );
        assert_eq!(out.delivered, 1, "seed {seed}: the message reached B");
        assert_eq!(
            b.own_prekey_epoch, 2,
            "seed {seed}: B serves the fresh epoch"
        );
        assert_eq!(
            a.bundle_part_b_future, 0,
            "seed {seed}: no part B from the future"
        );
    }
}

/// One hour, the step of (d)'s clock shifts past and short of the margin.
const HOUR_MS: i64 = 60 * 60 * 1000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// (d): the pair forms at the Welcome (30 s) and lives `T` = 21 days; A
/// stops sealing under it a day before. Every clock jumps to 19 d 23 h at
/// 100 s — m1 at 120 s rides the pair — and to 20 d 1 h at 200 s — m2 at
/// 220 s finds it too old. The relay jumps too: an announce stamped more
/// than an hour ahead of its clock is refused.
fn scene_old_pair() -> String {
    let shift = |at_ms: u64, by: i64| -> String {
        (0..3)
            .map(|node| {
                format!(
                    "[[schedule]]\nat_ms = {at_ms}\naction = \"clock_shift\"\nnode = {node}\nwall_shift_ms = {by}\n\n"
                )
            })
            .collect()
    };
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_older_than_t\"")
        .replace(
            "[[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
             [[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
            &format!(
                "{}[[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
                 {}[[schedule]]\nat_ms = 220000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
                shift(100_000, 20 * DAY_MS - HOUR_MS),
                shift(200_000, 20 * DAY_MS + HOUR_MS),
            ),
        )
        .replace("duration_ms = 240000", "duration_ms = 400000")
}

/// (d) A pair past its sealing age gives way to a new one with the next
/// send, and the old one opened what was sealed under it until then:
/// nothing is lost.
#[test]
fn a_pair_past_its_age_gives_way_to_a_new_one_with_nothing_lost() {
    let toml = scene_old_pair();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        let m1_frames: Vec<_> = out
            .a_lxmf_frames
            .iter()
            .filter(|(t, _)| (120_000..200_000).contains(t))
            .collect();
        println!(
            "seed {seed}: delivered at={:?} acks at B={:?} m1 frames={m1_frames:?} \
             epoch at B={} part B future at A={} opened at B={} unknown at B={} \
             pair_dead={} resent={} carried direct={}",
            out.delivered_at,
            out.b_data_other_at,
            b.own_prekey_epoch,
            a.bundle_part_b_future,
            b.pair_envelope_opened,
            b.pair_envelope_unknown_pair,
            a.pair_dead,
            a.pair_resent,
            a.pair_carry_sent_direct,
        );
        assert_eq!(out.delivered, 2, "seed {seed}: both messages, nothing lost");
        assert_eq!(
            m1_frames.len(),
            PROOFS_OF_ONE_MESSAGE,
            "seed {seed}: m1 single under the old pair"
        );
        assert_eq!(
            out.b_data_other_at
                .iter()
                .filter(|t| **t >= 220_000)
                .count(),
            1,
            "seed {seed}: m2 brought a new pair, acked once"
        );
        assert_eq!(
            (a.pair_dead, a.pair_resent),
            (0, 0),
            "seed {seed}: no resend"
        );
    }
}

/// (n): the group forms at 30 s; every clock jumps 8 days at 60 s and B
/// restarts at 61 s — the boot rotates to epoch 2, and B's next sync pushes
/// it onto the storage node. B goes offline at 120 s; every clock jumps to
/// 20 d 12 h at 130 s, past the use of the pair and of the epoch-1 part B A
/// pulled at the Welcome, while epoch 2 fits and its `valid_until` (8 d +
/// `T`) is behind every clock. A sends at 900 s, when the Link that carried
/// the Welcome is past the watchdog (`STALE_TIME + STALE_GRACE`); B comes
/// back at 1100 s. A keeps its path to B: paths age on the monotonic clock.
fn scene_bundle_at_the_node_only() -> String {
    let shift = |at_ms: u64, by: i64| -> String {
        (0..3)
            .map(|node| {
                format!(
                    "[[schedule]]\nat_ms = {at_ms}\naction = \"clock_shift\"\nnode = {node}\nwall_shift_ms = {by}\n\n"
                )
            })
            .collect()
    };
    format!(
        "schema_version = 1\nname = \"pair_bundle_at_the_node_only\"\nseed = 1\nnodes = 3\n\
         duration_ms = 1300000\n\n[topology]\nkind = \"line\"\n\n[link]\npreset = \"tcp_lan\"\n\n\
         [workload]\nkind = \"none\"\n\n[propagation]\nenabled = true\nnode = 1\nclients = [0, 2]\n\n\
         [[schedule]]\nat_ms = 30000\naction = \"group_create\"\nnode = 0\nmembers = [2]\nname = \"pair-scene\"\n\n\
         {}[[schedule]]\nat_ms = 61000\naction = \"node_restart\"\nnode = 2\n\n\
         [[schedule]]\nat_ms = 120000\naction = \"node_offline\"\nnode = 2\n\n\
         {}[[schedule]]\nat_ms = 900000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
         [[schedule]]\nat_ms = 1100000\naction = \"node_online\"\nnode = 2\n\n\
         [node_config]\nself_announce_interval_secs = 5\nrelay = [1]\npersonal_announce = true\nanswers_permanent = true\n",
        shift(60_000, 8 * DAY_MS),
        shift(130_000, 20 * DAY_MS + 12 * HOUR_MS),
    )
}

/// (n) B is offline past `T` and its current part B is held only by the
/// storage node: A takes it from the node's cache, and B gets the message
/// on return.
///
/// TASK-798: the pair has no meeting secret (contacts by announce), so the
/// carrying envelope would name B's permanent address and does not go onto
/// the node (it counts lost); the dead pair's resend brings the message.
/// Before 798 it waited on the node: `(1, 1)` carried there, no resend.
#[test]
fn a_bundle_held_only_by_the_node_reaches_a_peer_offline_past_t() {
    let toml = scene_bundle_at_the_node_only();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: delivered at={:?} restarts at B={:?} epoch at B={} cached asked={} \
             cached bound={} carried node={} carried direct={} carry lost={} part B future={} \
             queued={} wait dropped ttl={} pair dead={}",
            out.delivered_at,
            out.b_restarted_at,
            b.own_prekey_epoch,
            a.bundle_cached_asked,
            a.bundle_cached_bound,
            a.pair_carry_sent_node,
            a.pair_carry_sent_direct,
            a.pair_carry_lost,
            a.bundle_part_b_future,
            a.needs_bundle_queued,
            a.needs_bundle_dropped_ttl,
            a.pair_dead,
        );
        let [at] = out.delivered_at[..] else {
            panic!("seed {seed}: one delivery, got {:?}", out.delivered_at)
        };
        assert!(at >= 1_100_000, "seed {seed}: delivered when B is back");
        assert_eq!(
            (
                a.bundle_cached_bound,
                a.pair_carry_sent_node,
                a.pair_carry_lost
            ),
            (1, 0, 1),
            "seed {seed}: part B from the node's cache, no envelope under the \
             permanent address onto the node"
        );
        assert_eq!(
            b.own_prekey_epoch, 2,
            "seed {seed}: B never served a part B of its own after the restart"
        );
        assert_eq!(a.pair_dead, 1, "seed {seed}: the resend carried it");
    }
}

/// `FIRST-SEND-NEVER-ASKS-STORAGE-NODE`: A and B share no group, and A never
/// pulled B's bundle. B syncs with the storage node at start, which pushes
/// its bundle there, and goes offline at 60 s; A sends B its first 1-1 at
/// 120 s. The scene ends at 590 s, before B could come back at 600 s.
const SCENE_FIRST_SEND: &str = r#"
schema_version = 1
name = "first_send_bundle_at_the_node"
seed = 1
nodes = 3
duration_ms = 590000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[propagation]
enabled = true
node = 1
clients = [0, 2]

[[schedule]]
at_ms = 60000
action = "node_offline"
node = 2

[[schedule]]
at_ms = 120000
action = "send"
node = 0
peer = 2
payload_bytes = 64

[node_config]
self_announce_interval_secs = 5
relay = [1]
personal_announce = true
answers_permanent = true
"#;

/// A's first send to an offline B waits for B's bundle, so after the direct
/// pull stalls A asks the storage node, and the bundle binds while B is
/// still away.
#[test]
fn a_first_send_to_an_offline_peer_asks_the_storage_node() {
    for seed in 1..=3 {
        let out = run_scene(seed, SCENE_FIRST_SEND, |_| {});
        let a = &out.metrics[A as usize];
        println!(
            "seed {seed}: cached asked={} cached bound={} direct pulls={} pull timeouts={}+{} \
             offline no prekey={} node unreachable={} stored at the node={} delivered={}",
            a.bundle_cached_asked,
            a.bundle_cached_bound,
            a.pq_bundle_pull_started,
            a.pq_bundle_pull_timeout_handshake,
            a.pq_bundle_pull_timeout_transfer,
            a.offline_seal_no_prekey,
            a.offline_seal_node_unreachable,
            out.metrics[1].prop_ingest_stored,
            out.delivered_one_to_one,
        );
        assert!(
            a.bundle_cached_asked >= 1,
            "seed {seed}: the storage node was asked"
        );
        assert!(
            a.bundle_cached_bound >= 1,
            "seed {seed}: B's bundle bound before B came back"
        );
    }
}

/// (k): the Welcome at 30 s is A's first carrying envelope, and B, which
/// knows no bundle of A yet, holds it with its pair while it pulls A's
/// bundle; five group messages follow at 40–60 s, the scene to 120 s.
fn scene_held_pair() -> String {
    let five: String = (0..5)
        .map(|i| {
            format!(
                "[[schedule]]\nat_ms = {}\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
                40_000 + i * 5_000
            )
        })
        .collect();
    let sends = "[[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
                 [[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n";
    assert_eq!(SCENE_A.matches(sends).count(), 1, "scene (a) changed shape");
    SCENE_A
        .replace(
            "name = \"pair_over_relay\"",
            "name = \"pair_held_with_welcome\"",
        )
        .replace("duration_ms = 240000", "duration_ms = 120000")
        .replace(sends, &five)
}

/// (k) The pair B held with the Welcome is taken when the Welcome is
/// released: the five messages after it go single, under that pair.
#[test]
fn a_pair_held_with_the_welcome_is_taken_on_release() {
    let toml = scene_held_pair();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        let frames = out
            .a_lxmf_frames
            .iter()
            .filter(|(t, _)| *t >= 40_000)
            .count();
        println!(
            "seed {seed}: delivered={} held at B={} refused unverified at B={} acks single at B={} \
             carried direct={} carried node={} frames after 40 s={frames}",
            out.delivered,
            b.pair_held,
            b.pair_refused_unverified,
            b.pair_ack_sent_single,
            a.pair_carry_sent_direct,
            a.pair_carry_sent_node,
        );
        assert_eq!(out.delivered, 5, "seed {seed}");
        assert_eq!(b.pair_held, 1, "seed {seed}: the Welcome's pair held at B");
        assert_eq!(
            a.pair_carry_sent_direct + a.pair_carry_sent_node,
            1,
            "seed {seed}: only the Welcome carried, the messages went under its pair"
        );
    }
}

/// (o): the Welcome's ack is lost on R → A (no way B → A for a single
/// packet); A raises a Link to B at 60 s for a 1-1 message, other traffic;
/// group messages at 120 s and 150 s.
fn scene_ack_over_a_link() -> String {
    let anchor = "[[schedule]]\nat_ms = 120000\naction = \"group_send\"";
    assert_eq!(
        SCENE_A.matches(anchor).count(),
        1,
        "scene (a) changed shape"
    );
    SCENE_A
        .replace("name = \"pair_over_relay\"", "name = \"pair_ack_over_a_link\"")
        .replace(
            anchor,
            &format!(
                "[[schedule]]\nat_ms = 60000\naction = \"send\"\nnode = 0\npeer = 2\npayload_bytes = 64\n\n{anchor}"
            ),
        )
}

/// What the hooks of (g) and (o) take on the way to A to lose B's first ack:
/// B holds the first carry for A's bundle and sends its receipt that the
/// SPK lives first (TASK-236).
const RECEIPT_THEN_ACK: usize = 2;

/// (o) An ack lost on its first way rides the next Link A raises to B.
#[test]
fn a_lost_ack_rides_the_next_link_a_raises() {
    let toml = scene_ack_over_a_link();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |net| {
            net.drop_pkts_to_with_ctx(NodeId(A), PktCtx::DataOther, RECEIPT_THEN_ACK)
        });
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: delivered={} 1-1={} lost to A={} reack link at B={} acks at B: single={} \
             link={} at {:?}; confirmed at A={} carried direct={} node={} A frames={:?}",
            out.delivered,
            out.delivered_one_to_one,
            out.data_other_lost_to_a,
            b.pair_reack_sent_link,
            b.pair_ack_sent_single,
            b.pair_ack_sent_link,
            out.b_data_other_at,
            a.pair_ack_confirmed,
            a.pair_carry_sent_direct,
            a.pair_carry_sent_node,
            out.a_lxmf_frames,
        );
        assert_eq!(out.delivered, 2, "seed {seed}");
        assert_eq!(
            (out.data_other_lost_to_a, b.pair_alive_sent),
            (RECEIPT_THEN_ACK as u32, 1),
            "seed {seed}: the receipt and the ack lost"
        );
        assert_eq!(
            (b.pair_reack_sent_link, b.pair_ack_sent_single),
            (1, 1),
            "seed {seed}: the ack went again over A's Link, not as a packet"
        );
        assert_eq!(
            a.pair_carry_sent_direct + a.pair_carry_sent_node,
            2,
            "seed {seed}: nothing carried after the Link"
        );
    }
}

/// (p): scene (n) with four group messages of 60 000 B at 900–903 s in
/// place of one: 240 KB wait for B's part B, held only by the storage node.
/// Group meta has no scene action, and an app message is capped at 64 KiB.
fn scene_big_wait() -> String {
    let one =
        "[[schedule]]\nat_ms = 900000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n";
    let scene = scene_bundle_at_the_node_only();
    assert_eq!(scene.matches(one).count(), 1, "scene (n) changed shape");
    let four: String = (0..4)
        .map(|i| {
            format!(
                "[[schedule]]\nat_ms = {}\naction = \"group_send\"\nnode = 0\npayload_bytes = 60000\n\n",
                900_000 + i * 1_000
            )
        })
        .collect();
    scene.replace(one, &four).replace(
        "name = \"pair_bundle_at_the_node_only\"",
        "name = \"pair_big_wait\"",
    )
}

/// (p) 240 KB wait for a peer whose part B only the storage node holds: all
/// of it is delivered after the bind, none dropped by the byte ceiling.
///
/// TASK-798: as in (n), no meeting secret, so none of the four carrying
/// envelopes goes onto the node (each counts lost; before 798, none was).
#[test]
fn a_big_wait_for_a_node_held_bundle_is_delivered_whole() {
    let toml = scene_big_wait();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        println!(
            "seed {seed}: delivered at={:?} queued={} released={} dropped cap={} ttl={} \
             cached bound={} carried node={} direct={} carry lost={}",
            out.delivered_at,
            a.needs_bundle_queued,
            a.needs_bundle_released,
            a.needs_bundle_dropped_cap,
            a.needs_bundle_dropped_ttl,
            a.bundle_cached_bound,
            a.pair_carry_sent_node,
            a.pair_carry_sent_direct,
            a.pair_carry_lost,
        );
        assert_eq!(out.delivered, 4, "seed {seed}: all four, after the bind");
        assert!(
            out.delivered_at.iter().all(|t| *t >= 1_100_000),
            "seed {seed}: when B is back"
        );
        assert_eq!(a.needs_bundle_dropped_cap, 0, "seed {seed}");
        assert_eq!(
            (
                a.bundle_cached_bound,
                a.pair_carry_sent_node,
                a.pair_carry_lost
            ),
            (1, 0, 4),
            "seed {seed}"
        );
    }
}

/// (m): B loses its slots at 60 s — a restart without the pair and prekey
/// sidecars, so it issues a fresh epoch — while A and the storage node
/// hold its old part B; A sends four group messages after.
fn scene_lost_slots() -> String {
    "schema_version = 1\nname = \"pair_lost_slots\"\nseed = 1\nnodes = 3\n\
     duration_ms = 900000\n\n[topology]\nkind = \"line\"\n\n[link]\npreset = \"tcp_lan\"\n\n\
     [workload]\nkind = \"none\"\n\n[propagation]\nenabled = true\nnode = 1\nclients = [0, 2]\n\n\
     [[schedule]]\nat_ms = 30000\naction = \"group_create\"\nnode = 0\nmembers = [2]\nname = \"pair-scene\"\n\n\
     [[schedule]]\nat_ms = 60000\naction = \"node_restart\"\nnode = 2\nforget_pairs = true\nforget_prekeys = true\n\n\
     [[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
     [[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
     [[schedule]]\nat_ms = 180000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
     [[schedule]]\nat_ms = 240000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
     [node_config]\nself_announce_interval_secs = 5\nrelay = [1]\npersonal_announce = true\nanswers_permanent = true\n"
        .to_string()
}

/// (m): the pair B forgot dies, its resend goes as a transfer on the SPK A
/// still holds, and B cannot open it; after two such transfers unacked
/// with B alive, A takes the SPK as stale, pulls part B from B and the four
/// messages land.
#[test]
fn a_peer_that_lost_its_slots_is_reached_through_part_b_from_itself() {
    let toml = scene_lost_slots();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        let b = &out.metrics[B as usize];
        println!(
            "seed {seed}: delivered at={:?} epoch at B={} spk stale={} pair dead={} resent={} \
             carried direct={} node={} cached asked={} queued={} released={} acks at B={} \
             unknown pair at B={}",
            out.delivered_at,
            b.own_prekey_epoch,
            a.pair_spk_stale,
            a.pair_dead,
            a.pair_resent,
            a.pair_carry_sent_direct,
            a.pair_carry_sent_node,
            a.bundle_cached_asked,
            a.needs_bundle_queued,
            a.needs_bundle_released,
            b.pair_ack_sent_single,
            b.pair_envelope_unknown_pair,
        );
        assert_eq!(out.delivered, 4, "seed {seed}: all four land");
        assert_eq!(a.pair_spk_stale, 1, "seed {seed}: the old SPK found stale");
        assert_eq!(
            a.bundle_cached_asked, 0,
            "seed {seed}: part B came from B, not from the node's copy"
        );
    }
}

/// Twenty hours, within `PAIR_CLOCK_SKEW` (24 h) of the scene's clock.
const TWENTY_HOURS_MS: i64 = 20 * 60 * 60 * 1000;

/// (m′): B backs up its slots at 20 s; its clock runs 20 h ahead from 21 s,
/// and at 22 s it loses its slots and issues a fresh epoch on that clock —
/// part B with a `valid_until` 20 h past the scene's, which A binds when it
/// creates the group at 30 s and the storage node takes from B's push. At
/// 60 s the clock is put right, and at 61 s B starts from the backup: the
/// older slots, and no pair (the backup predates it). A sends four group
/// messages after.
fn scene_rolled_back_slots() -> String {
    format!(
        "schema_version = 1\nname = \"pair_rolled_back_slots\"\nseed = 1\nnodes = 3\n\
         duration_ms = 900000\n\n[topology]\nkind = \"line\"\n\n[link]\npreset = \"tcp_lan\"\n\n\
         [workload]\nkind = \"none\"\n\n[propagation]\nenabled = true\nnode = 1\nclients = [0, 2]\n\n\
         [[schedule]]\nat_ms = 0\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = 0\n\n\
         [[schedule]]\nat_ms = 20000\naction = \"node_restart\"\nnode = 2\nbackup_prekeys = true\n\n\
         [[schedule]]\nat_ms = 21000\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = {TWENTY_HOURS_MS}\n\n\
         [[schedule]]\nat_ms = 22000\naction = \"node_restart\"\nnode = 2\nforget_prekeys = true\n\n\
         [[schedule]]\nat_ms = 30000\naction = \"group_create\"\nnode = 0\nmembers = [2]\nname = \"pair-scene\"\n\n\
         [[schedule]]\nat_ms = 60000\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = 0\n\n\
         [[schedule]]\nat_ms = 61000\naction = \"node_restart\"\nnode = 2\nforget_pairs = true\nrestore_prekeys = true\n\n\
         [[schedule]]\nat_ms = 120000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
         [[schedule]]\nat_ms = 150000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
         [[schedule]]\nat_ms = 180000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
         [[schedule]]\nat_ms = 240000\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n\
         [node_config]\nself_announce_interval_secs = 5\nrelay = [1]\npersonal_announce = true\nanswers_permanent = true\n"
    )
}

/// (m′): B came back from a backup with slots older than the part B A
/// holds, whose `valid_until` is the larger. A's transfers on that SPK
/// do not open; after two unacked with B alive, A pulls part B from B with
/// its challenge, and B's older part B replaces the held one, as only a
/// part B issued for this pull may — the four messages land.
#[test]
fn a_peer_restored_from_a_backup_is_reached_through_its_older_part_b() {
    let toml = scene_rolled_back_slots();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let a = &out.metrics[A as usize];
        println!(
            "seed {seed}: delivered at={:?} restarts at B={:?} spk stale={} rollback refused={} \
             future refused={} cached asked={} cached bound={} pair dead={}",
            out.delivered_at,
            out.b_restarted_at,
            a.pair_spk_stale,
            a.bundle_part_b_rollback,
            a.bundle_part_b_future,
            a.bundle_cached_asked,
            a.bundle_cached_bound,
            a.pair_dead,
        );
        assert_eq!(
            out.b_restarted_at,
            [20_000, 22_000, 61_000],
            "seed {seed}: B backed up, lost and restored its slots"
        );
        assert_eq!(
            a.bundle_part_b_future, 0,
            "seed {seed}: 20 h is within the skew"
        );
        assert_eq!(out.delivered, 4, "seed {seed}: all four land");
        assert_eq!(
            a.pair_spk_stale, 1,
            "seed {seed}: the newer SPK found stale"
        );
        assert_eq!(
            a.bundle_part_b_rollback, 0,
            "seed {seed}: the older part B came with A's challenge"
        );
    }
}

/// The third node of (m′)'s push half: it asks the storage node about B.
const C: u32 = 3;

/// (m′), the push half: B's slots go as in [`scene_rolled_back_slots`],
/// with the storage node R(1) a hub (`star`) and no group of A's. Each
/// start of B pushes its part B to R: the one 20 h ahead at 22 s, the older
/// one from the backup at 61 s. B goes offline at 120 s, C(3), new to B,
/// creates a group with it at 150 s and so takes B's bundle from R's cache;
/// B is back at 400 s, and C sends at 600 s.
fn scene_rolled_back_push() -> String {
    format!(
        "schema_version = 1\nname = \"pair_rolled_back_push\"\nseed = 1\nnodes = 4\n\
         duration_ms = 900000\n\n[topology]\nkind = \"star\"\nhub = 1\n\n[link]\npreset = \"tcp_lan\"\n\n\
         [workload]\nkind = \"none\"\n\n[propagation]\nenabled = true\nnode = 1\nclients = [0, 2, 3]\n\n\
         [[schedule]]\nat_ms = 0\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = 0\n\n\
         [[schedule]]\nat_ms = 20000\naction = \"node_restart\"\nnode = 2\nbackup_prekeys = true\n\n\
         [[schedule]]\nat_ms = 21000\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = {TWENTY_HOURS_MS}\n\n\
         [[schedule]]\nat_ms = 22000\naction = \"node_restart\"\nnode = 2\nforget_prekeys = true\n\n\
         [[schedule]]\nat_ms = 60000\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = 0\n\n\
         [[schedule]]\nat_ms = 61000\naction = \"node_restart\"\nnode = 2\nrestore_prekeys = true\n\n\
         [[schedule]]\nat_ms = 120000\naction = \"node_offline\"\nnode = 2\n\n\
         [[schedule]]\nat_ms = 150000\naction = \"group_create\"\nnode = 3\nmembers = [2]\nname = \"push-scene\"\n\n\
         [[schedule]]\nat_ms = 400000\naction = \"node_online\"\nnode = 2\n\n\
         [[schedule]]\nat_ms = 600000\naction = \"group_send\"\nnode = 3\npayload_bytes = 72\n\n\
         [node_config]\nself_announce_interval_secs = 5\nrelay = [1]\npersonal_announce = true\nanswers_permanent = true\n"
    )
}

/// (m′), the push half: B's push from the backup replaces the row R took
/// from its push 20 h ahead, though its `valid_until` is the smaller, as
/// only the owner's push may; C binds the older part B from R, its first
/// transfer on that SPK opens at B, and the message lands.
#[test]
fn a_restored_peers_push_replaces_the_storage_nodes_newer_row() {
    let toml = scene_rolled_back_push();
    for seed in 1..=3 {
        let out = run_scene(seed, &toml, |_| {});
        let c = &out.metrics[C as usize];
        println!(
            "seed {seed}: delivered at={:?} restarts at B={:?} C: cached asked={} cached bound={} \
             spk stale={} pair dead={} rollback refused={} future refused={} B: opened={}",
            out.delivered_at,
            out.b_restarted_at,
            c.bundle_cached_asked,
            c.bundle_cached_bound,
            c.pair_spk_stale,
            c.pair_dead,
            c.bundle_part_b_rollback,
            c.bundle_part_b_future,
            out.metrics[B as usize].pair_envelope_opened,
        );
        assert_eq!(
            out.b_restarted_at,
            [20_000, 22_000, 61_000],
            "seed {seed}: B backed up, lost and restored its slots"
        );
        assert_eq!(
            c.bundle_cached_bound, 1,
            "seed {seed}: C took B's bundle from R"
        );
        assert_eq!(c.pair_spk_stale, 0, "seed {seed}: the SPK C bound is B's");
        assert_eq!(out.delivered, 1, "seed {seed}: C's message lands");
    }
}

/// Members of scene (e) in the gate: more than the owner answers about
/// itself per previous hop in one window (`DEFAULT_BUNDLE_SERVE_SELF_PER_HOP`
/// = 16).
const NEW_MEMBERS: u32 = 20;

/// Members of scene (e) at the scale of the spec (§10).
const NEW_MEMBERS_FULL: u32 = 100;

/// When A creates the group in scene (e); the bytes count from here.
const NEW_MEMBERS_CREATE_MS: u64 = 60_000;

/// Scene (e): A(0) creates a group of `members` nodes new to it, all behind
/// one relay and storage node R(1) (`star`, hub 1), and sends one message
/// at `send_at_ms`. Every member pulls A's bundle through R, so A's own
/// answers share one hop's budget. Without `group` nothing is scheduled:
/// the arm whose bytes are the scene's background.
struct NewMembersScene {
    members: u32,
    send_at_ms: u64,
    duration_ms: u64,
    group: bool,
}

impl NewMembersScene {
    fn toml(&self) -> String {
        let members = (2..self.members + 2)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let schedule = if self.group {
            format!(
                "[[schedule]]\nat_ms = {NEW_MEMBERS_CREATE_MS}\naction = \"group_create\"\nnode = 0\n\
                 members = [{members}]\nname = \"pair-scene\"\n\n\
                 [[schedule]]\nat_ms = {}\naction = \"group_send\"\nnode = 0\npayload_bytes = 72\n\n",
                self.send_at_ms,
            )
        } else {
            String::new()
        };
        format!(
            "schema_version = 1\nname = \"pair_new_members\"\nseed = 1\nnodes = {}\n\
             duration_ms = {}\n\n[topology]\nkind = \"star\"\nhub = 1\n\n[link]\npreset = \"tcp_lan\"\n\n\
             [workload]\nkind = \"none\"\n\n[propagation]\nenabled = true\nnode = 1\nclients = [0, {members}]\n\n\
             {schedule}[node_config]\nself_announce_interval_secs = 30\nrelay = [1]\npersonal_announce = true\nanswers_permanent = true\n",
            self.members + 2,
            self.duration_ms,
        )
    }
}

/// What one run of scene (e) showed.
struct NewMembersOutcome {
    /// Members that received the message.
    delivered: u32,
    /// The last second a member was added at A, and the last second a
    /// member received the message.
    last_added_s: Option<u64>,
    last_delivered_s: Option<u64>,
    /// Members that joined, and the epoch each member and A stand at last.
    joined: u32,
    received: std::collections::BTreeSet<u32>,
    epochs: std::collections::BTreeMap<u32, u64>,
    invites_failed: u32,
    metrics: Vec<MetricsSnapshot>,
    bytes: EdgeBytes,
}

/// Bytes delivered (`ok`) since [`NEW_MEMBERS_CREATE_MS`], by mechanism,
/// counted per edge from the trace and not `bytes_on_wire` (memory
/// `reference_sim_bytes_on_wire_per_delivery`). A has one neighbour, R, so
/// what A sends is what A puts on the air; what reaches A also holds what
/// R broadcasts to every neighbour.
#[derive(Default)]
struct EdgeBytes {
    from_a: std::collections::BTreeMap<Option<PktCtx>, u64>,
    to_a: std::collections::BTreeMap<Option<PktCtx>, u64>,
    /// A's LXMF frames by the minute of the scene.
    a_lxmf_by_minute: std::collections::BTreeMap<u64, u64>,
    every_edge: u64,
    /// From this stamp on, packets into each node by outcome.
    late_from_ms: u64,
    late_to: std::collections::BTreeMap<(u32, String), u64>,
}

impl EdgeBytes {
    fn add(&mut self, rec: TraceRecord) {
        if let TraceEvent::Pkt {
            to, outcome, ctx, ..
        } = &rec.event
        {
            if rec.t >= self.late_from_ms {
                *self
                    .late_to
                    .entry((*to, format!("{outcome:?}/{ctx:?}")))
                    .or_default() += 1;
            }
        }
        let TraceEvent::Pkt {
            from,
            to,
            bytes,
            ctx,
            outcome: PktOutcome::Ok,
            ..
        } = rec.event
        else {
            return;
        };
        if rec.t < NEW_MEMBERS_CREATE_MS {
            return;
        }
        self.every_edge += bytes;
        if from == A {
            *self.from_a.entry(ctx).or_default() += bytes;
            if ctx == Some(PktCtx::Lxmf) {
                *self.a_lxmf_by_minute.entry(rec.t / 60_000).or_default() += 1;
            }
        }
        if to == A {
            *self.to_a.entry(ctx).or_default() += bytes;
        }
    }

    fn sent_by_a(&self) -> u64 {
        self.from_a.values().sum()
    }
}

fn run_new_members(scene: &NewMembersScene) -> NewMembersOutcome {
    let loaded = load_scenario_str(&scene.toml()).expect("scene parses");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
            let mut run = spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
            run.set_trace(trace_tx);
            let mut received = std::collections::BTreeSet::new();
            let mut last_added_s = None;
            let mut last_delivered_s = None;
            let mut joined = std::collections::BTreeSet::new();
            let mut epochs = std::collections::BTreeMap::new();
            let mut invites_failed = 0;
            // The trace is tallied as it comes: at 100 members a run holds
            // gigabytes of it.
            let mut bytes = EdgeBytes {
                late_from_ms: scene.send_at_ms,
                ..EdgeBytes::default()
            };
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                loop {
                    tokio::select! {
                        event = run.next_event() => {
                            let Some((who, at, ev)) = event else { break };
                            match ev {
                                NodeEvent::GroupMessageReceived { .. } => {
                                    received.insert(who.0);
                                    last_delivered_s = Some(at / 1000);
                                }
                                NodeEvent::GroupMemberAdded { new_epoch, .. } if who.0 == A => {
                                    last_added_s = Some(at / 1000);
                                    epochs.insert(who.0, new_epoch);
                                }
                                NodeEvent::GroupCreated { .. } if who.0 != A => {
                                    joined.insert(who.0);
                                }
                                NodeEvent::GroupCommitApplied { new_epoch, .. } => {
                                    epochs.insert(who.0, new_epoch);
                                }
                                NodeEvent::GroupMemberInviteFailed { .. } => invites_failed += 1,
                                _ => {}
                            }
                        }
                        Some(rec) = trace_rx.recv() => bytes.add(rec),
                    }
                }
            })
            .await;
            let report = run.shutdown().await;
            while let Ok(rec) = trace_rx.try_recv() {
                bytes.add(rec);
            }
            NewMembersOutcome {
                delivered: received.len() as u32,
                last_added_s,
                last_delivered_s,
                joined: joined.len() as u32,
                received: received.clone(),
                epochs,
                invites_failed,
                metrics: report.node_metrics,
                bytes,
            }
        })
}

/// The bounds both scales of (e) hold: every member received the message,
/// A dropped no wait for a bundle, the storage node gave bundles out, and
/// nobody pulls the bundles of members it has nothing for.
fn assert_new_members(members: u32, out: &NewMembersOutcome) {
    let a = &out.metrics[A as usize];
    let others = &out.metrics[2..];
    let pulls = others.iter().map(|m| m.pq_bundle_pull_started);
    let cached_bound: u64 = others.iter().map(|m| m.bundle_cached_bound).sum();
    let busy_sent: u64 = others.iter().map(|m| m.bundle_busy_sent).sum();
    let forwarded: u64 = others.iter().map(|m| m.welcome_relay_forwarded).sum();
    let pulls_total: u64 = pulls.clone().sum();
    println!(
        "members={members} delivered={} last added={:?} s last delivered={:?} s \
         A busy sent={} queued={} dropped ttl={} cap={} overflow={} \
         members: pulls max={:?} total={pulls_total} welcome forwards={forwarded} \
         cached bound={cached_bound} busy sent={busy_sent}",
        out.delivered,
        out.last_added_s,
        out.last_delivered_s,
        a.bundle_busy_sent,
        a.needs_bundle_queued,
        a.needs_bundle_dropped_ttl,
        a.needs_bundle_dropped_cap,
        a.opportunistic_dropped_overflow,
        pulls.clone().max(),
    );
    for (ctx, b) in &out.bytes.from_a {
        let back = out.bytes.to_a.get(ctx).copied().unwrap_or(0);
        println!("{ctx:?}: from A {b} B, to A {back} B");
    }
    println!(
        "from A {} B ({} B per member), every edge {} B; A's LXMF frames by minute {:?}",
        out.bytes.sent_by_a(),
        out.bytes.sent_by_a() / u64::from(members),
        out.bytes.every_edge,
        out.bytes.a_lxmf_by_minute,
    );
    let a_epoch = out.epochs.get(&A).copied();
    let behind: Vec<_> = out
        .epochs
        .iter()
        .filter(|(_, e)| Some(**e) != a_epoch)
        .collect();
    println!(
        "joined={} invites failed={} A epoch={a_epoch:?} members behind A ({}): {behind:?}",
        out.joined,
        out.invites_failed,
        behind.len(),
    );
    let sum = |f: fn(&MetricsSnapshot) -> u64| -> u64 { others.iter().map(f).sum() };
    println!(
        "A: no path={} released={} carry waiting={} direct={} node={} lost={} unproven={} dead={} resent={}; \
         members: opened={} unknown pair={} source mismatch={} decrypt failed \
         past={} future={} epoch={} other={} unknown group={} catch-up wrong dest={} stale={}",
        a.group_fanout_no_path,
        a.needs_bundle_released,
        a.pair_carry_waiting,
        a.pair_carry_sent_direct,
        a.pair_carry_sent_node,
        a.pair_carry_lost,
        a.pair_unproven_bytes,
        a.pair_dead,
        a.pair_resent,
        sum(|m| m.pair_envelope_opened),
        sum(|m| m.pair_envelope_unknown_pair),
        sum(|m| m.pair_envelope_source_mismatch),
        sum(|m| m.group_decrypt_failed_past),
        sum(|m| m.group_decrypt_failed_future),
        sum(|m| m.group_decrypt_failed_epoch),
        sum(|m| m.group_decrypt_failed_other),
        sum(|m| m.group_msg_unknown_group),
        sum(|m| m.group_catchup_wrong_dest),
        sum(|m| m.group_catchup_stale),
    );
    let missed: Vec<u32> = (0..out.metrics.len() as u32)
        .filter(|n| *n != A && *n != 1 && !out.received.contains(n))
        .collect();
    println!("missed ({}): {missed:?}", missed.len());
    for n in missed.iter().chain(out.received.iter().take(3)) {
        let late: Vec<_> = out
            .bytes
            .late_to
            .iter()
            .filter(|((to, _), _)| to == n)
            .map(|((_, outcome), count)| format!("{outcome}={count}"))
            .collect();
        println!("into {n} after the send: {late:?}");
    }
    for n in missed.iter().take(3).chain(out.received.iter().take(3)) {
        let m = &out.metrics[*n as usize];
        println!(
            "node {n}: rx={} dropped={} transport dropped={} not our dest={} no session={} opened={} unknown pair={}",
            m.rx,
            m.dropped,
            m.transport_dropped_frames,
            m.data_dropped_not_our_dest,
            m.link_data_dropped_no_session,
            m.pair_envelope_opened,
            m.pair_envelope_unknown_pair,
        );
    }
    // Which counters tell the members who missed from those who received.
    let fields = |n: &u32| match serde_json::to_value(out.metrics[*n as usize]) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    let mean = |nodes: &[u32], key: &str| -> f64 {
        let total: f64 = nodes
            .iter()
            .map(|n| fields(n).get(key).and_then(|v| v.as_f64()).unwrap_or(0.0))
            .sum();
        total / nodes.len().max(1) as f64
    };
    let got: Vec<u32> = out.received.iter().copied().collect();
    for key in fields(&2).keys().filter(|_| !missed.is_empty()) {
        let (m, g) = (mean(&missed, key), mean(&got, key));
        if (m - g).abs() > 0.5 && (m - g).abs() > 0.2 * m.max(g) {
            println!("metric {key}: missed {m:.1}, received {g:.1}");
        }
    }
    assert_eq!(out.delivered, members, "every member received the message");
    assert_eq!(a.needs_bundle_dropped_ttl + a.needs_bundle_dropped_cap, 0);
    assert_eq!(a.opportunistic_dropped_overflow, 0);
    assert!(cached_bound > 0, "the storage node gave bundles out");
    assert!(
        pulls.clone().all(|n| n <= u64::from(members) + 1),
        "a pull per other node at most: {:?}",
        pulls.collect::<Vec<_>>()
    );
    // TASK-234: only the named forwarders forward, at most k per join; each
    // forward costs at most a pull on either side, plus A's bundle and one
    // spare per member. Measured 2026-10-05 on 20: 54 forwards, 144 pulls;
    // with every member forwarding (the check in arm (4b) off), 190 and 404.
    let k = min_node::WELCOME_FORWARDERS as u64;
    let joins = u64::from(members);
    assert!(
        forwarded <= k * joins,
        "{forwarded} Welcome forwards for {joins} joins"
    );
    assert!(
        pulls_total <= (2 * k + 2) * joins,
        "{pulls_total} pulls for {joins} joins"
    );
}

/// (e) in the gate: the members past A's budget answered busy take A's
/// bundle from the storage node, nobody restarts a pull its owner said busy
/// to, and nobody pulls the bundles of members it has nothing for: the
/// message reaches all [`NEW_MEMBERS`], with each member starting at most
/// one pull per other node.
#[test]
fn new_members_past_the_owners_busy_take_its_bundle_from_the_storage_node() {
    let out = run_new_members(&NewMembersScene {
        members: NEW_MEMBERS,
        send_at_ms: 300_000,
        duration_ms: 400_000,
        group: true,
    });
    assert_new_members(NEW_MEMBERS, &out);
}

/// (e) at the spec's scale, [`NEW_MEMBERS_FULL`] members: the same bounds,
/// and the bytes of the first contact against §7.2's estimate — what A
/// sends, less the arm without the group.
///
/// Green on 2026-10-05 after TASK-256 (sends past the peer caps wait, and a
/// new cut of group meta takes a full pool's place from whoever holds the
/// most) and TASK-259 (a commit from a past epoch is acked again). Before
/// them, 86 to 92 of 100. The add-member burst still costs O(N³): that goes
/// with Sender Keys (TASK-257). A run takes about 6 minutes in release.
#[test]
#[ignore = "stand, about 6 minutes in release; the gate holds the bounds on NEW_MEMBERS"]
fn a_hundred_new_members_take_the_bundles_from_the_storage_node() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .try_init();
    let scene = |group| NewMembersScene {
        members: NEW_MEMBERS_FULL,
        send_at_ms: 600_000,
        duration_ms: 720_000,
        group,
    };
    let base = run_new_members(&scene(false));
    let out = run_new_members(&scene(true));
    let members = u64::from(NEW_MEMBERS_FULL);
    println!(
        "without the group: from A {} B, every edge {} B; less that, from A {} B per member",
        base.bytes.sent_by_a(),
        base.bytes.every_edge,
        out.bytes.sent_by_a().saturating_sub(base.bytes.sent_by_a()) / members,
    );
    assert_eq!(base.delivered, 0, "the arm without the group sends nothing");
    assert_new_members(NEW_MEMBERS_FULL, &out);
}

/// The serve window of the (e) halves, shrunk from the default to the
/// scale of the scene.
const SERVE_WINDOW_MS: u64 = 60_000;

/// One (e) half: `writers` clients of the storage node R(1) (`star`, hub
/// 1; node 0, then 2, 3, …) each create a group of the same `members`
/// members — node 0 at `first_at_ms`, the rest at 60 s — and send to it at
/// `send_at_ms`; every node is a client of R. A member joins once the
/// writer holds its bundle, and a message sent before that is not held for
/// it (no pre-join hold), so the wait is the Welcome's. Every owner answers
/// "busy" about itself (`self_per_hop = 0`), so each bundle comes from R's
/// cache, within the limits `serve` (a `[node_config.bundle_serve]` body)
/// adds.
struct ServeScene<'a> {
    writers: u32,
    members: u32,
    first_at_ms: u64,
    send_at_ms: u64,
    duration_ms: u64,
    serve: &'a str,
}

impl ServeScene<'_> {
    fn writer_ids(&self) -> Vec<u32> {
        (0..self.writers)
            .map(|w| if w == 0 { 0 } else { w + 1 })
            .collect()
    }

    fn toml(&self) -> String {
        let first_member = self.writers + 1;
        let members = (first_member..first_member + self.members)
            .map(|m| m.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let mut schedule = String::new();
        for w in self.writer_ids() {
            let at_ms = if w == 0 { self.first_at_ms } else { 60_000 };
            schedule += &format!(
                "[[schedule]]\nat_ms = {at_ms}\naction = \"group_create\"\nnode = {w}\n\
                 members = [{members}]\nname = \"serve-{w}\"\n\n\
                 [[schedule]]\nat_ms = {}\naction = \"group_send\"\nnode = {w}\npayload_bytes = 64\n\n",
                self.send_at_ms,
            );
        }
        let nodes = first_member + self.members;
        let clients = (0..nodes)
            .filter(|&n| n != 1)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "schema_version = 1\nname = \"pair_serve\"\nseed = 1\nnodes = {nodes}\n\
             duration_ms = {}\n\n[topology]\nkind = \"star\"\nhub = 1\n\n[link]\npreset = \"tcp_lan\"\n\n\
             [workload]\nkind = \"none\"\n\n[propagation]\nenabled = true\nnode = 1\nclients = [{clients}]\n\n\
             {schedule}[node_config]\nself_announce_interval_secs = 30\nrelay = [1]\npersonal_announce = true\nanswers_permanent = true\n\n\
             [node_config.bundle_serve]\nwindow_secs = {}\nself_per_hop = 0\n{}",
            self.duration_ms,
            SERVE_WINDOW_MS / 1000,
            self.serve,
        )
    }
}

/// Members of the multi-window half.
const SERVE_MEMBERS: u32 = 12;

/// What one run of an (e) half showed.
struct ServeOutcome {
    /// When a member received a group's message, and the writer of that
    /// group (the scene marks each message `g-<writer>-…`).
    delivered_at: Vec<(u64, u32)>,
    /// The same deliveries as (member, writer).
    received: Vec<(u32, u32)>,
    /// Per writer: the second of every bundle it bound from R's cache.
    binds_at: Vec<Vec<u64>>,
    /// Per writer: the members it added to its group.
    joined: Vec<usize>,
    metrics: Vec<MetricsSnapshot>,
}

/// The writer a scene's group message names: `g-<writer>-<at>` from
/// `ScheduledAction::GroupSend`.
fn marked_writer(plaintext: &[u8]) -> u32 {
    let text = String::from_utf8_lossy(plaintext);
    text.strip_prefix("g-")
        .and_then(|rest| rest.split('-').next())
        .and_then(|w| w.parse().ok())
        .expect("a scene's group message")
}

/// One run of a [`ServeScene`] at `seed`, reading every second how many
/// bundles each of `writers` bound from the storage node's cache.
fn run_serve(seed: u64, toml: &str, writers: &[u32]) -> ServeOutcome {
    use std::sync::atomic::Ordering;
    let mut loaded = load_scenario_str(toml).expect("scene parses");
    loaded.scenario.seed = seed;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
            let mut run = spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            let watched = writers
                .iter()
                .map(|&w| run.nodes[w as usize].metrics.clone())
                .collect::<Vec<_>>();
            let mut seen = vec![0u64; writers.len()];
            let mut binds_at = vec![Vec::new(); writers.len()];
            let mut delivered_at = Vec::new();
            let mut received = Vec::new();
            let mut joined = vec![0; writers.len()];
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            let deadline = Duration::from_millis(loaded.scenario.duration_ms);
            let _ = tokio::time::timeout(deadline, async {
                loop {
                    tokio::select! {
                        ev = run.next_event() => match ev {
                            Some((who, at, NodeEvent::GroupMessageReceived { plaintext, .. })) => {
                                let writer = marked_writer(&plaintext);
                                delivered_at.push((at, writer));
                                received.push((who.0, writer));
                            }
                            Some((who, _, NodeEvent::GroupMemberAdded { .. })) => {
                                if let Some(w) = writers.iter().position(|&w| w == who.0) {
                                    joined[w] += 1;
                                }
                            }
                            Some(_) => {}
                            None => break,
                        },
                        _ = tick.tick() => {
                            let now = run.net.now_ms();
                            for (w, metrics) in watched.iter().enumerate() {
                                let bound = metrics.bundle_cached_bound.load(Ordering::Relaxed);
                                for _ in seen[w]..bound {
                                    binds_at[w].push(now);
                                }
                                seen[w] = bound;
                            }
                        }
                    }
                }
            })
            .await;
            let report = run.shutdown().await;
            ServeOutcome {
                delivered_at,
                received,
                binds_at,
                joined,
                metrics: report.node_metrics,
            }
        })
}

/// (e), the multi-window half: a writer's client budget holds two bundles
/// a window, so the bundles of its twelve members take R at least three
/// windows — the first bind and the last are two windows apart or more,
/// which no alignment of fixed windows fits in two. Every bind comes after
/// the group is created, no Welcome held for a bundle is dropped, and every
/// member receives the message.
#[test]
fn a_writer_past_its_client_budget_takes_the_bundles_over_several_windows() {
    let toml = ServeScene {
        writers: 1,
        members: SERVE_MEMBERS,
        first_at_ms: 60_000,
        send_at_ms: 400_000,
        duration_ms: 900_000,
        serve: "client_bytes = 21000\n",
    }
    .toml();
    for seed in 1..=3 {
        let out = run_serve(seed, &toml, &[A]);
        let a = &out.metrics[A as usize];
        let binds = &out.binds_at[0];
        println!(
            "seed {seed}: binds at={binds:?} delivered at={:?} queued={} busy heard={} \
             cached asked={} dropped ttl={} cap={} r served={} pulls started={} bound={} \
             mls encrypted={} dropped group={} member={} opp released={} expired={}",
            out.delivered_at,
            a.needs_bundle_queued,
            a.bundle_busy_heard,
            a.bundle_cached_asked,
            a.needs_bundle_dropped_ttl,
            a.needs_bundle_dropped_cap,
            out.metrics[1].pq_bundle_request_served,
            a.pq_bundle_pull_started,
            a.pq_bundle_pull_bound,
            a.group_mls_encrypted,
            a.needs_bundle_dropped_group,
            a.needs_bundle_dropped_member,
            a.opportunistic_released,
            a.opportunistic_dropped_expired,
        );
        assert!(
            binds[0] >= 60_000,
            "seed {seed}: no bundle before the group"
        );
        assert!(
            binds.len() >= SERVE_MEMBERS as usize,
            "seed {seed}: every member's bundle from R"
        );
        assert!(
            binds[binds.len() - 1] - binds[0] >= 2 * SERVE_WINDOW_MS,
            "seed {seed}: the binds span three windows: {binds:?}"
        );
        assert_eq!(a.needs_bundle_dropped_ttl + a.needs_bundle_dropped_cap, 0);
        assert_eq!(
            (a.opportunistic_released, a.opportunistic_dropped_expired),
            (u64::from(SERVE_MEMBERS), 0),
            "seed {seed}: every Welcome held for its bundle went out"
        );
        assert_eq!(
            out.delivered_at.len(),
            SERVE_MEMBERS as usize,
            "seed {seed}"
        );
    }
}

/// The longest wait of a writer for its next bundle while it waited: from
/// `from_ms` to its first bind, then between binds.
fn longest_gap(from_ms: u64, binds: &[u64]) -> u64 {
    std::iter::once(from_ms)
        .chain(binds.iter().copied())
        .collect::<Vec<_>>()
        .windows(2)
        .map(|pair| pair[1] - pair[0])
        .max()
        .unwrap_or(u64::MAX)
}

/// (e), the sybil half: eight writers ask R for bundles from 60 s, two
/// bundles a window each (`client_bytes`), the whole ceiling between them
/// (`node_bytes` holds 16). An honest writer arriving at 150 s gets a bundle
/// in every window it waits — its next bind never comes later than one
/// window and the few seconds a bind takes — and its members receive its
/// message.
#[test]
fn an_honest_writer_gets_its_share_among_eight_that_ask_without_end() {
    let scene = ServeScene {
        writers: 9,
        members: 6,
        first_at_ms: 150_000,
        send_at_ms: 1_000_000,
        duration_ms: 1_200_000,
        serve: "client_bytes = 14100\nnode_bytes = 112600\n",
    };
    let toml = scene.toml();
    let writers = scene.writer_ids();
    let out = run_serve(1, &toml, &writers);
    for (i, w) in writers.iter().enumerate() {
        let m = &out.metrics[*w as usize];
        println!(
            "writer {w}: binds={:?} busy={} expired={} released={}",
            out.binds_at[i],
            m.bundle_busy_heard,
            m.opportunistic_dropped_expired,
            m.opportunistic_released
        );
    }
    let honest = &out.binds_at[0];
    let gap = longest_gap(scene.first_at_ms, honest);
    println!("honest longest gap={gap} delivered={:?}", out.delivered_at);
    assert_eq!(honest.len(), 6, "every member's bundle");
    assert!(
        gap <= SERVE_WINDOW_MS + 5_000,
        "a window with nothing for the honest writer: {honest:?}"
    );
    let honest_delivered = out.delivered_at.iter().filter(|(_, w)| *w == A).count();
    // TASK-258: which member missed, and which counters set it apart.
    let members: Vec<u32> = (scene.writers + 1..scene.writers + 1 + scene.members).collect();
    let (got, missed): (Vec<u32>, Vec<u32>) = members
        .iter()
        .partition(|m| out.received.contains(&(**m, A)));
    println!("honest missed={missed:?}");
    let fields = |n: &u32| match serde_json::to_value(out.metrics[*n as usize]) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    for key in fields(&A).keys().filter(|_| !missed.is_empty()) {
        let value = |n: &u32| fields(n).get(key).and_then(|v| v.as_f64()).unwrap_or(0.0);
        let (m, g) = (
            missed.iter().map(value).sum::<f64>() / missed.len() as f64,
            got.iter().map(value).sum::<f64>() / got.len().max(1) as f64,
        );
        if (m - g).abs() > 0.5 && (m - g).abs() > 0.2 * m.max(g) {
            println!("metric {key}: missed {m:.1}, received {g:.1}");
        }
    }
    assert_eq!(
        honest_delivered, 6,
        "every member got the honest writer's message"
    );
}

/// (e), the half with the shared ceiling: two writers, each far under its
/// client budget, ask R for the bundles of the same eight members while
/// R's ceiling holds twelve bundles a window for the ten that ask — under
/// two each. A writer's eight binds take at least four windows, the first
/// and the last two windows apart or more, and every member a writer added
/// receives its message. The ceiling is kept above one bundle per asker:
/// below it the askers take turns over windows, which
/// `askers_past_the_ceiling_take_turns_over_windows` guards (TASK-235).
/// Every member is added too: a member that cannot yet verify a
/// writer leaves its carrying envelopes unacked, but says its SPK opened
/// them, so the writer does not find the SPK stale (TASK-236). Before the
/// receipt that took ≈4 runs in 30, and only part B from the member itself
/// — which this scene never serves — cleared it.
#[test]
fn two_writers_under_their_budgets_share_the_nodes_ceiling_over_windows() {
    let scene = ServeScene {
        writers: 2,
        members: 8,
        first_at_ms: 60_000,
        send_at_ms: 1_500_000,
        duration_ms: 1_700_000,
        serve: "node_bytes = 84500\n",
    };
    let writers = scene.writer_ids();
    let out = run_serve(1, &scene.toml(), &writers);
    for (i, w) in writers.iter().enumerate() {
        let m = &out.metrics[*w as usize];
        println!(
            "writer {w}: binds={:?} busy={} expired={} released={} joined={} spk_stale={} \
             wait_queued={} wait_dropped_cap={}",
            out.binds_at[i],
            m.bundle_busy_heard,
            m.opportunistic_dropped_expired,
            m.opportunistic_released,
            out.joined[i],
            m.pair_spk_stale,
            m.needs_bundle_queued,
            m.needs_bundle_dropped_cap
        );
    }
    let alive_sent: u64 = out.metrics.iter().map(|m| m.pair_alive_sent).sum();
    let alive_taken: u64 = writers
        .iter()
        .map(|w| out.metrics[*w as usize].pair_alive_taken)
        .sum();
    println!("receipts sent={alive_sent} taken by writers={alive_taken}");
    println!("delivered={:?}", out.delivered_at);
    for binds in &out.binds_at {
        assert_eq!(binds.len(), 8, "every member's bundle");
        let span = binds.iter().max().unwrap() - binds.iter().min().unwrap();
        assert!(
            span >= 2 * SERVE_WINDOW_MS,
            "four windows at least: {binds:?}"
        );
    }
    for (i, &w) in writers.iter().enumerate() {
        let delivered = out.delivered_at.iter().filter(|(_, by)| *by == w).count();
        assert_eq!(out.joined[i], 8, "writer {w} added every member");
        assert_eq!(delivered, 8, "writer {w}'s members");
        assert_eq!(out.metrics[w as usize].opportunistic_dropped_expired, 0);
        // `KP-REQ-RETRY-DUPLICATES-IN-BUNDLE-WAIT`: retries must not crowd
        // the wait. 216 were dropped here at `b01b94e9`; on the tree of the
        // fix the writers' kp_req do not reach the wait at all
        // (`wait_queued` 0 with and without it), so this is a guard, and the
        // node test `a_kp_req_retried_while_part_b_is_pulled_waits_once`
        // is the discriminator.
        assert_eq!(
            out.metrics[w as usize].needs_bundle_dropped_cap, 0,
            "writer {w}: the bundle wait overflowed"
        );
    }
}
