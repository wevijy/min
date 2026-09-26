// SPDX-License-Identifier: Apache-2.0
//! Measurement probe: `SIM-BLE-GROUP-MESSAGES-NEAR-ZERO` and
//! `GROUP-BURST-OVERFLOWS-RADIO-QUEUE` on `scenarios/group_air_cost.toml`.
//!
//! One process = one run; prints one JSON line. No product code is touched:
//! every counter comes from `NodeEvent`s, the run report, or `min_node` log
//! lines read by a counting `tracing` subscriber.
//!
//! Usage: `group_msgs_probe <arm> <seed> [lan] [loss0] [qdepth=N]`

#![allow(clippy::print_stdout)]

use min_node::config::Config;
use min_node::NodeEvent;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, ScheduledAction, SpawnArgs};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

const SCENARIO: &str = include_str!("../scenarios/group_air_cost.toml");
const OWNER: u32 = 0;
const FIRST_SEND_MS: u64 = 90_000;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Seg,
    Burst,
    Retry,
    LostWarn,
    Resource,
}

#[derive(Clone, Debug)]
struct LogRec {
    task: Option<tokio::task::Id>,
    t_ms: u64,
    kind: Kind,
    peer: String,
    len: u64,
    parts: u64,
    lost: u64,
    retries: u64,
    retry_kind: String,
}

static LOG: Mutex<Vec<LogRec>> = Mutex::new(Vec::new());
static START: Mutex<Option<tokio::time::Instant>> = Mutex::new(None);

#[derive(Default)]
struct Fields {
    message: String,
    peer: String,
    len: u64,
    parts: u64,
    lost: u64,
    retries: u64,
    kind: String,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => {
                let _ = write!(self.message, "{value:?}");
            }
            "dest_hash" | "peer" => {
                self.peer = format!("{value:?}");
            }
            _ => {}
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "kind" => self.kind = value.to_string(),
            "dest_hash" | "peer" => self.peer = value.to_string(),
            _ => {}
        }
    }
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        match field.name() {
            "len" => self.len = value,
            "parts" => self.parts = value,
            "lost" => self.lost = value,
            "retries" => self.retries = value,
            _ => {}
        }
    }
}

struct Probe;

impl tracing::Subscriber for Probe {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target().starts_with("min_node")
    }
    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::DEBUG)
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut f = Fields::default();
        event.record(&mut f);
        let kind = if f.message.contains("групповая мета нарезана") {
            Kind::Seg
        } else if f
            .message
            .contains("F6 add-burst: один пакет залпа отправлен")
        {
            Kind::Burst
        } else if f.message.contains("F6 S3 retry: fan-out повтор") {
            Kind::Retry
        } else if f.message.contains("часть фрагментов не ушла") {
            Kind::LostWarn
        } else if f.message.contains("групповая мета ушла Resource'ом") {
            Kind::Resource
        } else {
            return;
        };
        let t_ms = START
            .lock()
            .unwrap()
            .map_or(0, |s| s.elapsed().as_millis() as u64);
        LOG.lock().unwrap().push(LogRec {
            task: tokio::task::try_id(),
            t_ms,
            kind,
            peer: f.peer.trim_matches('"').to_string(),
            len: f.len,
            parts: f.parts,
            lost: f.lost,
            retries: f.retries,
            retry_kind: f.kind,
        });
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[derive(Default, Debug)]
struct Arms {
    lan: bool,
    loss0: bool,
    qdepth: Option<usize>,
}

fn scene(arms: &Arms) -> String {
    let mut s = SCENARIO.to_string();
    if arms.lan {
        s = s
            .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
            .replace("[medium]\npreset = \"ble\"", "");
    }
    if arms.loss0 {
        s = s.replace(
            "[link]\npreset = \"ble\"",
            "[link]\npreset = \"ble\"\nloss_p = 0.0",
        );
    }
    if let Some(q) = arms.qdepth {
        s = s.replace(
            "[medium]\npreset = \"ble\"",
            &format!("[medium]\npreset = \"ble\"\nqueue_depth = {q}"),
        );
    }
    s
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arm = args.get(1).cloned().expect("arm name");
    let seed: u64 = args.get(2).expect("seed").parse().expect("seed u64");
    let mut arms = Arms::default();
    for a in &args[3..] {
        match a.as_str() {
            "lan" => arms.lan = true,
            "loss0" => arms.loss0 = true,
            q if q.starts_with("qdepth=") => arms.qdepth = Some(q[7..].parse().unwrap()),
            other => panic!("unknown arg {other}"),
        }
    }
    let toml = scene(&arms);
    // Proof the arm edits landed: each requested edit must be in the text.
    let edits_applied = (!arms.lan || toml.contains("tcp_lan"))
        && (!arms.loss0 || toml.contains("loss_p = 0.0"))
        && arms
            .qdepth
            .is_none_or(|q| toml.contains(&format!("queue_depth = {q}")));
    assert!(edits_applied, "scene edit did not apply: {arms:?}");

    tracing::subscriber::set_global_default(Probe).expect("the only subscriber");
    let mut loaded = load_scenario_str(&toml).expect("scene parses");
    loaded.scenario.seed = seed;
    let duration_ms = loaded.scenario.duration_ms;
    let send_times: Vec<u64> = loaded
        .scenario
        .schedule
        .iter()
        .filter(|e| matches!(e.action, ScheduledAction::GroupSend { who, .. } if who.0 == OWNER))
        .map(|e| e.at_ms)
        .collect();
    assert_eq!(
        send_times.first().copied(),
        Some(FIRST_SEND_MS),
        "scene send times"
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let wall = std::time::Instant::now();
    let out = runtime.block_on(async {
        *START.lock().unwrap() = Some(tokio::time::Instant::now());
        let config_fn = |_id: NodeId| {
            let mut c = Config::default();
            c.announce.self_interval_secs = 5;
            c
        };
        let mut run = spawn_scenario(SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("scene starts");
        let task_node: HashMap<tokio::task::Id, u32> =
            run.nodes.iter().map(|n| (n.join.id(), n.id.0)).collect();
        let dest_node: HashMap<String, u32> = run
            .nodes
            .iter()
            .map(|n| (hex::encode(n.dest_hash), n.id.0))
            .collect();

        let mut evs: Vec<(u32, u64, NodeEvent)> = Vec::new();
        let _ = tokio::time::timeout(Duration::from_millis(duration_ms), async {
            while let Some((who, at, ev)) = run.next_event().await {
                evs.push((who.0, at, ev));
            }
        })
        .await;
        let report = run.shutdown().await;
        (task_node, dest_node, evs, report)
    });
    let (task_node, dest_node, evs, report) = out;
    let log = LOG.lock().unwrap().clone();

    // ---- events ----
    let mut created = 0u64;
    let mut members_added = 0u64;
    let mut invite_failed = 0u64;
    let mut messages = 0u64;
    let mut msgs_by_node = [0u64; 4];
    let mut join_t: HashMap<u32, u64> = HashMap::new();
    let mut added_epoch: HashMap<u32, (u64, u64)> = HashMap::new(); // node -> (t, epoch)
    let mut commits: Vec<(u32, u64, u64)> = Vec::new(); // (node, t, epoch)
    for (who, at, ev) in &evs {
        match ev {
            NodeEvent::GroupCreated { .. } => {
                created += 1;
                join_t.entry(*who).or_insert(*at);
            }
            NodeEvent::GroupMemberAdded {
                member_dest_hash,
                new_epoch,
                ..
            } => {
                members_added += 1;
                if let Some(n) = dest_node.get(&hex::encode(member_dest_hash)) {
                    added_epoch.insert(*n, (*at, *new_epoch));
                }
            }
            NodeEvent::GroupMemberInviteFailed { .. } => invite_failed += 1,
            NodeEvent::GroupCommitApplied { new_epoch, .. } => {
                commits.push((*who, *at, *new_epoch))
            }
            NodeEvent::GroupMessageReceived { .. } => {
                messages += 1;
                msgs_by_node[*who as usize] += 1;
            }
            _ => {}
        }
    }
    let owner_epoch_at = |t: u64| {
        added_epoch
            .values()
            .filter(|(ta, _)| *ta <= t)
            .map(|(_, e)| *e)
            .max()
    };
    let member_epoch_at = |m: u32, t: u64| -> Option<u64> {
        let jt = join_t.get(&m).copied().filter(|jt| *jt <= t)?;
        let _ = jt;
        let join_e = added_epoch.get(&m).map(|(_, e)| *e).unwrap_or(0);
        let c = commits
            .iter()
            .filter(|(n, tc, _)| *n == m && *tc <= t)
            .map(|(_, _, e)| *e)
            .max()
            .unwrap_or(0);
        Some(join_e.max(c))
    };
    let owner_final = owner_epoch_at(u64::MAX);
    let mut joined_members = 0u64;
    let mut diverged_final = 0u64;
    let mut in_sync_first_send = 0u64;
    // Member-send pairs: member joined by the send / member epoch equals the
    // owner epoch at the send. `messages` above the in-sync sum is impossible
    // for an epoch-bound cipher; the gap below it is loss after sync.
    let mut joined_by_send_sum = 0u64;
    let mut in_sync_send_sum = 0u64;
    for &t in &send_times {
        for m in 1..4u32 {
            if let Some(me) = member_epoch_at(m, t) {
                joined_by_send_sum += 1;
                if Some(me) == owner_epoch_at(t) {
                    in_sync_send_sum += 1;
                }
            }
        }
    }
    for m in 1..4u32 {
        if let Some(e) = member_epoch_at(m, u64::MAX) {
            joined_members += 1;
            if Some(e) < owner_final {
                diverged_final += 1;
            }
        }
        if let (Some(me), Some(oe)) = (
            member_epoch_at(m, FIRST_SEND_MS),
            owner_epoch_at(FIRST_SEND_MS),
        ) {
            if me == oe {
                in_sync_first_send += 1;
            }
        }
    }

    // Post-hoc (not pre-registered): members buffer undecryptable app msgs
    // and re-decrypt after the next commit (node.rs flush_buffered_for_group),
    // so "behind at send" is not a loss. Split per member by epoch RANGE:
    // a send is reachable for member m iff join_epoch(m) <= owner_epoch(send)
    // <= final_epoch(m). out_of_range = the needed Welcome/Commit never landed
    // by scene end; in_range_missing = reachable but not received.
    let mut out_of_range = 0u64;
    let mut in_range = 0u64;
    let mut in_range_missing = 0u64;
    let mut range_violations = 0u64;
    for m in 1..4u32 {
        let join_e = added_epoch.get(&m).map(|(_, e)| *e);
        let final_e = member_epoch_at(m, u64::MAX);
        let mut reachable = 0u64;
        for &t in &send_times {
            let ok = match (join_e, final_e, owner_epoch_at(t)) {
                (Some(j), Some(f), Some(o)) => j <= o && o <= f,
                _ => false,
            };
            if ok {
                reachable += 1;
            } else {
                out_of_range += 1;
            }
        }
        in_range += reachable;
        let got = msgs_by_node[m as usize];
        if got > reachable {
            range_violations += 1;
        } else {
            in_range_missing += reachable - got;
        }
    }

    // ---- logs ----
    let node_of = |r: &LogRec| r.task.and_then(|id| task_node.get(&id).copied());
    let mut unattributed_task = 0u64;
    // Attach each owner Seg line to the next Burst/Retry line of the same
    // task and peer; anything else is "other".
    let mut seg_ctx: Vec<Option<Kind>> = vec![None; log.len()];
    for (i, r) in log.iter().enumerate() {
        if node_of(r).is_none() {
            unattributed_task += 1;
        }
        if matches!(r.kind, Kind::Burst | Kind::Retry) {
            for j in (0..i).rev() {
                let s = &log[j];
                if s.kind == Kind::Seg
                    && seg_ctx[j].is_none()
                    && s.task == r.task
                    && s.peer == r.peer
                {
                    seg_ctx[j] = Some(r.kind);
                    break;
                }
            }
        }
    }
    let mut seg = HashMap::<&str, [u64; 5]>::new(); // sends, parts, lost, retries, len
    let mut bursts = 0u64;
    let mut retry_sends = 0u64;
    let mut retry_to_joined = 0u64;
    let mut retry_welcome_kind_to_joined = 0u64;
    let mut resource_pushes = 0u64;
    for (i, r) in log.iter().enumerate() {
        let from_owner = node_of(r) == Some(OWNER);
        match r.kind {
            Kind::Seg => {
                let bucket = match (from_owner, seg_ctx[i]) {
                    (true, Some(Kind::Burst)) => "owner_burst",
                    (true, Some(Kind::Retry)) => "owner_retry",
                    (true, _) => "owner_other",
                    (false, _) => "member",
                };
                let e = seg.entry(bucket).or_default();
                e[0] += 1;
                e[1] += r.parts;
                e[2] += r.lost;
                e[3] += r.retries;
                e[4] += r.len;
            }
            Kind::Burst if from_owner => bursts += 1,
            Kind::Retry if from_owner => {
                retry_sends += 1;
                let peer_node = dest_node.get(&r.peer).copied();
                let joined = peer_node
                    .and_then(|n| join_t.get(&n))
                    .is_some_and(|jt| *jt <= r.t_ms);
                if joined {
                    retry_to_joined += 1;
                    if r.retry_kind == "welcome" {
                        retry_welcome_kind_to_joined += 1;
                    }
                }
            }
            Kind::Resource => resource_pushes += 1,
            _ => {}
        }
    }
    let seg_json = |k: &str| {
        let e = seg.get(k).copied().unwrap_or_default();
        format!(
            "{{\"sends\":{},\"parts\":{},\"lost\":{},\"retries\":{},\"bytes\":{}}}",
            e[0], e[1], e[2], e[3], e[4]
        )
    };
    let medium = report.medium.as_ref();
    let owner_dropped = report
        .node_metrics
        .get(OWNER as usize)
        .map_or(0, |m| m.transport_dropped_frames);
    let mut join_times: Vec<u64> = (1..4u32).filter_map(|m| join_t.get(&m).copied()).collect();
    join_times.sort_unstable();
    let load1 = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .unwrap_or_default();
    println!(
        "{{\"arm\":\"{arm}\",\"seed\":{seed},\"lan\":{},\"loss0\":{},\"qdepth\":{},\
         \"created\":{created},\"members_added\":{members_added},\"invite_failed\":{invite_failed},\
         \"messages\":{messages},\"msgs_by_node\":{:?},\"joined_members\":{joined_members},\
         \"join_times_ms\":{:?},\"owner_final_epoch\":{},\"diverged_final\":{diverged_final},\
         \"in_sync_first_send\":{in_sync_first_send},\"joined_by_send_sum\":{joined_by_send_sum},\
         \"in_sync_send_sum\":{in_sync_send_sum},\"sends\":{},\"commits_applied\":{},\
         \"bursts\":{bursts},\"retry_sends\":{retry_sends},\"retry_to_joined\":{retry_to_joined},\
         \"retry_welcome_kind_to_joined\":{retry_welcome_kind_to_joined},\
         \"seg_owner_burst\":{},\"seg_owner_retry\":{},\"seg_owner_other\":{},\"seg_member\":{},\
         \"resource_pushes\":{resource_pushes},\"queue_drops\":{},\"owner_dropped_frames\":{owner_dropped},\
         \"tx_frames\":{},\"offered_frames\":{},\"collisions\":{},\"log_lines\":{},\
         \"unattributed_task\":{unattributed_task},\"events\":{},\"wall_ms\":{},\"load1\":\"{load1}\",\
         \"out_of_range\":{out_of_range},\"in_range\":{in_range},\"in_range_missing\":{in_range_missing},\
         \"range_violations\":{range_violations},\"events_dropped\":{}}}",
        arms.lan,
        arms.loss0,
        arms.qdepth.map_or("null".to_string(), |q| q.to_string()),
        msgs_by_node,
        join_times,
        owner_final.map_or("null".to_string(), |e| e.to_string()),
        send_times.len(),
        commits.len(),
        seg_json("owner_burst"),
        seg_json("owner_retry"),
        seg_json("owner_other"),
        seg_json("member"),
        medium.map_or(0, |m| m.queue_drops),
        medium.map_or(0, |m| m.tx_frames),
        medium.map_or(0, |m| m.offered_frames),
        medium.map_or(0, |m| m.collisions),
        log.len(),
        evs.len(),
        wall.elapsed().as_millis(),
        report.node_metrics.iter().map(|m| m.dropped).sum::<u64>(),
    );
}
