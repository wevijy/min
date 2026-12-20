// SPDX-License-Identifier: Apache-2.0
//! TASK-848: can a relay tie a pair's rendezvous address of one hour to its
//! address of the next by the timing of the path requests alone? The
//! addresses share no field (`rendezvous_periods_share_no_wire_field`); the
//! question is whether the old address falling silent and the new one
//! starting give the pair away, and whether a crowd of pairs behind the same
//! neighbour hides it.
//!
//! Scene: the observer O(0) is a relay in the middle: the senders S_i sit
//! behind a hub H(1), their recipients R_i behind a hub H2(2), and the edges
//! H–O–H2 carry every request between them. All three run transport. Every
//! S_i–R_i pair holds its meeting secret (a card exchange), nobody
//! announces itself or answers on its permanent address, as in the app.
//! Both ends' wall clocks are moved so that an hour ends [`BOUNDARY`] into
//! the run. From [`ACTIVE`] before it to [`ACTIVE`] after, each S_i writes
//! to its R_i at the times of a Poisson stream, mean [`MEAN_GAP`], drawn
//! from the seed.
//!
//! Observer: the path requests H transmits — what O hears from that
//! neighbour — with their target and time (the air is tapped and read every
//! [`TICK`]; within a tick, in the order sent). An address first asked
//! before the switch is of the old hour, after it of the new one; the
//! switch is [`SPEAK_AHEAD_SECS`] before the boundary (TASK-849). Two
//! rules guess, for each new address, the old address of the same pair:
//! - `nearest`: the old address whose last request is nearest in time to
//!   the new one's first;
//! - `order`: the k-th new address by its first request is the k-th old
//!   address by its last.
//!
//! The truth: the S_i that transmitted a request for the address first. A
//! probe is a pair whose old and new address both reached the observer.
//!
//! A third rule, `links`, reads the pairs' Links instead of their path
//! requests: every frame H or H2 transmits to a `link_id`; a Link first
//! heard before the switch is old, after it new. For each new Link, the
//! old Link whose last frame other than its close is nearest in time to the
//! new one's first frame. The truth: the S_i that transmitted on the Link.
//!
//! The dense arms (`measure_a_dense_pair_in_a_quiet_crowd`): S_0 writes to
//! R_0 every [`DENSE_GAP`] from `DENSE_SPAN_S` (default [`ACTIVE`]) before
//! the boundary to as long after it, instead of its Poisson stream; the
//! other pairs keep theirs. The probe is that one pair, scored by the same
//! three rules.

#![allow(clippy::print_stdout)]

use std::collections::BTreeMap;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::{Config, TransportMode};
use min_node::rendezvous::SPEAK_AHEAD_SECS;
use min_sim::trace::PktCtx;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload, SIM_WALL_EPOCH_MS,
};

const O: NodeId = NodeId(0);
const H: NodeId = NodeId(1);
const H2: NodeId = NodeId(2);

/// When the hour ends, virtual time since the start.
const BOUNDARY: Duration = Duration::from_secs(25 * 60);
/// How long the pairs write on either side of the boundary.
const ACTIVE: Duration = Duration::from_secs(20 * 60);
/// The mean gap between two texts of one pair.
const MEAN_GAP: Duration = Duration::from_secs(120);
/// How long the run goes on after the active window.
const TAIL: Duration = Duration::from_secs(60);
/// How often the tapped air is read: the observer's clock.
const TICK: Duration = Duration::from_secs(1);
/// The dense pair's gap between texts; how far either side of the boundary
/// it writes is `DENSE_SPAN_S`, [`ACTIVE`] by default.
const DENSE_GAP: Duration = Duration::from_secs(4);

fn sender(i: u32) -> NodeId {
    NodeId(3 + i)
}

fn recipient(pairs: u32, i: u32) -> NodeId {
    NodeId(3 + pairs + i)
}

/// The wall-clock shift that puts an hour's end [`BOUNDARY`] into the run.
fn shift_ms() -> i64 {
    let period_ms = min_node::rendezvous::RENDEZVOUS_PERIOD_SECS * 1_000;
    let next_end = (SIM_WALL_EPOCH_MS / period_ms + 1) * period_ms;
    next_end as i64 - SIM_WALL_EPOCH_MS as i64 - BOUNDARY.as_millis() as i64
}

/// When the observer heard a frame: its tick, then its place in the tick.
type At = (u64, u64);

/// SplitMix64: the scene's own draw of the send times, from the seed.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// An exponential gap of mean `mean`, ms.
    fn gap_ms(&mut self, mean: Duration) -> u64 {
        let u = ((self.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
        (-u.ln() * mean.as_millis() as f64) as u64
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Score {
    /// Pairs whose old and new address both reached the observer.
    probes: u32,
    /// Of them, guessed right by `nearest` and by `order`.
    nearest: u32,
    order: u32,
    /// Pairs whose old and new Link both crossed the observer, and of them
    /// guessed right by `links`.
    link_probes: u32,
    links: u32,
    /// Texts sent in the scene, and path requests the observer heard.
    texts: u32,
    heard: u32,
    /// The dense arms: the dense pair as a probe of the three rules.
    dense_probes: u32,
    dense_nearest: u32,
    dense_order: u32,
    dense_link_probes: u32,
    dense_links: u32,
}

impl Score {
    fn add(&mut self, o: Score) {
        self.probes += o.probes;
        self.nearest += o.nearest;
        self.order += o.order;
        self.link_probes += o.link_probes;
        self.links += o.links;
        self.texts += o.texts;
        self.heard += o.heard;
        self.dense_probes += o.dense_probes;
        self.dense_nearest += o.dense_nearest;
        self.dense_order += o.dense_order;
        self.dense_link_probes += o.dense_link_probes;
        self.dense_links += o.dense_links;
    }
}

/// One seed of `pairs` pairs; with `dense`, S_0 writes every [`DENSE_GAP`]
/// across the boundary.
async fn run_seed(pairs: u32, seed: u64, dense: bool) -> Score {
    let mut draw = Draw(seed ^ 0x848);
    let mut schedule = Vec::new();
    for id in 0..3 + 2 * pairs {
        schedule.push(ScheduledEvent {
            at_ms: 0,
            action: ScheduledAction::ClockShift {
                id: NodeId(id),
                wall_shift_ms: shift_ms(),
            },
        });
    }
    let from_ms = (BOUNDARY - ACTIVE).as_millis() as u64;
    let to_ms = (BOUNDARY + ACTIVE).as_millis() as u64;
    let mut texts = 0;
    for i in 0..pairs {
        let mut at = from_ms + draw.gap_ms(MEAN_GAP);
        if dense && i == 0 {
            let span = env_u64("DENSE_SPAN_S").map_or(ACTIVE, Duration::from_secs);
            let mut at = (BOUNDARY - span).as_millis() as u64;
            while at < (BOUNDARY + span).as_millis() as u64 {
                schedule.push(ScheduledEvent {
                    at_ms: at,
                    action: ScheduledAction::Send {
                        who: sender(i),
                        to: recipient(pairs, i),
                        payload_bytes: 64,
                    },
                });
                texts += 1;
                at += DENSE_GAP.as_millis() as u64;
            }
            continue;
        }
        while at < to_ms {
            schedule.push(ScheduledEvent {
                at_ms: at,
                action: ScheduledAction::Send {
                    who: sender(i),
                    to: recipient(pairs, i),
                    payload_bytes: 64,
                },
            });
            texts += 1;
            at += draw.gap_ms(MEAN_GAP);
        }
    }
    let mut edges = vec![(H, O), (O, H2)];
    let mut known_peers = Vec::new();
    for i in 0..pairs {
        edges.push((H, sender(i)));
        edges.push((H2, recipient(pairs, i)));
        known_peers.push(KnownPeer {
            who: sender(i),
            peer: recipient(pairs, i),
        });
        known_peers.push(KnownPeer {
            who: recipient(pairs, i),
            peer: sender(i),
        });
    }
    let scenario = Scenario {
        seed,
        nodes: 3 + 2 * pairs,
        topology: Topology::Graph { edges },
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers,
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        c.announce.answers_permanent = false;
        if [O, H, H2].contains(&id) {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let start = tokio::time::Instant::now();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    run.net.tap_wire();

    // Per address: the first and last time O heard it asked from H (in
    // ticks, then the order within the tick), and the sender that asked it
    // first.
    let mut heard: BTreeMap<[u8; ADDRESS_LEN], (At, At)> = BTreeMap::new();
    let mut asked_by: BTreeMap<[u8; ADDRESS_LEN], NodeId> = BTreeMap::new();
    // Per `link_id`: the first frame O heard on it and the last one other
    // than its close, and the sender that transmitted on it.
    let mut link_heard: BTreeMap<[u8; min_packet::LINK_ID_LEN], (At, Option<At>)> = BTreeMap::new();
    let mut link_of: BTreeMap<[u8; min_packet::LINK_ID_LEN], NodeId> = BTreeMap::new();
    let end = BOUNDARY + ACTIVE + TAIL;
    let mut tick = 0u64;
    let mut requests_heard = 0;
    while start.elapsed() < end {
        tick += 1;
        let _ = tokio::time::timeout_at(start + TICK * tick as u32, async {
            while run.next_event().await.is_some() {}
        })
        .await;
        let frames = run.net.tapped_wire_from();
        run.net.tap_wire();
        for (seq, (from, ctx, frame)) in frames.into_iter().enumerate() {
            if let Some(link) = min_packet::link_target(&frame) {
                let at = (tick, seq as u64);
                if from.0 >= 3 && from.0 < 3 + pairs {
                    link_of.entry(link).or_insert(from);
                } else if from == H || from == H2 {
                    let data = (ctx != PktCtx::LinkClose).then_some(at);
                    link_heard
                        .entry(link)
                        .and_modify(|(_, last)| *last = data.or(*last))
                        .or_insert((at, data));
                }
                continue;
            }
            if ctx != PktCtx::PathRequest {
                continue;
            }
            let Ok(request) = min_packet::PathRequest::from_bytes(&frame) else {
                continue;
            };
            let target = request.target_hash;
            if from.0 >= 3 && from.0 < 3 + pairs {
                asked_by.entry(target).or_insert(from);
            } else if from == H {
                requests_heard += 1;
                let at = (tick, seq as u64);
                heard
                    .entry(target)
                    .and_modify(|(_, last)| *last = at)
                    .or_insert((at, at));
            }
        }
    }
    run.shutdown().await;

    // TASK-849: a node speaks the next hour's addresses from
    // `SPEAK_AHEAD_SECS` before the hour ends; the observer, who knows the
    // protocol, splits the hours there.
    let boundary_tick = (BOUNDARY.as_secs() - SPEAK_AHEAD_SECS) / TICK.as_secs();
    // Old addresses by their last request, new ones by their first; each
    // with the pair that asked it. An address no sender asked is not a
    // pair's (none is expected) and is left out.
    let mut old: Vec<((u64, u64), NodeId)> = Vec::new();
    let mut new: Vec<((u64, u64), NodeId)> = Vec::new();
    for (addr, (first, last)) in &heard {
        let Some(who) = asked_by.get(addr).copied() else {
            continue;
        };
        if first.0 <= boundary_tick {
            old.push((*last, who));
        } else {
            new.push((*first, who));
        }
    }
    old.sort_unstable();
    new.sort_unstable();
    let mut score = Score {
        texts,
        heard: requests_heard,
        ..Score::default()
    };
    let key = |at: (u64, u64)| at.0 as f64 + at.1 as f64 * 1e-6;
    for (k, (at, who)) in new.iter().enumerate() {
        if !old.iter().any(|(_, o)| o == who) {
            continue;
        }
        score.probes += 1;
        let is_dense = dense && *who == sender(0);
        score.dense_probes += u32::from(is_dense);
        let nearest = old
            .iter()
            .min_by(|a, b| {
                (key(a.0) - key(*at))
                    .abs()
                    .total_cmp(&(key(b.0) - key(*at)).abs())
            })
            .map(|(_, o)| *o);
        if nearest == Some(*who) {
            score.nearest += 1;
            score.dense_nearest += u32::from(is_dense);
        }
        if old.get(k).map(|(_, o)| *o) == Some(*who) {
            score.order += 1;
            score.dense_order += u32::from(is_dense);
        }
    }
    let mut old_links: Vec<(At, NodeId)> = Vec::new();
    let mut new_links: Vec<(At, NodeId)> = Vec::new();
    for (link, (first, last)) in &link_heard {
        let Some(who) = link_of.get(link).copied() else {
            continue;
        };
        if first.0 <= boundary_tick {
            if let Some(last) = last {
                old_links.push((*last, who));
            }
        } else {
            new_links.push((*first, who));
        }
    }
    for (at, who) in &new_links {
        if !old_links.iter().any(|(_, o)| o == who) {
            continue;
        }
        score.link_probes += 1;
        let is_dense = dense && *who == sender(0);
        score.dense_link_probes += u32::from(is_dense);
        let nearest = old_links
            .iter()
            .min_by(|a, b| {
                (key(a.0) - key(*at))
                    .abs()
                    .total_cmp(&(key(b.0) - key(*at)).abs())
            })
            .map(|(_, o)| *o);
        if nearest == Some(*who) {
            score.links += 1;
            score.dense_links += u32::from(is_dense);
        }
    }
    score
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

fn line(pairs: u32, seeds: u64, s: &Score) -> String {
    let pct = |n: u32| {
        if s.probes == 0 {
            "-".to_owned()
        } else {
            format!("{:.1}", 100.0 * n as f64 / s.probes as f64)
        }
    };
    let link_pct = if s.link_probes == 0 {
        "-".to_owned()
    } else {
        format!("{:.1}", 100.0 * s.links as f64 / s.link_probes as f64)
    };
    format!(
        "LINKAGE pairs={pairs} seeds={seeds} probes={} nearest_pct={} order_pct={} \
         link_probes={} links_pct={link_pct} texts={} requests_heard={} \
         dense_probes={} dense_nearest={} dense_order={} dense_link_probes={} dense_links={}",
        s.probes,
        pct(s.nearest),
        pct(s.order),
        s.link_probes,
        s.texts,
        s.heard,
        s.dense_probes,
        s.dense_nearest,
        s.dense_order,
        s.dense_link_probes,
        s.dense_links,
    )
}

async fn arm(pairs: u32, seeds: u64, dense: bool) -> Score {
    let mut total = Score::default();
    for seed in 1..=seeds {
        let s = run_seed(pairs, seed, dense).await;
        println!(
            "{}",
            line(pairs, 1, &s).replace("seeds=1", &format!("seed={seed}"))
        );
        total.add(s);
    }
    println!("{}", line(pairs, seeds, &total));
    total
}

/// TASK-848 AC#1, the control: one pair through the observer, 8 seeds
/// (power: all 8 right from a broken observer that guesses between two has
/// p ≤ 0.5^8 = 0.004). The observer ties the pair's hours every time.
#[tokio::test(start_paused = true)]
async fn a_relay_links_rendezvous_periods_by_timing_alone() {
    let s = arm(1, 8, false).await;
    assert_eq!(s.probes, 8, "a probe the observer did not see: {s:?}");
    assert_eq!(s.nearest, 8, "the observer is broken: {s:?}");
    assert_eq!(s.link_probes, 8, "a Link the observer did not see: {s:?}");
    assert_eq!(s.links, 8, "the Link observer is broken: {s:?}");
}

/// TASK-848 AC#1, the crowd: 5 pairs × 8 seeds, 20 × 2, 100 × 1
/// (`ARMS=5,20,100` to pick). Prints the fractions; no verdict here.
#[tokio::test(start_paused = true)]
#[ignore = "bench: minutes of wall time; prints LINKAGE lines"]
async fn measure_period_linkage_in_a_crowd() {
    let arms = std::env::var("ARMS").unwrap_or_else(|_| "5,20,100".into());
    for pairs in arms.split(',').filter_map(|a| a.trim().parse::<u32>().ok()) {
        let seeds = env_u64("SEEDS").unwrap_or(match pairs {
            0..=5 => 8,
            6..=20 => 2,
            _ => 1,
        });
        arm(pairs, seeds, false).await;
    }
}

/// TASK-848, the case the crowd arms leave out: one pair writes every
/// [`DENSE_GAP`] across the boundary while the other pairs keep their
/// Poisson stream (mean [`MEAN_GAP`]). Arms of N = 5, 20, 100 pairs with the
/// dense one among them (`ARMS`, `SEEDS`); the probe is the dense pair, one
/// a seed. Power, before the run: chance is 1/N, and 10 seeds tell 50 %
/// from it (N = 20: P(≥ 3 of 10 right | 5 %) = 0.012, P(≥ 3 | 50 %) =
/// 0.95; N = 5: P(≥ 6 | 20 %) = 0.006), 5 seeds at N = 100 (P(≥ 2 | 1 %) =
/// 0.001, P(≥ 2 | 50 %) = 0.81). Prints the fractions; no verdict here.
#[tokio::test(start_paused = true)]
#[ignore = "bench: tens of minutes of wall time; prints LINKAGE lines"]
async fn measure_a_dense_pair_in_a_quiet_crowd() {
    let arms = std::env::var("ARMS").unwrap_or_else(|_| "5,20,100".into());
    for pairs in arms.split(',').filter_map(|a| a.trim().parse::<u32>().ok()) {
        let seeds = env_u64("SEEDS").unwrap_or(match pairs {
            0..=20 => 10,
            _ => 5,
        });
        arm(pairs, seeds, true).await;
    }
}
