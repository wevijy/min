// SPDX-License-Identifier: Apache-2.0
//! `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`: a flood through a shared
//! neighbour must not cost a new destination its only announce.
//!
//! **Scene.** One real node V and one scripted neighbour S that runs no node
//! code, so every `min_node` log line of this process is V's. S floods V at
//! 10 announces per second with forgeries: a genuine announce whose destination
//! field is replaced by one of [`FORGED_DESTINATIONS`] addresses, so verify
//! fails. After [`PER_NEIGHBOR_ANNOUNCE_CAPACITY`] of them S's budget in the
//! per-source limiter is spent for the rest of the window, and in that stretch
//! S forwards the only announce of a fresh destination L.
//!
//! **Why it exists.** A refused announce used to be dropped. Measured
//! 2026-09-14 on `93798565` with a temporary probe of this scene (flood for
//! 180 s, L at +30 s, N = 10): V acquired the path to L in 0 of 10 runs. With
//! the hold, L waits behind at most [`FORGED_DESTINATIONS`] held forgeries
//! (the hold keeps one copy per address) and is released one interval per
//! entry ahead of it.
//!
//! **Instrument.** A counting subscriber reads three `min_node` lines: the
//! limiter refusal, and the two outcomes of the one verify in
//! `handle_incoming_announce` ("announce received" / "rejected invalid
//! announce"). The default config keeps `transport.mode = Off`, so that verify
//! is the only one on V's path. Preconditions make the verdict readable: the
//! limiter refused something, and L was not admitted directly.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::announce_hold::{HELD_ANNOUNCE_POLL_INTERVAL, HELD_ANNOUNCE_RELEASE_INTERVAL};
use min_node::announce_rate::{PER_NEIGHBOR_ANNOUNCE_CAPACITY, PER_SOURCE_ANNOUNCE_WINDOW};
use min_node::config::Config;
use min_node::NodeEvent;
use min_packet::announce::AnnouncePacket;
use min_sim::{load_scenario_str, spawn_scenario, LinkModel, NodeId, SpawnArgs};
use min_transport::Transport;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Distinct forged destination addresses the flood cycles through.
const FORGED_DESTINATIONS: u64 = 5;
const FLOOD_START_MS: u64 = 10_000;
const FLOOD_PERIOD_MS: u64 = 100;
/// One limiter window: the budget is spent 12.8 s in and stays spent.
const FLOOD_LEN_MS: u64 = 60_000;
/// Inside the refused stretch of the first window.
const L_AT_MS: u64 = FLOOD_START_MS + 20_000;
const SCENE_MS: u64 = FLOOD_START_MS + FLOOD_LEN_MS + 60_000;
/// Verify windows counted from the flood start (two limiter windows).
const WINDOWS: usize = 2;

static REFUSED: AtomicU64 = AtomicU64::new(0);
static VERIFIED: Mutex<[u64; WINDOWS]> = Mutex::new([0; WINDOWS]);
static SCENE_START: Mutex<Option<tokio::time::Instant>> = Mutex::new(None);

/// Index of the verify window the current virtual instant falls in.
fn window_now() -> Option<usize> {
    let start = (*SCENE_START.lock().expect("lock"))?;
    let ms = tokio::time::Instant::now()
        .saturating_duration_since(start)
        .as_millis() as u64;
    let since_flood = ms.checked_sub(FLOOD_START_MS)?;
    let window = (since_flood / PER_SOURCE_ANNOUNCE_WINDOW.as_millis() as u64) as usize;
    (window < WINDOWS).then_some(window)
}

/// Counts limiter refusals and announce verifies from `min_node` logs.
struct AnnounceCounter;

#[derive(Default)]
struct MessageOnly {
    message: String,
}

impl tracing::field::Visit for MessageOnly {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        }
    }
}

impl tracing::Subscriber for AnnounceCounter {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target().starts_with("min_node")
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = MessageOnly::default();
        event.record(&mut line);
        let message = line.message.as_str();
        if message.contains("SEC-10: announce rate-limited per-source") {
            REFUSED.fetch_add(1, Ordering::Relaxed);
        } else if message.contains("announce received")
            || message.contains("rejected invalid announce")
        {
            if let Some(window) = window_now() {
                VERIFIED.lock().expect("lock")[window] += 1;
            }
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

fn scene_toml() -> String {
    format!(
        r#"
schema_version = 1
name = "announce_hold"
seed = 1
nodes = 1
duration_ms = {SCENE_MS}

[topology]
kind = "graph"
edges = []

[link]
preset = "tcp_lan"

[workload]
kind = "none"
"#
    )
}

/// Wire form of `announce` as relayed once, so the flood and L carry the same
/// hop count and neither is released ahead of the other by hops.
fn relayed_wire(announce: &AnnouncePacket, relay_id: [u8; ADDRESS_LEN]) -> Vec<u8> {
    min_node::relay::prepare_relayed_announce(announce, relay_id)
        .expect("hops under the limit")
        .to_bytes()
}

fn lxmf_announce(
    identity: &PrivateIdentity,
    random_tag: u8,
) -> (AnnouncePacket, [u8; ADDRESS_LEN]) {
    let destination =
        Destination::single_input(&identity.public(), "lxmf", &["delivery"]).expect("destination");
    (
        AnnouncePacket::build(identity, &destination, [random_tag; 10], b""),
        destination.hash,
    )
}

/// Runs the scene; returns the virtual ms at which V acquired the path to L.
fn run_scene() -> Option<u64> {
    let loaded = load_scenario_str(&scene_toml()).expect("scene parses");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async move {
            *SCENE_START.lock().expect("lock") = Some(tokio::time::Instant::now());
            let config_fn = |_id: NodeId| Config::default();
            let mut run = spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            let victim = run.nodes[0].id;
            let (neighbour_id, neighbour) = run.net.add_node();
            run.net
                .connect(neighbour_id, victim, LinkModel::preset_tcp_lan());

            let (forgery_base, _) = lxmf_announce(&PrivateIdentity::generate(), 0x7);
            let (legit, legit_hash) = lxmf_announce(&PrivateIdentity::generate(), 0x9);
            let t0 = tokio::time::Instant::now();

            let flood = tokio::spawn(async move {
                let mut legit_sent = false;
                for frame in 0..FLOOD_LEN_MS / FLOOD_PERIOD_MS {
                    let at = FLOOD_START_MS + frame * FLOOD_PERIOD_MS;
                    if !legit_sent && L_AT_MS <= at {
                        tokio::time::sleep_until(t0 + Duration::from_millis(L_AT_MS)).await;
                        neighbour
                            .broadcast(relayed_wire(&legit, [0xAA; ADDRESS_LEN]))
                            .await;
                        legit_sent = true;
                    }
                    tokio::time::sleep_until(t0 + Duration::from_millis(at)).await;
                    let mut forgery = forgery_base.clone();
                    forgery.destination_hash = [0x5A; ADDRESS_LEN];
                    forgery.destination_hash[..8]
                        .copy_from_slice(&(frame % FORGED_DESTINATIONS).to_be_bytes());
                    forgery.random_hash[..8].copy_from_slice(&frame.to_be_bytes());
                    neighbour
                        .broadcast(relayed_wire(&forgery, [0xBB; ADDRESS_LEN]))
                        .await;
                }
            });

            let mut acquired_at = None;
            let _ = tokio::time::timeout(Duration::from_millis(SCENE_MS), async {
                while let Some((_node, at, event)) = run.next_event().await {
                    if let NodeEvent::AnnounceReceived {
                        destination_hash, ..
                    } = event
                    {
                        if destination_hash == legit_hash && acquired_at.is_none() {
                            acquired_at = Some(at);
                        }
                    }
                }
            })
            .await;
            flood.await.expect("flood task");
            let _ = run.shutdown().await;
            acquired_at
        })
}

#[test]
fn an_announce_refused_by_the_per_source_limiter_is_held_and_released_not_dropped() {
    tracing::subscriber::set_global_default(AnnounceCounter).expect("the only subscriber");

    let acquired_at = run_scene();
    let refused = REFUSED.load(Ordering::Relaxed);
    let verified = *VERIFIED.lock().expect("lock");

    assert!(
        refused > 0,
        "precondition: the flood never hit the per-source limiter (refused = 0), \
         so this scene says nothing about refused announces"
    );
    let releases_per_window =
        PER_SOURCE_ANNOUNCE_WINDOW.as_secs() / HELD_ANNOUNCE_RELEASE_INTERVAL.as_secs();
    let verify_ceiling = u64::from(PER_NEIGHBOR_ANNOUNCE_CAPACITY) + releases_per_window;
    let release_bound_ms = (FORGED_DESTINATIONS + 1)
        * HELD_ANNOUNCE_RELEASE_INTERVAL.as_millis() as u64
        + HELD_ANNOUNCE_POLL_INTERVAL.as_millis() as u64;

    let acquired_at = acquired_at.unwrap_or_else(|| {
        panic!(
            "V never acquired the path to L: the refused announce was dropped, not held \
             (refused = {refused}, verifies per window = {verified:?})"
        )
    });
    assert!(
        acquired_at > L_AT_MS + 1_000,
        "precondition: L was acquired {} ms after it was sent, so the limiter admitted it \
         and the hold was never exercised",
        acquired_at - L_AT_MS
    );
    assert!(
        acquired_at <= L_AT_MS + release_bound_ms,
        "L acquired {} ms after it was sent; with at most {FORGED_DESTINATIONS} held \
         forgeries ahead of it the bound is {release_bound_ms} ms",
        acquired_at - L_AT_MS
    );
    for (window, count) in verified.iter().enumerate() {
        assert!(
            *count <= verify_ceiling,
            "verify window {window}: {count} verifies, above the limiter budget plus one \
             release per interval ({verify_ceiling}); release pacing is not holding \
             (all windows: {verified:?})"
        );
    }
}
