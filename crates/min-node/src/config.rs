// SPDX-License-Identifier: Apache-2.0
//! Schema and TOML parser for the Min config.
//!
//! The caller resolves the path to the file (CLI: XDG, Android: `Context.getFilesDir()`).
//! The file is optional: if it is missing, the defaults are used. Parsing is strict:
//! unknown values of enum fields (for example `mode = "roaming"`) abort the start,
//! so that the user explicitly sees a typo / unsupported feature.

use min_identity::ADDRESS_LEN;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use min_transport::IfacContext;
use serde::Deserialize;

/// Default `self_interval_secs` for `[announce]`: 240s (production-safe).
/// Mirrors the reference RNS default (240s): it saves traffic and battery and does not hit
/// the announce rate cap on real deployments (on Android there is no `config.toml` ⇒
/// production uses exactly this compiled constant). Dev harnesses (Stand A, e2e tests)
/// lower the value explicitly via `[announce] self_interval_secs` in config.toml or
/// programmatically via `AnnounceConfig`, so that a peer learns about us quickly.
pub const DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS: u64 = 240;
/// Default `rate_cap_percent`: 2% bandwidth. Mirrors `Reticulum.py:ANNOUNCE_CAP = 2.0`.
pub const DEFAULT_ANNOUNCE_RATE_CAP_PERCENT: f32 = 2.0;
/// Default `capacity_bps` for the rate cap. 1 Mbps is reasonable for Wi-Fi/Ethernet.
/// For BLE/LoRa the caller must pass the real capacity via the config.
///
/// `ANNOUNCE-CAP-BANDWIDTH`, first half: a channel for the real bandwidth
/// now exists — [`min_transport::Transport::capacity_bps`] — and the budget
/// is computed via [`crate::announce_rate::effective_capacity_bps`]. The former carry (`SIM-FIND-7`)
/// described exactly its absence: on LoRa (5 kbit/s) the allowed 2% of the
/// implied 1 Mbit/s = 20 kbit/s, i.e. **four times the whole channel
/// bandwidth** — the limiter constrained nothing exactly where it was needed.
///
/// The second half is still open: no production transport reports its bandwidth yet
/// (all answer `None` explicitly, with the reasoning why), so for now it comes from config.
/// So today the value still comes from the config. A number proving that the limit triggers
/// is also not there yet — the simulator scene provides it.
pub const DEFAULT_ANNOUNCE_CAPACITY_BPS: u64 = 1_000_000;
/// Default `window_secs` for the rolling-window byte counter. The reference RNS uses ~60 s.
pub const DEFAULT_ANNOUNCE_WINDOW_SECS: u64 = 60;
/// Default `[path] ttl_secs`: 7 days. Mirrors `Transport.py:DESTINATION_TIMEOUT = 7*24*60*60`.
pub const DEFAULT_PATH_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// GC tick interval for the path table. 60 seconds: frequent enough for the TTL to work,
/// but it does not load the event loop.
pub const PATH_GC_INTERVAL_SECS: u64 = 60;

/// Default `[pathfinder] request_timeout_secs`: 15s. Mirrors
/// `Transport.py:PATH_REQUEST_TIMEOUT = 15.0`.
pub const DEFAULT_PATHFINDER_REQUEST_TIMEOUT_SECS: u64 = 15;

/// Default `[outbox] tick_interval_secs`: 10s. The period of the tick that processes pending
/// outbox rows (transport-failure retry / manual resurrect). Production = 10s;
/// tests lower it for a deterministic check of BUG-1 (empty-payload race).
pub const DEFAULT_OUTBOX_TICK_INTERVAL_SECS: u64 = 10;

/// MSGR-DELIVERY: default `[outbox] unacked_deadline_secs`: 30s. How long we wait for a
/// delivery ACK before considering the send lost and returning the row to the
/// queue for a retry. It is of the same order as `RATCHET_PENDING_TTL` (30s):
/// longer than any reasonable RTT in the mesh (SIM-CAMPAIGN-1 measurement: TTFD 270-570ms,
/// convergence over ≤8 hops 20-70ms), but short enough that the retry happens
/// within the same window of the peer's presence.
pub const DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS: u64 = 30;

/// MSGR-DELIVERY: default `[outbox] queue_ttl_secs`: 7 days (decision
/// 2026-07-25). How long a message stays in the outgoing queue, surviving the peer's
/// offline windows, before it becomes an honest "not delivered". It covers a
/// night without connectivity, a trip, a drained phone and a local shutdown.
/// It is configurable not "for the future", but so that the simulation can check
/// TTL expiry within a 300s run.
pub const DEFAULT_OUTBOX_QUEUE_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: default
/// `[outbox] offline_handoff_after_attempts`: **1**, i.e. after ONE unanswered
/// retry of the delivery tick (≈60 s after sending: the 30 s ACK window +
/// the first 30 s backoff), the message additionally goes out on an offline envelope to a
/// propagation node.
///
/// **Why the count of attempts at all, rather than the session state.** The sender has no
/// sign that "the peer has left": the MLS session stays `is_established`, and the Link
/// lives in the registry for `STALE_TIME + STALE_GRACE` = 725 s after the counterpart
/// has disappeared. The only clue is silence, i.e. no ACK arriving.
///
/// **Why 1, and why this is a hypothesis rather than a conclusion.** Symmetry with the already
/// accepted decision: an unknown peer gets the offline leg via
/// `SECURE_SEND_ESTABLISH_TTL` = 30 s, whereas here the same 30 s gets one ACK wait window
/// added, which was absent in that case. The cost of an error on the smaller
/// side is an extra stamp + Link + Resource on the node for a message that
/// would have arrived on the next direct retry; on the larger side the message does not reach
/// the node at all if the sender drops off the network earlier. The value is a knob precisely
/// so that it is measured by a campaign rather than picked by taste.
///
/// `0` = send on the very first unanswered tick. A threshold above any
/// number of attempts reachable within `queue_ttl_secs` effectively disables the leg:
/// that is exactly what the simulator's counterfactual arm relies on
/// (`--set node_config.offline_handoff_after_attempts=1000`).
pub const DEFAULT_OUTBOX_OFFLINE_HANDOFF_AFTER_ATTEMPTS: u32 = 1;

/// `DELIVERY-REDRIVE-POLICY`: what the announce of a returning peer does with its
/// queue rows. The default is [`RedriveOnAnnounce::All`], that is, the behaviour
/// that existed before this knob appeared.
pub const DEFAULT_OUTBOX_REDRIVE_ON_ANNOUNCE: RedriveOnAnnounce = RedriveOnAnnounce::All;
/// Default `[pathfinder] retry_grace_secs`: 5s. Mirrors `pathfinder::PATHFINDER_G`.
pub const DEFAULT_PATHFINDER_RETRY_GRACE_SECS: u64 = 5;
/// Default `[pathfinder] retry_jitter_ms`: 500ms. Mirrors `pathfinder::PATHFINDER_RW_MS`.
pub const DEFAULT_PATHFINDER_RETRY_JITTER_MS: u64 = 500;
/// Default `[pathfinder] retries`: 1 retry, 2 attempts in total. Mirrors
/// `pathfinder::PATHFINDER_R`.
pub const DEFAULT_PATHFINDER_RETRIES: u32 = 1;

/// `PKT-F1`: default `[resource] proof_knocks`: the cap on knocks at a silent
/// `RESOURCE_PRF`. The value lives in `min-resource` (where the mechanism itself and
/// its derivation are), here it is only mirrored, so that a second number does not appear.
pub const DEFAULT_RESOURCE_PROOF_KNOCKS: u32 = min_resource::consts::MAX_PROOF_KNOCKS;

/// `TRANSPORT-BATTERY-AWARE`: default `[power] stale_after_mins`. Android's
/// push loop re-sends a reading every 1-2 minutes (see the FFI/Kotlin call
/// sites); this stays comfortably above that cadence so a couple of missed
/// pushes under scheduling jitter don't flip relay off, while a genuinely
/// backgrounded/killed app still goes stale within a few minutes rather than
/// relaying on a day-old reading.
pub const DEFAULT_POWER_STALE_AFTER_MINS: u64 = 5;

/// Top-level config. All sections are optional.
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The `[resource]` section: Resource proof knocks and incoming-byte budgets.
    #[serde(default)]
    pub resource: ResourceConfig,
    /// The `[transport]` section: whether the node forwards foreign traffic.
    #[serde(default)]
    pub transport: TransportConfig,
    /// The `[announce]` section: self-announce period and announce rate cap.
    #[serde(default)]
    pub announce: AnnounceConfig,
    /// The `[path]` section: path-table entry TTL.
    #[serde(default)]
    pub path: PathConfig,
    /// The `[pathfinder]` section: path-request timeouts and retries.
    #[serde(default)]
    pub pathfinder: PathfinderConfig,
    /// The `[outbox]` section: outbox tick period and delivery retry timing.
    #[serde(default)]
    pub outbox: OutboxConfig,
    /// The `[ratchet]` section: the 1-1 secure session handshake.
    #[serde(default)]
    pub ratchet: RatchetConfig,
    /// The `[propagation]` section: LXMF propagation node and its anti-spam rules.
    #[serde(default)]
    pub propagation: PropagationConfig,
    /// The `[interface.<name>]` sections, keyed by section name.
    #[serde(default)]
    pub interface: HashMap<String, InterfaceConfig>,
    /// The `[ble]` section: BLE battery profile.
    #[serde(default)]
    pub ble: BleConfig,
    /// The `[auto_iface]` section: Wi-Fi multicast peer discovery.
    #[serde(default)]
    pub auto_iface: AutoIfaceConfig,
    /// The `[power]` section: battery gate on relaying.
    #[serde(default)]
    pub power: PowerConfig,
    /// The `[link_pq]` section: PQ upgrade of Links.
    #[serde(default)]
    pub link_pq: LinkPqConfig,
    /// The `[channels]` section: admission of found channels.
    #[serde(default)]
    pub channels: ChannelsConfig,
    /// The `[bundle_serve]` section: limits on answering bundle requests.
    #[serde(default)]
    pub bundle_serve: BundleServeConfig,
}

/// `CHANNEL-S7`: default `[channels] card_stamp_cost`, about
/// 2^13 attempts. Fixed by measurement (2026-09-27,
/// `examples/card_stamp_cost.rs`): a Redmi Note 8 Pro pays 11.1 s on
/// average, cost 14 would be 22.2 s; the user's ceiling is 15 s.
pub const DEFAULT_CARD_STAMP_COST: u32 = 13;

/// The `[channels]` section.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct ChannelsConfig {
    /// Work a found channel's card stamp must carry before it enters the
    /// found list ([`crate::channel_card::card_stamp_valid`]). `0` checks
    /// nothing.
    pub card_stamp_cost: u32,
}

impl Default for ChannelsConfig {
    fn default() -> Self {
        Self {
            card_stamp_cost: DEFAULT_CARD_STAMP_COST,
        }
    }
}

/// TASK-170 §3.0: default `[bundle_serve] window_secs`, `BUNDLE_SERVE_WINDOW`.
pub const DEFAULT_BUNDLE_SERVE_WINDOW_SECS: u64 = 10 * 60;
/// `BUNDLE_SERVE_SELF_PER_HOP`: each answer about itself costs a fresh
/// ML-DSA signature and a Resource of about 5 KB.
pub const DEFAULT_BUNDLE_SERVE_SELF_PER_HOP: u32 = 16;
/// Answers per Link to an asker the Link did not identify.
pub const DEFAULT_BUNDLE_SERVE_ANSWERS_PER_LINK: u32 = 16;
/// `BUNDLE_SERVE_CLIENT_BYTES`, about 1100 bundles: a group of 1000 is
/// pulled in one go.
pub const DEFAULT_BUNDLE_SERVE_CLIENT_BYTES: u64 = 8_000_000;
/// `BUNDLE_SERVE_NODE_BYTES`, 64 MiB, after `DEFAULT_MAX_INCOMING_BYTES_GLOBAL`
/// (`resource_budget.rs`): an identity is cheap, so per-client budgets alone
/// bound nothing.
pub const DEFAULT_BUNDLE_SERVE_NODE_BYTES: u64 = 64 * 1024 * 1024;
/// A phone's answers about members of its groups per Link.
pub const DEFAULT_BUNDLE_SERVE_MEMBER_ANSWERS_PER_LINK: u32 = 16;
/// A phone's answers about members of its groups in all, about 450 KB.
pub const DEFAULT_BUNDLE_SERVE_MEMBER_ANSWERS: u32 = 64;

/// Section `[bundle_serve]`: what a node answers about bundles per window
/// (plan `pq-pair-envelope.md` §3.0, "serve limits"). The numbers are
/// initial; arm (e) closes them.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct BundleServeConfig {
    /// Length of the window the limits below are counted over, in seconds.
    pub window_secs: u64,
    /// Answers about this node's own address, per previous hop.
    pub self_per_hop: u32,
    /// Answers about clients per Link to an unidentified asker.
    pub answers_per_link: u32,
    /// Bytes about clients per identified asker.
    pub client_bytes: u64,
    /// Bytes about clients the node serves in all.
    pub node_bytes: u64,
    /// Answers about members of this node's groups per Link.
    pub member_answers_per_link: u32,
    /// Answers about members of this node's groups in all.
    pub member_answers: u32,
}

impl Default for BundleServeConfig {
    fn default() -> Self {
        Self {
            window_secs: DEFAULT_BUNDLE_SERVE_WINDOW_SECS,
            self_per_hop: DEFAULT_BUNDLE_SERVE_SELF_PER_HOP,
            answers_per_link: DEFAULT_BUNDLE_SERVE_ANSWERS_PER_LINK,
            client_bytes: DEFAULT_BUNDLE_SERVE_CLIENT_BYTES,
            node_bytes: DEFAULT_BUNDLE_SERVE_NODE_BYTES,
            member_answers_per_link: DEFAULT_BUNDLE_SERVE_MEMBER_ANSWERS_PER_LINK,
            member_answers: DEFAULT_BUNDLE_SERVE_MEMBER_ANSWERS,
        }
    }
}

/// The `[link_pq]` section — `LINK-PQ-UPGRADE`.
///
/// In the first slice the upgrade runs on the node's own `lxmf.propagation`
/// destination only; this section tunes it, it does not choose where it runs.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct LinkPqConfig {
    /// Versions of the upgrade this node takes as R and offers as I
    /// (`accepted_versions`, at I also `supported_versions`, §3.8). Empty
    /// turns the upgrade off: R admits no `ANNOUNCE`, I fails with
    /// `no_common_version` before any Link. Versions outside `1..=8` are
    /// ignored with a warning.
    pub accepted_versions: Vec<u8>,
    /// §6.4: a verified peer claim spends the claimed peer's own budget, not
    /// the anonymous one. `false` puts every M1 on the anonymous budget of its
    /// previous hop (the control arm of N14).
    pub separate_peer_budget: bool,
}

impl Default for LinkPqConfig {
    fn default() -> Self {
        Self {
            accepted_versions: vec![min_ratchet::link_upgrade::LINK_PQ_UPGRADE_V1],
            separate_peer_budget: true,
        }
    }
}

impl LinkPqConfig {
    /// [`Self::accepted_versions`] as the bitmask the protocol carries.
    pub fn versions(&self) -> min_ratchet::link_upgrade::VersionSet {
        use min_ratchet::link_upgrade::{VersionSet, LINK_PQ_MAX_VERSION};
        self.accepted_versions
            .iter()
            .fold(VersionSet::EMPTY, |set, &version| {
                if (1..=LINK_PQ_MAX_VERSION).contains(&version) {
                    set.with(version)
                } else {
                    tracing::warn!(version, "link_pq.accepted_versions: out of range, ignored");
                    set
                }
            })
    }
}

/// The `[auto_iface]` section: parameters of the Wi-Fi leg (multicast peer discovery).
#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields, default)]
pub struct AutoIfaceConfig {
    /// Peering group: an arbitrary string from which BOTH
    /// the multicast address AND the peering hash are derived. If not set, the public RNS constant
    /// `b"reticulum"` ([`min_transport::auto_iface::DEFAULT_GROUP_ID`]),
    /// that is, all neighbours on L2 who know it can hear it.
    ///
    /// This is **not authentication**: the group is transmitted in the clear and
    /// is guessable by brute force. It provides segmentation ("two stands on one
    /// switch do not see each other" — not privacy. Privacy on
    /// the data leg is provided by IFAC (`[interface.*]`), and one does not replace the other.
    pub group_id: Option<String>,
}

/// Step 6 S5 (D7): BLE battery profile. The exact scan/advertise intervals
/// are set on the Android side (`BleRadioManager`) according to this profile:
/// `ble-reticulum` `power_mode` gives only the semantics, not ms.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum BlePowerMode {
    /// Continuous scan, discovery <5s: faster, more expensive on battery.
    Aggressive,
    /// Periodic ~5s (default): a balance.
    #[default]
    Balanced,
    /// Minimal ~10s: saves battery, slower discovery.
    Saver,
}

impl BlePowerMode {
    /// Stable string for FFI (Kotlin maps it to Scan/AdvertiseSettings).
    pub fn as_str(&self) -> &'static str {
        match self {
            BlePowerMode::Aggressive => "aggressive",
            BlePowerMode::Balanced => "balanced",
            BlePowerMode::Saver => "saver",
        }
    }
}

/// The `[ble]` section.
#[derive(Debug, Deserialize, Clone, Copy, Default)]
#[serde(deny_unknown_fields, default)]
pub struct BleConfig {
    /// Battery profile the Android side maps to scan/advertise intervals.
    pub power_mode: BlePowerMode,
}

/// Whether the node forwards traffic not addressed to it (`[transport] mode`).
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// Never forward foreign traffic (default, threat-model §Layer 2).
    #[default]
    Off,
    /// Always forward (explicit opt-in).
    ///
    /// `"auto"` is a historical alias of this same mode; the battery condition
    /// is absent. A separate variant promised the Briar pattern ("on charge + Wi-Fi +
    /// battery > 50%"), but the condition was implemented nowhere, and the three-arm measurement
    /// on one scene (`ble_relay_e2e`) showed `on` and `auto` indistinguishable
    /// (1.82 s both) with total absence of delivery on `off`. The alias is kept,
    /// so that an existing config with `mode = "auto"` does not stop parsing.
    #[serde(alias = "auto")]
    On,
}

/// The `[transport]` section.
#[derive(Debug, Deserialize, Clone, Copy, Default)]
#[serde(deny_unknown_fields, default)]
pub struct TransportConfig {
    /// Relay policy for foreign traffic; `off` by default.
    pub mode: TransportMode,
}

/// `TRANSPORT-BATTERY-AWARE`: gentle-relay power config. Independent of
/// `TransportMode` (`TRANSPORT-AUTO-NO-BATTERY-GATE` kept `"auto"` a bare
/// alias of `"on"` — no battery condition lives in the mode enum); this is
/// the second, orthogonal gate `node::power::should_relay` ANDs with it.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct PowerConfig {
    /// Platform fact, not a user preference — see [`crate::power::Platform`].
    /// `#[serde(skip)]`: no `config.toml` key sets this (`deny_unknown_fields`
    /// rejects an attempted `platform = "..."` as unknown); the binary
    /// embedding this crate sets it (`min-ffi::finalize_start` forces
    /// `HasBattery` on every Android node start).
    #[serde(skip)]
    pub platform: crate::power::Platform,
    /// How long a pushed `NodeCommand::SetPowerState` reading stays valid
    /// before it is stale ⇒ unknown ⇒ fail-closed. Only matters for
    /// `Platform::HasBattery` — `NoBattery` is never gated.
    pub stale_after_mins: u64,
}

impl Default for PowerConfig {
    fn default() -> Self {
        Self {
            platform: crate::power::Platform::NoBattery,
            stale_after_mins: DEFAULT_POWER_STALE_AFTER_MINS,
        }
    }
}

/// `PKT-F1`: the policy for repairing the one-shot `RESOURCE_PRF`.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct ResourceConfig {
    /// How many times the sender that has handed over all parts "knocks" with a repeat
    /// of the last part without waiting for the proof. `0` means the mechanism is off
    /// entirely (no knocks, no TIME_WAIT traces at the receiver).
    ///
    /// It is configurable not "for the future": the edit ADDS packets, and the scene may
    /// be limited by the air time: the toggle is both the measurement arm (counterfactual) and
    /// a way to turn the mechanism off where it does harm.
    pub proof_knocks: u32,
    /// `LINK-BUDGET-PRODUCT`: the global cap on bytes of SIMULTANEOUSLY declared
    /// incoming Resources of the node, on top of the per-Link `MAX_INCOMING_BYTES`. `0` —
    /// the cap is lifted (counterfactual measurement arm). Default —
    /// [`crate::resource_budget::DEFAULT_MAX_INCOMING_BYTES_GLOBAL`] (64 MiB);
    /// **not** `0`, because Android runs on `Config::default()`.
    pub max_incoming_bytes_global: usize,
    /// `PROP-TRANSFER-LIMITS-UNPORTED` (the cumulative half): the rate
    /// of absorbing the declared bytes of incoming Resources, bytes/s: a token
    /// bucket on top of [`Self::max_incoming_bytes_global`]. It limits
    /// repeated completed transfers (N × 8 MiB in a row), which
    /// the simultaneous cap does not see. `0`: rate lifted (counterfactual). Default
    /// — [`crate::resource_budget::DEFAULT_MAX_INCOMING_BYTES_PER_SEC`]
    /// (1 MiB/s); **not** `0` for the same reason as the cap.
    pub max_incoming_bytes_per_sec: u64,
}

impl Default for ResourceConfig {
    fn default() -> Self {
        Self {
            proof_knocks: DEFAULT_RESOURCE_PROOF_KNOCKS,
            max_incoming_bytes_global: crate::resource_budget::DEFAULT_MAX_INCOMING_BYTES_GLOBAL,
            max_incoming_bytes_per_sec: crate::resource_budget::DEFAULT_MAX_INCOMING_BYTES_PER_SEC,
        }
    }
}

/// The `[announce]` section: the periodic self-announce and the announce rate cap.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct AnnounceConfig {
    /// Period of the periodic self-announce.
    pub self_interval_secs: u64,
    /// Bandwidth cap for announces on the interface, in percent.
    pub rate_cap_percent: f32,
    /// Assumed capacity of the interface in bits/sec (for computing the rate cap).
    /// Default 1 Mbps. For LoRa/BLE, lower it to the real capacity.
    pub capacity_bps: u64,
    /// Sliding window for the rolling counter, in seconds.
    pub window_secs: u64,
    /// The endpoint a wrapped server node puts in its
    /// self-announce. Set by `min run --listen … --public-endpoint`, never
    /// read from `config.toml`: the key in it belongs to the node's state.
    #[serde(skip)]
    pub endpoint: Option<crate::profile::EndpointHint>,
}

impl Default for AnnounceConfig {
    fn default() -> Self {
        Self {
            self_interval_secs: DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS,
            rate_cap_percent: DEFAULT_ANNOUNCE_RATE_CAP_PERCENT,
            capacity_bps: DEFAULT_ANNOUNCE_CAPACITY_BPS,
            window_secs: DEFAULT_ANNOUNCE_WINDOW_SECS,
            endpoint: None,
        }
    }
}

/// The `[path]` section: the path table.
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct PathConfig {
    /// TTL for path-table entries, in seconds. A record older than the TTL is evicted by GC.
    pub ttl_secs: u64,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            ttl_secs: DEFAULT_PATH_TTL_SECS,
        }
    }
}

/// Configuration of the path-request resolver (in-loop state machine, Phase 3b).
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct PathfinderConfig {
    /// How long to wait for a reply to a single PathRequest. Reference RNS:
    /// `Transport.py:PATH_REQUEST_TIMEOUT = 15s`.
    pub request_timeout_secs: u64,
    /// Base grace between retry attempts. Reference: `pathfinder::PATHFINDER_G`.
    pub retry_grace_secs: u64,
    /// Additional jitter (0..=value) on top of the grace, ms. Reference: `PATHFINDER_RW_MS`.
    pub retry_jitter_ms: u64,
    /// Number of retry attempts after the first (PR sends in total = retries + 1).
    /// Reference: `PATHFINDER_R = 1`.
    pub retries: u32,
}

impl Default for PathfinderConfig {
    fn default() -> Self {
        Self {
            request_timeout_secs: DEFAULT_PATHFINDER_REQUEST_TIMEOUT_SECS,
            retry_grace_secs: DEFAULT_PATHFINDER_RETRY_GRACE_SECS,
            retry_jitter_ms: DEFAULT_PATHFINDER_RETRY_JITTER_MS,
            retries: DEFAULT_PATHFINDER_RETRIES,
        }
    }
}

/// `DELIVERY-REDRIVE-POLICY`: three arms of one mechanism "a peer announced itself —
/// do not wait for the backoff".
///
/// The mechanism exists in the code twice and follows different rules: the announce path
/// lifts the backoff from ALL `in_flight` rows of the peer; the session-appearance path only
/// from those that already missed the deadline (`attempts > 1`). The difference lies in the rows
/// whose ACK wait window has not yet expired: retrying them is a second
/// copy of the message, while the ACK for the first is still on its way.
///
/// Which arm is right is a question for measurement, not for reading the code, so both (and
/// the counterfactual "no mechanism") are exposed in the config: `--set
/// node_config.redrive_on_announce=retried` in a simulator campaign.
///
/// **Measurement 2026-08-12, which is what decided it.** All arms in one binary, `--jobs 1`
/// (with 8 threads the instrument lies: `SIM-GATE-LOAD-SENSITIVITY`).
///
/// `lossy_sweep` (2 nodes, 10% loss, 40 runs per arm) is the only
/// scene where the arms diverge on DELIVERY:
/// ```text
///   arm      delivery (mean)   worst run   frames
///   all       0.987                0.950           353
///   retried   0.932                0.733           342
///   off       0.913                0.517           338
/// ```
/// The gain of the wide arm is not in the median (≈0.95 for all arms), but in the tail: under
/// losses the ACK itself gets lost, and a row whose window is still "open" is in fact already
/// orphaned: the narrow arm waits for the full backoff in vain.
///
/// The cost of the wide capture where the ACK arrives: `churn_cold` +26 copies of bodies (+14% to
/// `ctx.ratchet`), `chat_then_peer_left` +52 frames (one pulled-up row
/// drags along an extra Link handshake and a whole Resource transfer) — with
/// delivery 1.000 in all three arms. This cost does not lower delivery anywhere, including
/// the dense radio scene `ble_sparse` (30 nodes, 14% collisions): 0.047 against
/// 0.053 with overlapping spreads: the arms are indistinguishable there.
///
/// The `off` counterfactual also proved that the mechanism is needed as such:
/// `churn_direct` p95 66 s → 56 s, and it is the narrow arm that already gives this.
///
/// Hence the default stayed `All`: delivery under losses costs more than extra copies on
/// a quiet scene. Revisit it with the same measurement, not with reasoning.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RedriveOnAnnounce {
    /// Lift the backoff from all `in_flight` rows of the peer, including those whose ACK window
    /// is still open. Fast recovery at the cost of possible duplicates on the wire.
    #[default]
    All,
    /// Lift the backoff only from rows that have already missed at least one deadline
    /// (`attempts > 1`); the ACK window is untouched. The same rule as on the path
    /// of session appearance (`PKT-F19`).
    Retried,
    /// Counterfactual arm: the announce does not touch the queue at all; only
    /// the `delivery_backoff_ms` ladder (30 s → 60 s → … → an hour) works.
    Off,
}

/// Configuration of the outbox tick. Period of processing pending rows (retry/resurrect).
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct OutboxConfig {
    /// Period of the tick that processes pending outbox rows, in seconds. Production 10s;
    /// minimum 1s (0 → tokio `interval` panic, clamped in `node_loop`).
    pub tick_interval_secs: u64,
    /// MSGR-DELIVERY: how long to wait for a delivery ACK before a retry, in seconds.
    /// See [`DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS`].
    pub unacked_deadline_secs: u64,
    /// MSGR-DELIVERY: TTL of the outgoing queue, in seconds. On expiry the row
    /// becomes `dead` → the UI shows "not delivered".
    /// See [`DEFAULT_OUTBOX_QUEUE_TTL_SECS`].
    pub queue_ttl_secs: u64,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: how many unanswered retries
    /// to tolerate before additionally handing the message to a propagation node.
    /// See [`DEFAULT_OUTBOX_OFFLINE_HANDOFF_AFTER_ATTEMPTS`].
    pub offline_handoff_after_attempts: u32,
    /// `DELIVERY-REDRIVE-POLICY`: what a peer's announce does with its queue.
    /// See [`RedriveOnAnnounce`].
    pub redrive_on_announce: RedriveOnAnnounce,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            tick_interval_secs: DEFAULT_OUTBOX_TICK_INTERVAL_SECS,
            unacked_deadline_secs: DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS,
            queue_ttl_secs: DEFAULT_OUTBOX_QUEUE_TTL_SECS,
            offline_handoff_after_attempts: DEFAULT_OUTBOX_OFFLINE_HANDOFF_AFTER_ATTEMPTS,
            redrive_on_announce: DEFAULT_OUTBOX_REDRIVE_ON_ANNOUNCE,
        }
    }
}

/// `COLD-START-STALL-UNDER-LOSS`: whether to drop the handshake immediately once
/// the retransmits of its stage are exhausted. Default: yes; `false` is kept as a counterfactual
/// measurement arm, not as a production mode.
pub const DEFAULT_RATCHET_HANDSHAKE_FAIL_FAST: bool = true;

/// `COLD-START-STALL-UNDER-LOSS`: how much MORE to wait after the exhaustion
/// of the stage's retransmits before dropping the entry.
///
/// Zero by default, and this is not a "just in case": the knob is needed by two measurements —
/// a dummy arm (dropping at the same ~29 s as the TTL: it separates "unblocked the
/// queue" from "re-rolled the loss dice") and to slow channels, where the peer's reply
/// physically does not make it into the stage window.
pub const DEFAULT_RATCHET_HANDSHAKE_STAGE_GRACE_SECS: u64 = 0;

/// `SIM-AB-SPLIT-NO-CONFIG-LEVER`: pull part B of the PQ bundle at once together with
/// part A, and not only by `prekey_wanted_is_set` (the real intention
/// to write to this peer). Default `false` (lazy pull, `BUNDLE-B-LAZY-PULL`
/// stays the default behaviour); `true` is the A/B measurement arm that pays
/// part B for every peer, including those to whom nobody intends to write.
pub const DEFAULT_PQ_BUNDLE_EAGER_PREKEY: bool = false;

/// Settings of the 1-1 secure session (MLS handshake).
#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields, default)]
pub struct RatchetConfig {
    /// `COLD-START-STALL-UNDER-LOSS`: treat the handshake as dead as soon as
    /// its stage has exhausted its retransmits (1+2+4 s), without sitting out
    /// `RATCHET_PENDING_TTL` = 30 s.
    ///
    /// **The measurement for which the knob appeared** (`lossy_sweep`, 2 nodes, 10%
    /// loss, 60 s, `--jobs 1`): the last retransmit of the stage went out at about the 7th
    /// second, it became dead at about the 11th, and the entry lived until 30 s, and in
    /// the remaining ~19 s EVERY send to this peer got `AlreadyInFlight`
    /// and silently stayed in the queue. In runs where this happened twice,
    /// the run went into total silence: `e2e.silent` 60 of 60 with `failed` = 0.
    pub handshake_fail_fast: bool,
    /// `COLD-START-STALL-UNDER-LOSS`: the deferral of the drop after the stage is exhausted.
    /// See [`DEFAULT_RATCHET_HANDSHAKE_STAGE_GRACE_SECS`].
    pub handshake_stage_grace_secs: u64,
    /// `SIM-AB-SPLIT-NO-CONFIG-LEVER`: see [`DEFAULT_PQ_BUNDLE_EAGER_PREKEY`].
    pub pq_bundle_eager_prekey: bool,
}

impl Default for RatchetConfig {
    fn default() -> Self {
        Self {
            handshake_fail_fast: DEFAULT_RATCHET_HANDSHAKE_FAIL_FAST,
            handshake_stage_grace_secs: DEFAULT_RATCHET_HANDSHAKE_STAGE_GRACE_SECS,
            pq_bundle_eager_prekey: DEFAULT_PQ_BUNDLE_EAGER_PREKEY,
        }
    }
}

/// What the client pays for the right to upload an envelope to a propagation node (`PKT-F10b`).
/// The choice is a trade-off "work against metadata", and it is deliberate.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum UploadAuth {
    /// Pay PoW (envelope `ver=4`) and remain **anonymous** to the node.
    /// Default: an unknown node is the ordinary case.
    #[default]
    Stamp,
    /// Identify yourself via `LINKIDENTIFY` and upload without work (envelope `ver=3`).
    /// Works only if the node keeps us in `allow_unstamped_from`.
    /// **The price is metadata:** the node learns that exactly this key uploaded
    /// (the content remains closed, SEC-3).
    Identify,
}

/// `PROP-NO-ADMISSION-NO-THROTTLE`: whom the node admits to upload/sync at all.
///
/// Orthogonal to [`PropagationConfig::allow_unstamped_from`]: that one is the list
/// of PRIVILEGES (may skip payment), while this one is the list of ADMISSION (may upload at all).
/// Putting admission on the privilege list would silently change the meaning
/// of the setting for everyone who set it.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PropagationAdmission {
    /// Admit everyone (today's behaviour). Default ⇒ zero regression and
    /// an honest counterfactual arm.
    #[default]
    Open,
    /// Admit only those whose key-core hash is in
    /// [`PropagationConfig::allowed_uploaders`] (a private node). A stranger
    /// is refused on both legs, while the Link stays alive.
    AllowList,
}

/// LXMF Propagation Node (Step 4.5) + anti-spam `PKT-F10b`.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct PropagationConfig {
    /// The node works as a propagation node (accepts foreign LXMF into the queue
    /// store-and-forward and delivers to the recipient on its Announce).
    pub enabled: bool,
    /// **Node:** require a paid envelope (`ver=4` + valid PoW) from
    /// everyone except those listed in [`Self::allow_unstamped_from`].
    ///
    /// Before `PKT-F10b` the flag was a tombstone: it promised an LXMF stamp over the plaintext,
    /// which the node does not see (SEC-3), so `true` broke config loading
    /// (`PKT-F10`). Now the work is computed over the ENVELOPE bytes, and the node
    /// checks it without decrypting, and the flag again means exactly what
    /// it says. Default `true`: an unprotected queue fills up for free.
    pub enforce_stamps: bool,
    /// The PoW cost in bits: the sender tries ≈`2^cost` candidates,
    /// the node checks one hash. Default [`DEFAULT_STAMP_COST`] = **10** —
    /// a deliberate deviation from the LXMF reference minimum (13 =
    /// `max(0, PROPAGATION_COST(16) - FLEX(3))`, `LXMRouter.py:2121`).
    ///
    /// **The price was measured, not estimated** (`stamp_cost_price_measured`, release,
    /// one desktop core): `10` → **0.33 s**, `13` → 2.65 s, `16` → 22.4 s.
    /// On a weak Android expect ×5–10 on top of these numbers, and it is paid on EVERY
    /// upload while offline, that is, right in the UX of the first offline message.
    /// **Why 10 and not 13 (the decision of 2026-07-31):** for LXMF the stamp
    /// is computed by a desktop daemon; for us it is a phone in a pocket, and 2.65 s of a core
    /// of a desktop mean ~15–25 s of waiting on it for EVERY offline message.
    /// The asymmetry "the sender pays `2^cost`, the node checks one hash" does not suffer
    /// from lowering: it is multiplicative, not additive, and the node's storage
    /// is protected together with the second lever: the queue caps.
    ///
    /// **The price declared by the node overrides this one, not the other way round.** G6 taught
    /// the announce to report it: field `[10..14]` in app-data (layout: header of
    /// `pn_announce.rs`, field `PnAnnounce::stamp_cost`), the client carries it into
    /// `node_stamp_cost` and pays
    /// `node_stamp_cost.unwrap_or(propagation_cfg.stamp_cost)` — a grep for this
    /// expression in `node.rs` gives exactly one hit. That is,
    /// the value here is a **fallback** for when the node has not said anything about itself.
    /// The previous wording of the comment claimed the opposite ("report it in
    /// announce cannot do it"); it was removed, not silently struck out, because
    /// it served as the premise of findings. The discriminator is the dedicated test
    /// `announced_stamp_cost_wins_over_local_config` (`node/tests.rs`, grep by
    /// name gives one hit; the line number does not live here, the file moves):
    /// the envelope is built with `stamp_cost: 8` and a declared price of `Some(2)`, and
    /// must carry a stamp computed for `2`.
    ///
    /// `0` = no work required (simulator scenes; in production it means switching off
    /// anti-spam; better honestly `enforce_stamps = false`).
    pub stamp_cost: u32,
    /// **Node:** who may upload without payment. Each element is the hex hash of the CORE
    /// of the uploader's keys (`SHA-256(X25519_pub ‖ Ed25519_pub)`, 48 chars),
    /// that is, exactly what `LINKIDENTIFY` proves. This is NOT the
    /// destination address: the address of a PQ-bound identity is computed with the ML-DSA key,
    /// which is absent from LINKIDENTIFY (see `PublicIdentity::hash`).
    pub allow_unstamped_from: Vec<String>,
    /// **Node:** admission policy (`PROP-NO-ADMISSION-NO-THROTTLE`). `Open`
    /// (default): admit everyone; `AllowList`: only
    /// [`Self::allowed_uploaders`] (a private node).
    pub admission: PropagationAdmission,
    /// **Node:** with [`PropagationAdmission::AllowList`], whom may be admitted at all to
    /// upload and sync. Each element is the hex hash of the CORE of keys (48 chars), the same
    /// format as [`Self::allow_unstamped_from`]; a separate list, because
    /// "admitted" and "admitted without payment" are different operator decisions.
    pub allowed_uploaders: Vec<String>,
    /// **Client:** what we pay for the upload with — work or a name.
    pub upload_auth: UploadAuth,
    /// **Node:** the queue cap in bytes (the sum of message sizes).
    /// On overflow the heaviest are evicted (`age × size`, a port of
    /// `LXMRouter.clean_message_store`). `0` = no cap (it was before
    /// `PKT-F10b`, and this meant "growing until the disk is full").
    pub max_queue_bytes: i64,
    /// **Node:** the cap per ONE recipient. A flood to one address evicts
    /// only its own queue, not others'. LXMF has no such thing.
    pub max_queue_bytes_per_dest: i64,
    /// **Node:** `CHANNEL-S3`: the cap on the archive of ONE channel, in bytes of posts.
    /// Beyond it, the oldest channel posts are evicted. `0` = no cap.
    pub archive_bytes_per_channel: i64,
    /// **Node:** TASK-265: how many channels the archive holds. A channel past
    /// it is refused; the archived ones keep posting. `0` = no cap.
    pub archive_max_channels: i64,
    /// **Node:** TASK-265: the cap on the whole archive, in bytes of posts. A
    /// post that would grow it past the cap is refused; nothing is evicted
    /// for it. `0` = no cap.
    pub archive_max_bytes: i64,
    /// **Node:** how many seconds a channel post lives in the archive; GC on the tick
    /// of the queue.
    pub archive_ttl_secs: u64,
    /// Hex (48 chars = `ADDRESS_LEN` = 24 bytes) destination hash of the propagation node TO WHICH
    /// the client pushes LXMF for an offline recipient (Step 4.5 Phase 3 client-side).
    /// `None` = the client does not use propagation (fail as before).
    pub node_dest_hex: Option<String>,
    /// `PROP-PEER-SYNC-ABSENT`, layer 1. **Node:** with which NEIGHBOURING
    /// propagation nodes the operator allows the queue to be synchronised.
    /// Each element is the hex destination hash of a neighbouring node (48 chars = `ADDRESS_LEN`),
    /// the same format as [`Self::node_dest_hex`], and NOT the key-core hash from
    /// [`Self::allow_unstamped_from`]: here we dial out, we do not check
    /// the presented name.
    ///
    /// # Why an operator list rather than autopeering (the decision of 2026-09-03)
    ///
    /// The reference implementation has a fork here, living in flags: `autopeer` /
    /// `autopeer_maxdepth` collect neighbours from announces, `static_peers` /
    /// `from_static_only` hold exactly what the operator entered
    /// (`LXMRouter.py:91-92`). **The second branch is taken, and the first is not built even
    /// behind a flag.** The reason is metadata privacy, not simplicity: autopeering
    /// requires that the node PUBLICLY declare itself a propagation node and accept
    /// unknown neighbours, after which the membership of the node network is enumerated by any
    /// observer listening to announces. For a civilian messenger that is exactly
    /// the map that must not be assembled.
    ///
    /// The name `peers`, not `static_peers`: in the reference, "static" is contrasted with
    /// dynamically collected peers, and we have no other kind of peers: the prefix
    /// would promise a non-existent second half. The grep anchor on the reference
    /// names (`static_peers`, `autopeer`, `from_static_only`, `max_peers`)
    /// lives in this paragraph on purpose.
    ///
    /// **There is no `max_peers` limiter** and it is not needed: the length of the list is set
    /// by the operator by hand, and `max_peers` protected against automatic collection.
    pub peers: Vec<String>,
    /// **Node:** how many delivery envelopes the node runs SIMULTANEOUSLY, when
    /// the recipient has returned to a non-empty queue.
    ///
    /// Both phases of one envelope are counted: the Link waiting for `LinkProof`, and
    /// the Resource started on it, because phase 1 by itself is not a cap:
    /// on a fast channel `LinkProof` returns within milliseconds, the slot
    /// is freed, and the next announce would queue as many transfers
    /// on top of those not yet arrived.
    ///
    /// `0` = no cap (behaviour before `PROP-DELIVERY-FANOUT-UNCAPPED`:
    /// N envelopes = N simultaneous `LinkRequest`s on the air, measured
    /// `prop_fanout_cap.rs`, M = N for N up to and including 50).
    pub max_concurrent_deliveries: usize,
    /// `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): after how many refusals
    /// in a row from ONE proven identity (within the window [`Self::throttle_secs`])
    /// the node starts answering it with `0xF6` on both legs. `0` = off
    /// (default).
    ///
    /// **An honest boundary, named before the code:** a throttle per identity is bypassed
    /// by generating a new identity (it is free), so this is a tool
    /// of the operator against a specific abusive client, and NOT a protection against
    /// DoS. Protection against DoS is held by the stamps and the global budget. Default `0`,
    /// because "enabled by default" would read as anti-DoS, which
    /// a throttle is not.
    pub throttle_after_rejects: u32,
    /// The throttle window in seconds: refusals older than the window are forgotten, and on expiry
    /// the window the throttle is lifted. It has meaning only when
    /// [`Self::throttle_after_rejects`] > 0.
    pub throttle_secs: u64,
}

/// Default PoW cost. **Not** the LXMF reference minimum (13): see
/// [`PropagationConfig::stamp_cost`]: measured 2.65 s against 0.33 s on one core
/// of a desktop, and a phone pays it on every offline upload.
pub const DEFAULT_STAMP_COST: u32 = 10;
/// `OFFLINE-STAMP-COST-FROM-NODE-UNBOUNDED`: the cap on the price the client
/// is willing to pay to a FOREIGN node.
///
/// The node declares the price itself (G6), and the client took it without any clamp, and
/// `crate::stamp::stamp_valid` is **always** false when `target_cost > 256`, whereas
/// `generate_envelope_stamp` spins a `loop` with no iteration limit. That is,
/// a declared 257 or above is not "expensive" but infeasible, with zero
/// probability of exit: the `spawn_blocking` thread burns a core forever (on a phone
/// that is the battery), and the result is awaited with `.await` right in the `node_loop` arm.
///
/// **Value = 16**: the LXMF reference maximum (`PROPAGATION_COST`) and the upper
/// point of the measured scale of [`PropagationConfig::stamp_cost`]: 22.4 s on one core
/// of a desktop, ×5–10 on a weak Android. Above this the node asks not for money, but for
/// our CPU, and the honest answer is a refusal of the upload, not a silent
/// payment.
pub const MAX_ACCEPTED_STAMP_COST: u32 = 16;
/// Queue cap by default: 64 MiB.
pub const DEFAULT_MAX_QUEUE_BYTES: i64 = 64 * 1024 * 1024;
/// Per-recipient cap by default: 4 MiB.
pub const DEFAULT_MAX_QUEUE_BYTES_PER_DEST: i64 = 4 * 1024 * 1024;
/// How many delivery envelopes the node runs at once by default — see
/// [`PropagationConfig::max_concurrent_deliveries`].
///
/// The number is not in the name on purpose: the value will outlive not every scene, while the name
/// outlives the value.
pub const DEFAULT_MAX_CONCURRENT_DELIVERIES: usize = 4;
/// Throttle window by default, in seconds. Meaningful only when the operator has enabled
/// the throttle (`throttle_after_rejects` > 0); the throttle itself is off by default.
pub const DEFAULT_THROTTLE_SECS: u64 = 60;

/// `CHANNEL-S3`: the channel archive on the node by default: 1 MiB of posts.
pub const DEFAULT_ARCHIVE_BYTES_PER_CHANNEL: i64 = 1024 * 1024;
/// `CHANNEL-S3`: the post lifetime in the archive by default: 30 days, as for the queue.
pub const DEFAULT_ARCHIVE_TTL_SECS: u64 = 30 * 24 * 3600;
/// TASK-265: channels in the archive by default. The product numbers for
/// channels are TASK-251's decision; this one only bounds the disk.
pub const DEFAULT_ARCHIVE_MAX_CHANNELS: i64 = 256;
/// TASK-265: the whole archive by default: 64 MiB, the size of the queue cap.
pub const DEFAULT_ARCHIVE_MAX_BYTES: i64 = 64 * 1024 * 1024;

impl Default for PropagationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            enforce_stamps: true,
            stamp_cost: DEFAULT_STAMP_COST,
            allow_unstamped_from: Vec::new(),
            admission: PropagationAdmission::default(),
            allowed_uploaders: Vec::new(),
            upload_auth: UploadAuth::default(),
            max_queue_bytes: DEFAULT_MAX_QUEUE_BYTES,
            max_queue_bytes_per_dest: DEFAULT_MAX_QUEUE_BYTES_PER_DEST,
            archive_bytes_per_channel: DEFAULT_ARCHIVE_BYTES_PER_CHANNEL,
            archive_max_channels: DEFAULT_ARCHIVE_MAX_CHANNELS,
            archive_max_bytes: DEFAULT_ARCHIVE_MAX_BYTES,
            archive_ttl_secs: DEFAULT_ARCHIVE_TTL_SECS,
            node_dest_hex: None,
            peers: Vec::new(),
            max_concurrent_deliveries: DEFAULT_MAX_CONCURRENT_DELIVERIES,
            throttle_after_rejects: 0,
            throttle_secs: DEFAULT_THROTTLE_SECS,
        }
    }
}

impl PropagationConfig {
    /// The archive caps of `CHANNEL-S3` and TASK-265.
    pub fn archive_limits(&self) -> min_store::channel_archive::ArchiveLimits {
        min_store::channel_archive::ArchiveLimits {
            per_channel_bytes: self.archive_bytes_per_channel,
            max_channels: self.archive_max_channels,
            total_bytes: self.archive_max_bytes,
        }
    }

    /// Parse `node_dest_hex` into the node's destination hash.
    /// `None` if the field is not set / invalid hex / wrong width.
    ///
    /// `PROP-NODE-DEST-HEX-TYPO-SILENT`: two of the three refusals shout, as the
    /// neighbours in this same `impl` ([`Self::allow_unstamped_hashes`],
    /// [`Self::allowed_uploader_hashes`]). Staying silent here costs more than there:
    /// the operator enters the field by hand (48 hex characters), and a single typo
    /// switches the offline leg off entirely: the caller gets "not hex", "wrong
    /// width" and "node not configured" the same `None`
    /// (`OfflineDecline::NoNode`), and there is no way to tell them apart by it.
    /// "Field not set" stays silent: that is the normal configuration.
    pub fn node_dest(&self) -> Option<[u8; ADDRESS_LEN]> {
        let h = self.node_dest_hex.as_ref()?;
        parse_address_hex(h, "propagation.node_dest_hex", "offline leg disabled")
    }

    /// Parsed `allow_unstamped_from`. Unreadable elements are discarded
    /// with a warning: silently accepting "a list of zero addresses" would mean
    /// demanding payment from someone the operator considered admitted.
    pub fn allow_unstamped_hashes(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.allow_unstamped_from
            .iter()
            .filter_map(|h| {
                parse_address_hex(h, "propagation.allow_unstamped_from", "entry is ignored")
            })
            .collect()
    }

    /// Parsed `allowed_uploaders` (`PROP-NO-ADMISSION-NO-THROTTLE`).
    /// The same parsing as [`Self::allow_unstamped_hashes`], but
    /// a separate list: an unreadable element is discarded with a warning, because
    /// silently narrowing/widening the circle of admitted would mean either locking
    /// the operator out of their own node, or letting in someone extra.
    pub fn allowed_uploader_hashes(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.allowed_uploaders
            .iter()
            .filter_map(|h| {
                parse_address_hex(h, "propagation.allowed_uploaders", "entry is ignored")
            })
            .collect()
    }

    /// Parsed [`Self::peers`] (`PROP-PEER-SYNC-ABSENT`, layer 1).
    ///
    /// The same parsing as for the neighbours in `impl`; the element format matches
    /// [`Self::node_dest_hex`], not the core hash lists. An unreadable
    /// element is discarded with a warning: silently accepting "a list of zero peers"
    /// would mean switching sync off entirely where the operator had enabled it, and
    /// there would be no way to tell this apart from "no peers set".
    ///
    /// The order is kept, duplicates are **not** removed: both are
    /// decisions of the peer-table level ([`crate::prop_peer::PeerTable`]), which
    /// knows the node's own address; config parsing does not know its own address.
    pub fn peer_hashes(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.peers
            .iter()
            .filter_map(|h| parse_address_hex(h, "propagation.peers", "entry is ignored"))
            .collect()
    }
}

/// One address of a propagation list or field, as the operator typed it.
/// An unreadable entry warns with `field` and what it costs (`outcome`),
/// so that "not hex" and "wrong width" stay apart from "not set".
fn parse_address_hex(h: &str, field: &str, outcome: &str) -> Option<[u8; ADDRESS_LEN]> {
    let bytes = match hex::decode(h) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(entry = %h, error = %e, "{field}: not hex — {outcome}");
            return None;
        }
    };
    match <[u8; ADDRESS_LEN]>::try_from(bytes) {
        Ok(arr) => Some(arr),
        Err(b) => {
            tracing::warn!(
                entry = %h,
                got = b.len(),
                want = ADDRESS_LEN,
                "{field}: wrong hash width — {outcome}"
            );
            None
        }
    }
}

/// Per-interface settings. Currently only the reserved `mode = "full"`.
/// The full `MODE_*` (Access Point / Roaming / Boundary / Gateway / Point-to-Point)
/// is deferred to Step 6 — see `docs/rns-diff/transport-routing.md` (`MODE_*`, G10).
#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    /// Interface mode; only `full` parses today.
    pub mode: InterfaceMode,
    /// Name of the network's IFAC segment (RNS `networkname`). IFAC is active when
    /// name AND/OR passphrase is set.
    #[serde(default)]
    pub network_name: Option<String>,
    /// Passphrase of the IFAC segment (RNS `passphrase`).
    #[serde(default)]
    pub passphrase: Option<String>,
    /// Size of the IFAC token in BITS (as in the RNS config). `None` → default
    /// of the interface. Resolved to bytes via [`InterfaceConfig::ifac_size_bytes`].
    #[serde(default)]
    pub ifac_size: Option<u32>,
}

/// L0 deferral: only `Full`. Any other value breaks parsing.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum InterfaceMode {
    /// `mode = "full"`, the only accepted value; it changes no behaviour yet.
    #[default]
    Full,
    // PointToPoint / AccessPoint / Roaming / Boundary / Gateway: to be added in Step 6.
}

impl InterfaceConfig {
    /// RNS `TCPInterface.DEFAULT_IFAC_SIZE`: 16 bytes (Min = TCP transport;
    /// `RNS/Interfaces/TCPInterface.py:77`).
    const DEFAULT_IFAC_SIZE_BYTES: usize = 16;
    /// RNS `IFAC_MIN_SIZE` (1 byte) × 8: the minimum accepted size in bits
    /// (`Reticulum.py:148,721`).
    const IFAC_MIN_BITS: u32 = 8;

    /// IFAC is enabled if `network_name` and/or `passphrase` is set (RNS:
    /// the interface gets IFAC with `ifac_netname` OR `ifac_netkey`).
    pub fn ifac_enabled(&self) -> bool {
        self.network_name.is_some() || self.passphrase.is_some()
    }

    /// Size of the IFAC token in BYTES. RNS semantics (`Reticulum.py:719-722`):
    /// a config in bits is accepted only when `>= IFAC_MIN_SIZE*8`, and is stored as
    /// `bits // 8`; otherwise the interface default applies (TCP = 16 bytes).
    pub fn ifac_size_bytes(&self) -> usize {
        match self.ifac_size {
            Some(bits) if bits >= Self::IFAC_MIN_BITS => (bits / 8) as usize,
            _ => Self::DEFAULT_IFAC_SIZE_BYTES,
        }
    }
}

/// By hand, so that the segment's passphrase stays out of logs.
impl std::fmt::Debug for InterfaceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterfaceConfig")
            .field("mode", &self.mode)
            .field("network_name", &self.network_name)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("ifac_size", &self.ifac_size)
            .finish()
    }
}

/// Failure to load `config.toml`.
///
/// The three variants are not a taxonomy "for the future", but three DIFFERENT answers
/// to the user: the environment did not provide the file; the file has a typo to be
/// fixed by a letter; the file is written without a single typo and asks for something that
/// the node cannot do. The former `anyhow::Error` carried this difference only in the text,
/// so the caller distinguished the cases either not at all, or by a substring.
///
/// The discriminator is needed before choosing the behaviour: `min-ffi` today swallows ANY
/// refusal with the default (`NodeApi::load_config_at`), and deciding "block the start
/// or not" can only be done by knowing which of the three cases this is.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file exists but could not be read: permissions, a broken medium, non-UTF-8.
    /// It answers for the environment, not for the config contents.
    #[error("read config {}", path.display())]
    Read {
        /// The config file that was opened.
        path: PathBuf,
        /// The I/O or UTF-8 error the read returned.
        #[source]
        source: std::io::Error,
    },
    /// The TOML does not fit the schema: a typo in a section or field name, an unknown
    /// value of an enum field, the wrong type. The user mis-typed with their fingers:
    /// it is fixed by correcting a letter.
    #[error("parse config {}", path.display())]
    Malformed {
        /// The config file that was parsed.
        path: PathBuf,
        /// The TOML deserializer's error, with the offending location.
        #[source]
        source: toml::de::Error,
    },
    /// The file parses in full, with no typos: it asks for
    /// functionality that does not exist in the node (today: several
    /// IFAC segments with a node-global IFAC context, see
    /// [`Config::validate_ifac`]). It is not fixed by correcting a letter.
    #[error("config {}: {detail}", path.display())]
    Unsupported {
        /// The config file that was parsed.
        path: PathBuf,
        /// What the node cannot do, as text for the user.
        detail: String,
    },
}

/// Refusal of [`Config::resolve_ifac`]: the IFAC context in Min is one per node, while
/// several segments are named in the config.
///
/// `IFAC-RESOLVE-CANNOT-EXPRESS-REFUSAL`: the former `Option` signature packed
/// into `None` two DIFFERENT answers — "IFAC not configured" and "config unsupported" —
/// so the refusal had to be kept only at load time, and a `Config` assembled
/// bypassing it silently got the context of one of the named segments. Measured on
/// the scene `TWO_IFAC_SEGMENTS`: `resolve_ifac` returned a working context,
/// assembled from the segment `bravo`.
///
/// The type is its own, not [`ConfigError`]: each variant of that one carries `path`, while
/// `resolve_ifac` does not know and must not know the path: it answers about
/// the CONTENTS, whoever assembled those contents. The loader appends the path
/// ([`Config::validate_ifac`]), and the refusal text is the same for both.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "IFAC segments: {configured} configured, at most {supported} supported. \
     The node holds a single node-global IFAC context and per-interface IFAC \
     routing does not exist yet, so a config naming several segments has no \
     answer. Segments: {segments}. Leave exactly one."
)]
pub struct IfacUnsupported {
    /// How many segments with IFAC enabled are named in the config.
    pub configured: usize,
    /// How many the node supports (`Config::MAX_IFAC_SEGMENTS`, today 1).
    pub supported: usize,
    /// The list of segments BY NAME, sorted. The passphrase does not
    /// get in here: the text goes to the node log.
    pub segments: String,
}

impl Config {
    /// Load the config from an arbitrary path. If the file is missing, return the defaults.
    ///
    /// The path comes from outside: the CLI resolves XDG (`$XDG_CONFIG_HOME/min/config.toml`),
    /// Android FFI passes `Context.getFilesDir()/config.toml`.
    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let cfg: Self = toml::from_str(&text).map_err(|source| ConfigError::Malformed {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate_ifac(path)?;
        cfg.validate_numeric(path)?;
        Ok(cfg)
    }

    /// How many IFAC segments the node can serve at once. Exactly one:
    /// the IFAC context in Min is node-global ([`Config::resolve_ifac`]), per-interface
    /// routing is deferred together with `MODE_*` (Step 6).
    const MAX_IFAC_SEGMENTS: usize = 1;

    /// The bounds of `announce.rate_cap_percent` are PERCENTAGES of the interface bandwidth, not
    /// a share. Zero is legal (a deliberately silent node); above one hundred there is no sense:
    /// a cap cannot be wider than the channel itself.
    const ANNOUNCE_RATE_CAP_PERCENT_MIN: f32 = 0.0;
    const ANNOUNCE_RATE_CAP_PERCENT_MAX: f32 = 100.0;

    /// What signs a segment without `network_name` (IFAC enabled by a single
    /// `passphrase`). The passphrase value itself does not get into the refusal text.
    const UNNAMED_IFAC_SEGMENT: &'static str = "<unset>";

    /// Names of the `[interface.*]` sections with IFAC enabled, **sorted**.
    ///
    /// Sorting is not cosmetic: `interface` is a `HashMap`, whose iteration order
    /// is randomised from process to process. Measurement: 20 runs
    /// of one binary on one config with two segments gave the first
    /// segment 8 times and the second 12 times. A list assembled in iteration order would change
    /// the refusal text on every start, that is, it would repeat exactly the defect
    /// that the refusal cures.
    fn ifac_segment_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .interface
            .iter()
            .filter(|(_, iface)| iface.ifac_enabled())
            .map(|(name, _)| name.as_str())
            .collect();
        names.sort_unstable();
        names
    }

    /// A refusal, not a choice. A config with two or more IFAC segments poses a question
    /// to which the node has no answer: the IFAC context is one per node, while the segments
    /// are named several. Picking one is not a default but a coin toss,
    /// so such a config is **explicitly unsupported** until per-interface IFAC is
    /// done.
    ///
    /// Why not a loud `warn!` with a choice: the choice is non-deterministic ACROSS
    /// RESTARTS, so yesterday's start log says nothing about
    /// today's. An instrument whose readings are not reproducible is worse than a refusal.
    /// A refusal naming both segments is the only form that is equally
    /// readable at every start.
    fn validate_ifac(&self, path: &Path) -> Result<(), ConfigError> {
        self.resolve_ifac()
            .map(|_| ())
            .map_err(|refusal| ConfigError::Unsupported {
                path: path.to_path_buf(),
                detail: refusal.to_string(),
            })
    }

    /// The bytes of the AutoInterface peering group: from the config or the RNS constant.
    ///
    /// The string is encoded as UTF-8, exactly as in the reference
    /// (`AutoInterface.DEFAULT_GROUP_ID = "reticulum".encode("utf-8")`), so
    /// an identically written group matches python-rns byte for byte.
    pub fn auto_iface_group_id(&self) -> Vec<u8> {
        match self.auto_iface.group_id.as_deref() {
            Some(name) => name.as_bytes().to_vec(),
            None => min_transport::auto_iface::DEFAULT_GROUP_ID.to_vec(),
        }
    }

    /// Numeric validation of fields whose TYPE is wider than their meaning.
    ///
    /// `rate_cap_percent` is an `f32`, so TOML can express `-1`, `nan` and
    /// `inf`. The consumer computes
    /// `cap_bps = (capacity_bps * cap_percent / 100.0) as u64`
    /// ([`crate::announce_rate::AnnounceRateLimiter::can_send`]), and the conversion
    /// `f64 → u64` in Rust is **saturating**: all three values give `cap_bps = 0`.
    /// With a zero cap `can_send` is false for any real card (187 B
    /// in a 60 s window = 24 bps), that is, the node stops announcing itself AT ALL, and
    /// the only trace is the `announce_tx_capped` counter. An operator's typo
    /// must look like a refusal, not like normal operation, so the check
    /// sits at load time.
    ///
    /// Why `Unsupported` and not `Malformed`: the TOML fits the schema without a single
    /// complaint: the file asks for a mode the node does not have. Exactly the branch
    /// that [`ConfigError`] was meant to tell apart.
    ///
    /// Zero remains legal: three e2e arms in `min-node/tests` rely on it,
    /// that keep the node silent on purpose. Only the inexpressible is cut off.
    fn validate_numeric(&self, path: &Path) -> Result<(), ConfigError> {
        let percent = self.announce.rate_cap_percent;
        let legal = Self::ANNOUNCE_RATE_CAP_PERCENT_MIN..=Self::ANNOUNCE_RATE_CAP_PERCENT_MAX;
        if percent.is_finite() && legal.contains(&percent) {
            return Ok(());
        }
        Err(ConfigError::Unsupported {
            path: path.to_path_buf(),
            detail: format!(
                "announce.rate_cap_percent = {percent}: expected a finite value in \
                 {}..={}. The announce budget is computed as \
                 capacity_bps * rate_cap_percent / 100 and cast to u64, which saturates: \
                 a negative, NaN or infinite percent yields a cap of 0 bps and the node \
                 stops announcing itself entirely, with no log line and no failure.",
                Self::ANNOUNCE_RATE_CAP_PERCENT_MIN,
                Self::ANNOUNCE_RATE_CAP_PERCENT_MAX
            ),
        })
    }

    /// Resolves the node-global IFAC context from the single IFAC segment.
    /// `Ok(None)` ⇒ IFAC is off (bytes on the wire as before: backward-compat);
    /// `Err` ⇒ the config asks for something the node cannot do, and this is NOT the same thing.
    /// Key derivation = the same `derive_ifac_key` that is golden-cross-tested
    /// byte-exact against python-rns (Slice 1).
    ///
    /// "The single one" is now **enforcement, not expectation**: [`Config::validate_ifac`]
    /// rejects a file with two or more segments right in
    /// [`Config::load_or_default`], that is, before a `Config` appears on the live
    /// path. The former doc block promised "expected ≤1" and checked nothing, while
    /// `values().find()` took an ARBITRARY segment.
    ///
    /// A `Config` assembled bypassing the loader is now covered by the same refusal:
    /// [`IfacUnsupported`] answers about the contents, not the file, so
    /// the check is single and lives in ONE place: [`Config::validate_ifac`] itself also
    /// calls it. The former residual branch ("take the first segment by name")
    /// is removed: there is no silent choice on any path any more.
    pub fn resolve_ifac(&self) -> Result<Option<IfacContext>, IfacUnsupported> {
        let names = self.ifac_segment_names();
        if names.len() > Self::MAX_IFAC_SEGMENTS {
            let segments = names
                .iter()
                .map(|name| {
                    let network_name = self
                        .interface
                        .get(*name)
                        .and_then(|iface| iface.network_name.as_deref())
                        .unwrap_or(Self::UNNAMED_IFAC_SEGMENT);
                    format!("[interface.{name}] network_name={network_name}")
                })
                .collect::<Vec<_>>()
                .join(", ");
            return Err(IfacUnsupported {
                configured: names.len(),
                supported: Self::MAX_IFAC_SEGMENTS,
                segments,
            });
        }
        let Some(first) = names.first() else {
            return Ok(None);
        };
        let iface = self
            .interface
            .get(*first)
            .expect("segment name taken from this same map");
        Ok(Some(IfacContext::new(
            iface.network_name.as_deref(),
            iface.passphrase.as_deref(),
            iface.ifac_size_bytes(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `LINK-PQ-UPGRADE`: v1 and separate budgets by default; an empty list
    /// is "off"; a version the bitmask cannot carry is dropped, not a panic.
    #[test]
    fn link_pq_section_defaults_and_bounds() {
        use min_ratchet::link_upgrade::{VersionSet, LINK_PQ_UPGRADE_V1};
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(
            cfg.link_pq.versions(),
            VersionSet::EMPTY.with(LINK_PQ_UPGRADE_V1)
        );
        assert!(cfg.link_pq.separate_peer_budget);

        let off: Config = toml::from_str("[link_pq]\naccepted_versions = []").unwrap();
        assert_eq!(off.link_pq.versions(), VersionSet::EMPTY);

        let odd: Config = toml::from_str(
            "[link_pq]\naccepted_versions = [0, 2, 9]\nseparate_peer_budget = false",
        )
        .unwrap();
        assert_eq!(odd.link_pq.versions(), VersionSet::EMPTY.with(2));
        assert!(!odd.link_pq.separate_peer_budget);
    }

    #[test]
    fn empty_string_yields_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::Off);
        assert_eq!(
            cfg.announce.self_interval_secs,
            DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS
        );
        assert!((cfg.announce.rate_cap_percent - 2.0).abs() < 1e-6);
        assert_eq!(cfg.announce.capacity_bps, DEFAULT_ANNOUNCE_CAPACITY_BPS);
        assert_eq!(cfg.announce.window_secs, DEFAULT_ANNOUNCE_WINDOW_SECS);
        assert_eq!(cfg.path.ttl_secs, DEFAULT_PATH_TTL_SECS);
        assert_eq!(
            cfg.pathfinder.request_timeout_secs,
            DEFAULT_PATHFINDER_REQUEST_TIMEOUT_SECS
        );
        assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
        assert_eq!(
            cfg.outbox.tick_interval_secs,
            DEFAULT_OUTBOX_TICK_INTERVAL_SECS
        );
        assert!(!cfg.propagation.enabled);
        // PKT-F10b: default `true` — an unprotected queue fills up for free.
        assert!(cfg.propagation.enforce_stamps);
        assert_eq!(cfg.propagation.stamp_cost, DEFAULT_STAMP_COST);
        assert_eq!(cfg.propagation.upload_auth, UploadAuth::Stamp);
        assert_eq!(cfg.propagation.max_queue_bytes, DEFAULT_MAX_QUEUE_BYTES);
        assert!(cfg.propagation.allow_unstamped_from.is_empty());
        assert!(cfg.propagation.node_dest_hex.is_none());
        assert!(cfg.propagation.node_dest().is_none());
        assert!(cfg.interface.is_empty());
    }

    /// `PKT-F10b` removed the tombstone set by `PKT-F10`: then `true` broke
    /// loading, because it promised a check that did not exist. Now
    /// the check exists (PoW over the envelope bytes), and the flag must be enabled.
    #[test]
    fn enforce_stamps_true_is_accepted_again() {
        let cfg: Config =
            toml::from_str("[propagation]\nenforce_stamps = true\nstamp_cost = 9").unwrap();
        assert!(cfg.propagation.enforce_stamps);
        assert_eq!(cfg.propagation.stamp_cost, 9);

        // `false` remains valid: a node without anti-spam is a deliberate choice
        // of the operator, not a forgotten setting.
        let ok: Config = toml::from_str("[propagation]\nenforce_stamps = false").unwrap();
        assert!(!ok.propagation.enforce_stamps);
    }

    /// The client half: what we pay for the upload with. The value is read in lowercase
    /// (`serde(rename_all = "lowercase")`), garbage breaks loading: silently
    /// falling back to the default would silently change the privacy model.
    #[test]
    fn upload_auth_parses_both_arms_and_rejects_garbage() {
        let s: Config = toml::from_str(r#"propagation.upload_auth = "stamp""#).unwrap();
        assert_eq!(s.propagation.upload_auth, UploadAuth::Stamp);
        let i: Config = toml::from_str(r#"propagation.upload_auth = "identify""#).unwrap();
        assert_eq!(i.propagation.upload_auth, UploadAuth::Identify);
        assert!(toml::from_str::<Config>(r#"propagation.upload_auth = "none""#).is_err());
    }

    /// The list of admitted entries is parsed into key-core hashes; an unreadable entry
    /// is discarded rather than breaking the config, but also does not turn into "an empty
    /// list = admit everyone".
    #[test]
    fn allow_unstamped_from_drops_unreadable_entries() {
        let good = hex::encode([0xAB; ADDRESS_LEN]);
        let cfg: Config = toml::from_str(&format!(
            "propagation.allow_unstamped_from = [\"{good}\", \"zz\", \"0123\"]"
        ))
        .unwrap();
        let parsed = cfg.propagation.allow_unstamped_hashes();
        assert_eq!(parsed, vec![[0xAB; ADDRESS_LEN]]);
    }

    /// `PROP-PEER-SYNC-ABSENT`, layer 1. Before the fix `PropagationConfig` sits
    /// under `deny_unknown_fields`, so the operator's peer list is not merely
    /// ignored: it breaks the config parse ENTIRELY, that is, a node with such
    /// a config does not start at all.
    #[test]
    fn propagation_peers_list_parses() {
        let a = "ab".repeat(ADDRESS_LEN);
        let b = "cd".repeat(ADDRESS_LEN);
        let parsed =
            toml::from_str::<Config>(&format!("[propagation]\npeers = [\"{a}\", \"{b}\"]\n"));
        assert!(
            parsed.is_ok(),
            "config did not accept propagation.peers: {:?}",
            parsed.err()
        );
        let cfg = parsed.unwrap();
        assert_eq!(
            cfg.propagation.peer_hashes(),
            vec![[0xAB; ADDRESS_LEN], [0xCD; ADDRESS_LEN]],
            "the operator's list order must be preserved"
        );
    }

    /// An unreadable entry is discarded individually, rather than breaking the section and
    /// turning the list into an empty one: an operator with one line with
    /// a typo must lose exactly that one.
    #[test]
    fn propagation_peers_drop_unreadable_entries() {
        let good = hex::encode([0xAB; ADDRESS_LEN]);
        let cfg: Config = toml::from_str(&format!(
            "propagation.peers = [\"{good}\", \"zz\", \"0123\"]"
        ))
        .unwrap();
        assert_eq!(
            cfg.propagation.peers.len(),
            3,
            "the raw list is not filtered"
        );
        assert_eq!(cfg.propagation.peer_hashes(), vec![[0xAB; ADDRESS_LEN]]);
    }

    /// Default: an empty list: peering is off until the operator names the neighbours
    /// by name. There is no automatic collection that could fill the list by itself.
    #[test]
    fn propagation_peers_default_is_empty() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(cfg.propagation.peers.is_empty());
        assert!(cfg.propagation.peer_hashes().is_empty());
    }

    #[test]
    fn outbox_section_parses() {
        let cfg: Config = toml::from_str(r#"outbox.tick_interval_secs = 1"#).unwrap();
        assert_eq!(cfg.outbox.tick_interval_secs, 1);
        // other sections — defaults
        assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
    }

    #[test]
    fn propagation_section_parses() {
        let cfg: Config =
            toml::from_str("[propagation]\nenabled = true\nenforce_stamps = false").unwrap();
        assert!(cfg.propagation.enabled);
        assert!(!cfg.propagation.enforce_stamps);
        // partial: only enabled → enforce_stamps defaults to true (PKT-F10b)
        let p: Config = toml::from_str(r#"propagation.enabled = true"#).unwrap();
        assert!(p.propagation.enabled);
        assert!(p.propagation.enforce_stamps);

        // node_dest_hex: valid hex → Some(address).
        let nd: Config = toml::from_str(
            r#"propagation.node_dest_hex = "0123456789abcdef0123456789abcdef0123456789abcdef""#,
        )
        .unwrap();
        assert_eq!(
            nd.propagation.node_dest(),
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
            ])
        );
        // invalid hex / wrong length → None (the client simply does not push).
        let bad: Config = toml::from_str(r#"propagation.node_dest_hex = "zz""#).unwrap();
        assert!(bad.propagation.node_dest().is_none());
        let short: Config = toml::from_str(r#"propagation.node_dest_hex = "0123""#).unwrap();
        assert!(short.propagation.node_dest().is_none());
    }

    #[test]
    fn pathfinder_section_parses() {
        let cfg: Config = toml::from_str(
            r#"
            [pathfinder]
            request_timeout_secs = 2
            retry_grace_secs = 0
            retry_jitter_ms = 0
            retries = 0
        "#,
        )
        .unwrap();
        assert_eq!(cfg.pathfinder.request_timeout_secs, 2);
        assert_eq!(cfg.pathfinder.retry_grace_secs, 0);
        assert_eq!(cfg.pathfinder.retry_jitter_ms, 0);
        assert_eq!(cfg.pathfinder.retries, 0);
    }

    #[test]
    fn pathfinder_partial_keeps_other_defaults() {
        let cfg: Config = toml::from_str(r#"pathfinder.request_timeout_secs = 30"#).unwrap();
        assert_eq!(cfg.pathfinder.request_timeout_secs, 30);
        assert_eq!(cfg.pathfinder.retries, DEFAULT_PATHFINDER_RETRIES);
    }

    #[test]
    fn full_example_parses() {
        let toml_text = r#"
            [transport]
            mode = "on"

            [announce]
            self_interval_secs = 60
            rate_cap_percent = 5.0

            [path]
            ttl_secs = 3600

            [interface.wlan0]
            mode = "full"
        "#;
        let cfg: Config = toml::from_str(toml_text).unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::On);
        assert_eq!(cfg.announce.self_interval_secs, 60);
        assert!((cfg.announce.rate_cap_percent - 5.0).abs() < 1e-6);
        assert_eq!(cfg.path.ttl_secs, 3600);
        let wlan0 = cfg.interface.get("wlan0").expect("wlan0 section");
        assert_eq!(wlan0.mode, InterfaceMode::Full);
    }

    /// Cross-language contract: `config.toml` on Android is written by Kotlin
    /// (`NodeConfig.toml`), and this parser reads it. The EXACT text is frozen here,
    /// that the writer emits; otherwise a format change on one side silently
    /// moves the setting to the default, and only the user sees it on the
    /// device. The mirror pin is `NodeConfigTest.toml_matches_rust_contract`;
    /// a divergence turns exactly that one red.
    #[test]
    fn android_writer_toml_parses() {
        let relay_only = "[transport]\nmode = \"on\"\n";
        let cfg: Config = toml::from_str(relay_only).unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::On);

        let both = "[propagation]\nnode_dest_hex = \"aabb\"\n\n[transport]\nmode = \"on\"\n";
        let cfg: Config = toml::from_str(both).unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::On);
        assert_eq!(cfg.propagation.node_dest_hex.as_deref(), Some("aabb"));

        // A disabled relay = absence of the section (the writer does not write it), not
        // `mode = "off"`: an empty file must mean exactly the defaults.
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.transport.mode, TransportMode::Off);
    }

    #[test]
    fn transport_mode_auto_is_alias_for_on() {
        // There is no separate `Auto` variant any more, but an old config must
        // keep parsing: a silent refusal to read the file is worse than a line
        // meaning exactly the mode it actually was.
        let aliased: Config = toml::from_str(r#"transport.mode = "auto""#).unwrap();
        assert_eq!(aliased.transport.mode, TransportMode::On);

        let explicit: Config = toml::from_str(r#"transport.mode = "on""#).unwrap();
        assert_eq!(explicit.transport.mode, TransportMode::On);
    }

    #[test]
    fn ble_power_mode_default_is_balanced() {
        let cfg = Config::default();
        assert_eq!(cfg.ble.power_mode, BlePowerMode::Balanced);
        assert_eq!(cfg.ble.power_mode.as_str(), "balanced");
    }

    #[test]
    fn ble_power_mode_parses_and_rejects_unknown() {
        let cfg: Config = toml::from_str(r#"ble.power_mode = "saver""#).unwrap();
        assert_eq!(cfg.ble.power_mode, BlePowerMode::Saver);
        assert_eq!(cfg.ble.power_mode.as_str(), "saver");
        let agg: Config = toml::from_str(r#"ble.power_mode = "aggressive""#).unwrap();
        assert_eq!(agg.ble.power_mode, BlePowerMode::Aggressive);
        assert!(toml::from_str::<Config>(r#"ble.power_mode = "turbo""#).is_err());
    }

    #[test]
    fn unknown_transport_mode_rejected() {
        let err = toml::from_str::<Config>(r#"transport.mode = "always""#).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("always") || msg.to_lowercase().contains("unknown"),
            "unhelpful error: {msg}"
        );
    }

    #[test]
    fn power_config_default_is_no_battery_and_five_minutes() {
        let cfg = Config::default();
        assert_eq!(cfg.power.platform, crate::power::Platform::NoBattery);
        assert_eq!(cfg.power.stale_after_mins, DEFAULT_POWER_STALE_AFTER_MINS);
    }

    #[test]
    fn power_stale_after_mins_parses() {
        let cfg: Config = toml::from_str(r#"power.stale_after_mins = 10"#).unwrap();
        assert_eq!(cfg.power.stale_after_mins, 10);
        assert_eq!(cfg.power.platform, crate::power::Platform::NoBattery);
    }

    /// `platform` is `#[serde(skip)]` — a `config.toml` cannot claim a
    /// battery source that isn't there. `deny_unknown_fields` rejects the
    /// attempt outright rather than silently ignoring it.
    #[test]
    fn power_platform_is_not_settable_from_toml() {
        let err = toml::from_str::<Config>(r#"power.platform = "has_battery""#).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.to_lowercase().contains("unknown") || msg.contains("platform"),
            "unhelpful error: {msg}"
        );
    }

    #[test]
    fn unknown_interface_mode_rejected_l0() {
        // L0 deferral: for now ONLY "full" is supported. Any other value is
        // a parse error, so that the user sees that the feature is not implemented.
        let err = toml::from_str::<Config>(
            r#"[interface.x]
mode = "roaming""#,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("roaming") || msg.to_lowercase().contains("unknown"),
            "unhelpful error: {msg}"
        );
    }

    #[test]
    fn unknown_section_rejected() {
        // deny_unknown_fields catches a typo in a section name.
        let err = toml::from_str::<Config>(
            r#"
            [transprt]
            mode = "off"
        "#,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("transprt") || msg.to_lowercase().contains("unknown"));
    }

    #[test]
    fn multiple_interface_sections() {
        let toml_text = r#"
            [interface.wlan0]
            mode = "full"

            [interface.eth0]
            mode = "full"
        "#;
        let cfg: Config = toml::from_str(toml_text).unwrap();
        assert_eq!(cfg.interface.len(), 2);
    }

    #[test]
    fn ifac_fields_parse() {
        let cfg: Config = toml::from_str(
            r#"[interface.seg]
mode = "full"
network_name = "testnet"
passphrase = "secret"
ifac_size = 64"#,
        )
        .unwrap();
        let seg = cfg.interface.get("seg").expect("seg section");
        assert_eq!(seg.network_name.as_deref(), Some("testnet"));
        assert_eq!(seg.passphrase.as_deref(), Some("secret"));
        assert!(seg.ifac_enabled());
        assert_eq!(seg.ifac_size_bytes(), 8); // 64 bits / 8
    }

    #[test]
    fn ifac_absent_defaults_tcp16() {
        // Only mode → IFAC is off, size = TCP DEFAULT_IFAC_SIZE (16 bytes).
        let cfg: Config = toml::from_str(
            r#"[interface.x]
mode = "full""#,
        )
        .unwrap();
        let x = cfg.interface.get("x").unwrap();
        assert_eq!(x.network_name, None);
        assert_eq!(x.passphrase, None);
        assert!(!x.ifac_enabled());
        assert_eq!(x.ifac_size_bytes(), 16);
    }

    #[test]
    fn ifac_size_bits_to_bytes() {
        for (bits, bytes) in [(128u32, 16usize), (64, 8)] {
            let cfg: Config = toml::from_str(&format!(
                "[interface.s]\nmode = \"full\"\npassphrase = \"p\"\nifac_size = {bits}"
            ))
            .unwrap();
            assert_eq!(cfg.interface.get("s").unwrap().ifac_size_bytes(), bytes);
        }
    }

    #[test]
    fn ifac_size_below_min_falls_back() {
        // RNS gate: accepted only if >= IFAC_MIN_SIZE*8 (=8 bits); otherwise default.
        let cfg: Config = toml::from_str(
            r#"[interface.s]
mode = "full"
passphrase = "p"
ifac_size = 4"#,
        )
        .unwrap();
        assert_eq!(cfg.interface.get("s").unwrap().ifac_size_bytes(), 16);
    }

    #[test]
    fn ifac_enabled_with_only_passphrase() {
        // RNS: IFAC is active with netname OR netkey — a passphrase alone is enough.
        let cfg: Config =
            toml::from_str("[interface.s]\nmode = \"full\"\npassphrase = \"only\"").unwrap();
        assert!(cfg.interface.get("s").unwrap().ifac_enabled());
    }

    #[test]
    fn resolve_ifac_none_without_segment() {
        // No ifac interface → None (IFAC off, wire backward-compat).
        let cfg: Config = toml::from_str("[interface.x]\nmode = \"full\"").unwrap();
        assert!(matches!(cfg.resolve_ifac(), Ok(None)));
        assert!(matches!(Config::default().resolve_ifac(), Ok(None)));
    }

    #[test]
    fn resolve_ifac_some_when_enabled() {
        // Interface with network_name/passphrase → Some(IfacContext).
        let cfg: Config = toml::from_str(
            "[interface.seg]\nmode = \"full\"\nnetwork_name = \"n\"\npassphrase = \"p\"\nifac_size = 128",
        )
        .unwrap();
        assert!(matches!(cfg.resolve_ifac(), Ok(Some(_))));
    }

    #[test]
    fn announce_default_is_production_safe() {
        // PROD-NET-ANNOUNCE-DEFAULT: the compiled default (what goes to production on
        // Android, where config.toml is absent) = 240s, mirroring the RNS standard.
        assert_eq!(DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS, 240);
        assert_eq!(Config::default().announce.self_interval_secs, 240);
        assert_eq!(
            toml::from_str::<Config>("")
                .unwrap()
                .announce
                .self_interval_secs,
            240
        );
        // a config-file override still beats the default (Stand A relies on this).
        let dev: Config = toml::from_str(r#"announce.self_interval_secs = 10"#).unwrap();
        assert_eq!(dev.announce.self_interval_secs, 10);
    }

    #[test]
    fn partial_announce_section_keeps_other_defaults() {
        let cfg: Config = toml::from_str(r#"announce.self_interval_secs = 30"#).unwrap();
        assert_eq!(cfg.announce.self_interval_secs, 30);
        assert!((cfg.announce.rate_cap_percent - 2.0).abs() < 1e-6); // default
    }

    /// Backlog line `IFAC-SEGMENT-CHOSEN-AT-RANDOM`: a config with several
    /// IFAC segments is rejected, not resolved by a coin toss.
    ///
    /// Printing in these arms is an execution proof (how many sections the arm
    /// actually saw), not a debug trace in the library: "did not crash"
    /// does not count as acceptance. The workspace lint `print_stdout` is lifted for
    /// this module only — the same approach as in `stamp.rs`.
    #[allow(clippy::print_stdout)]
    mod ifac_segments {
        use super::*;

        /// Measurement scene: two interfaces, both with IFAC enabled. It is on this one that
        /// the 8/12 split by the chosen segment was observed over 20 runs of one
        /// binary.
        const TWO_IFAC_SEGMENTS: &str = r#"
[interface.wlan0]
mode = "full"
network_name = "alpha"
passphrase = "SECRET-ALPHA"

[interface.eth0]
mode = "full"
network_name = "bravo"
passphrase = "SECRET-BRAVO"
"#;

        /// Write the config to a temporary file: `load_or_default` reads a path,
        /// not a string, and the refusal must be checked on the live load path.
        fn write_tmp_config(tag: &str, body: &str) -> std::path::PathBuf {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-config-{tag}-{}-{}.toml",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::write(&p, body).expect("write tmp config");
            p
        }

        /// Two IFAC segments = a question to which the node has no answer: the IFAC context
        /// is node-global, per-interface routing is not implemented. Before this fix
        /// `resolve_ifac` took an ARBITRARY segment via `HashMap::values().find`
        /// — 20 runs of one binary on one config gave an 8/12 split by the
        /// chosen segment, that is, the choice changed ACROSS RESTARTS and wrote
        /// nothing to the log.
        ///
        /// The refusal TEXT is checked, not the fact of refusal: a message that does not name
        /// both segments does not let the operator remove the extra one.
        #[test]
        fn two_ifac_segments_are_refused_by_name() {
            let path = write_tmp_config("two-ifac", TWO_IFAC_SEGMENTS);
            let text = std::fs::read_to_string(&path).expect("read back");
            let loaded = Config::load_or_default(&path);
            // Remove the file BEFORE the assertions: a crash of the arm must not leave
            // junk in `temp_dir()` (`TEST-TMPDIR-LEFTOVERS`).
            let _ = std::fs::remove_file(&path);

            // Execution proof: the arm asserts that the scene ACTUALLY
            // contains two enabled segments, that is, the `>= 2` branch is reachable,
            // not "did not crash".
            let parsed: Config = toml::from_str(&text).expect("the scene parses");
            let sections = parsed.interface.len();
            let enabled = parsed
                .interface
                .values()
                .filter(|i| i.ifac_enabled())
                .count();
            println!("ARM two_ifac sections={sections} ifac_enabled={enabled}");
            assert_eq!(sections, 2, "the scene must carry two sections");
            assert_eq!(enabled, 2, "both sections must have IFAC enabled");

            let err = loaded.expect_err("two IFAC segments must be rejected");
            let msg = format!("{err:#}");
            println!("ARM two_ifac refusal: {msg}");

            for needle in ["wlan0", "eth0", "alpha", "bravo"] {
                assert!(msg.contains(needle), "the refusal has no `{needle}`: {msg}");
            }
            assert!(
                msg.contains(&format!("{enabled} configured")),
                "the refusal does not name the segment count: {msg}"
            );
            // The refusal goes to the node log — the segment's passphrase cannot be in it.
            for secret in ["SECRET-ALPHA", "SECRET-BRAVO"] {
                assert!(
                    !msg.contains(secret),
                    "passphrase leaked into the refusal: {msg}"
                );
            }
        }

        /// The refusal text must read IDENTICALLY at every start — otherwise it
        /// repeats exactly the defect it cures. The `HashMap` iteration order
        /// is randomised, so the names are sorted.
        ///
        /// The power is named: with an unsorted listing six segments
        /// would match the sorted order with probability 1/6! = 1/720 per
        /// comparison, so the guard is not decorative.
        #[test]
        fn refusal_text_is_stable_across_hashmap_orderings() {
            // `if3` is deliberately without `network_name` — IFAC is enabled by one
            // passphrase. This branch covers `UNNAMED_IFAC_SEGMENT`: a segment
            // without a name must appear in the refusal as a placeholder, not vanish from
            // the listing (otherwise the operator would not know what to remove).
            const UNNAMED_INDEX: usize = 3;
            let body: String = (0..6)
                .map(|i| {
                    let ifac = if i == UNNAMED_INDEX {
                        "passphrase = \"only-pass\"".to_string()
                    } else {
                        format!("network_name = \"seg{i}\"")
                    };
                    format!("[interface.if{i}]\nmode = \"full\"\n{ifac}\n\n")
                })
                .collect();

            let mut seen: Vec<String> = Vec::new();
            for _ in 0..64 {
                let cfg: Config = toml::from_str(&body).unwrap();
                assert_eq!(cfg.interface.len(), 6);
                let msg = format!(
                    "{:#}",
                    cfg.validate_ifac(Path::new("scene.toml"))
                        .expect_err("six segments")
                );
                seen.push(msg);
            }
            println!("ARM stability compared={} distinct={}", seen.len(), {
                let mut u = seen.clone();
                u.sort();
                u.dedup();
                u.len()
            });
            assert_eq!(seen.len(), 64, "the arm must compare 64 messages");
            assert!(
                seen.windows(2).all(|w| w[0] == w[1]),
                "refusal text changed between parses: {seen:?}"
            );
            let first = &seen[0];
            assert!(
                first.contains(&format!(
                    "[interface.if{UNNAMED_INDEX}] network_name={}",
                    Config::UNNAMED_IFAC_SEGMENT
                )),
                "a segment without network_name dropped out of the refusal: {first}"
            );
            assert!(
                !first.contains("only-pass"),
                "passphrase leaked into the refusal: {first}"
            );
            let order: Vec<usize> = (0..6)
                .map(|i| first.find(&format!("if{i}")).expect("segment in the text"))
                .collect();
            assert!(
                order.windows(2).all(|w| w[0] < w[1]),
                "segments are not listed by name: {first}"
            );
        }

        /// Non-regression: ONE segment loads and resolves exactly as before.
        #[test]
        fn one_ifac_segment_still_loads_and_resolves() {
            let path = write_tmp_config(
                "one-ifac",
                "[interface.seg]\nmode = \"full\"\nnetwork_name = \"n\"\npassphrase = \"p\"\n",
            );
            let loaded = Config::load_or_default(&path);
            let _ = std::fs::remove_file(&path);
            let cfg = loaded.expect("one segment loads");
            let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
            println!(
                "ARM one_ifac sections={} ifac_enabled={enabled}",
                cfg.interface.len()
            );
            assert_eq!(cfg.interface.len(), 1);
            assert_eq!(
                enabled, 1,
                "the arm must take the exactly-one-segment branch"
            );
            assert!(
                matches!(cfg.resolve_ifac(), Ok(Some(_))),
                "IFAC must stay enabled"
            );
        }

        /// `IFAC-RESOLVE-CANNOT-EXPRESS-REFUSAL`: a `Config` assembled BYPASSING
        /// `load_or_default` (`toml::from_str` — exactly it), is covered by the same
        /// refusal as the file.
        ///
        /// Measurement BEFORE the fix on this same scene: `resolve_ifac` returned
        /// `Some(...)`: a working IFAC context assembled from the segment `bravo`
        /// (`eth0`, first by the SORTED name), with two named
        /// by the operator. There was nothing to express the refusal with, so the only
        /// guard stood at load time.
        #[test]
        fn bypass_config_with_two_segments_is_refused_too() {
            let cfg: Config = toml::from_str(TWO_IFAC_SEGMENTS).expect("the scene parses");
            let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
            println!(
                "ARM bypass sections={} ifac_enabled={enabled}",
                cfg.interface.len()
            );
            assert_eq!(enabled, 2, "the scene must carry two enabled segments");

            // `expect_err` is unavailable here: `IfacContext` is not `Debug` (and must not
            // be — it holds key material), so the parsing is explicit.
            let refusal = match cfg.resolve_ifac() {
                Ok(_) => panic!("two segments must be a refusal, not a choice"),
                Err(refusal) => refusal,
            };
            let msg = refusal.to_string();
            println!("ARM bypass refusal: {msg}");
            assert_eq!(refusal.configured, 2);
            assert_eq!(refusal.supported, Config::MAX_IFAC_SEGMENTS);
            for needle in ["wlan0", "eth0", "alpha", "bravo"] {
                assert!(msg.contains(needle), "the refusal has no `{needle}`: {msg}");
            }
            for secret in ["SECRET-ALPHA", "SECRET-BRAVO"] {
                assert!(
                    !msg.contains(secret),
                    "passphrase leaked into the refusal: {msg}"
                );
            }
        }

        /// The two answers of `resolve_ifac` no longer merge: "not configured" and
        /// "unsupported" are distinguishable BY TYPE, not by re-asking the config.
        #[test]
        fn absent_and_unsupported_are_distinguishable() {
            let absent: Config = toml::from_str("").unwrap();
            let unsupported: Config = toml::from_str(TWO_IFAC_SEGMENTS).unwrap();
            assert!(
                matches!(absent.resolve_ifac(), Ok(None)),
                "IFAC is not configured"
            );
            assert!(unsupported.resolve_ifac().is_err(), "config not supported");
        }

        /// Non-regression: ZERO segments — loading passes, `resolve_ifac` = `None`
        /// (IFAC off, bytes on the wire as before).
        #[test]
        fn zero_ifac_segments_load_and_resolve_none() {
            let path = write_tmp_config(
                "zero-ifac",
                "[interface.a]\nmode = \"full\"\n\n[interface.b]\nmode = \"full\"\n",
            );
            let loaded = Config::load_or_default(&path);
            let _ = std::fs::remove_file(&path);
            let cfg = loaded.expect("interfaces without IFAC load");
            let enabled = cfg.interface.values().filter(|i| i.ifac_enabled()).count();
            println!(
                "ARM zero_ifac sections={} ifac_enabled={enabled}",
                cfg.interface.len()
            );
            assert_eq!(
                cfg.interface.len(),
                2,
                "two sections without IFAC is a legal config"
            );
            assert_eq!(enabled, 0, "the arm must take the zero-segments branch");
            assert!(matches!(cfg.resolve_ifac(), Ok(None)));
        }
    }

    /// Backlog line `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: the half in
    /// `min-transport` was done long ago (`DiscoveryConfig.group_id`), the hole
    /// was outside — the field did not exist in the config; the measurement
    /// `grep -c group_id crates/min-node/src/config.rs` gave **0**.
    #[allow(clippy::print_stdout)]
    mod auto_iface_group {
        use super::*;

        #[test]
        fn group_id_comes_from_config_and_defaults_to_rns_constant() {
            let named: Config = toml::from_str("[auto_iface]\ngroup_id = \"alpha\"\n")
                .expect("the [auto_iface] section must parse");
            println!("ARM auto_iface named={:?}", named.auto_iface.group_id);
            assert_eq!(named.auto_iface_group_id(), b"alpha".to_vec());

            let bare: Config = toml::from_str("").expect("empty config");
            assert!(bare.auto_iface.group_id.is_none(), "help: field is empty");
            assert_eq!(
                bare.auto_iface_group_id(),
                min_transport::auto_iface::DEFAULT_GROUP_ID.to_vec(),
                "without the section the wire must stay as before"
            );
        }

        /// The point of the line is not the field, but that the group separates the SCENE: two
        /// different values must yield both a different multicast address and a different
        /// peering hash. An identical address with a different group would mean that
        /// there is no segmentation, yet the field exists.
        #[test]
        fn different_groups_segment_both_halves() {
            use min_transport::auto_iface::{discovery_config_for, peering_hash};
            let alpha: Config = toml::from_str("[auto_iface]\ngroup_id = \"alpha\"\n").unwrap();
            let bravo: Config = toml::from_str("[auto_iface]\ngroup_id = \"bravo\"\n").unwrap();
            let addr = "fe80::1".parse().expect("link-local");

            let a = discovery_config_for(&alpha.auto_iface_group_id(), "eth0".into(), 2, addr);
            let b = discovery_config_for(&bravo.auto_iface_group_id(), "eth0".into(), 2, addr);
            println!("ARM auto_iface mcast a={} b={}", a.mcast_addr, b.mcast_addr);
            assert_ne!(a.mcast_addr, b.mcast_addr, "multicast address must differ");
            assert_ne!(
                peering_hash(&a.group_id, "fe80::1"),
                peering_hash(&b.group_id, "fe80::1"),
                "peering hash must differ"
            );

            // Control: the default config gives exactly the previous wire.
            let bare: Config = toml::from_str("").unwrap();
            let d = discovery_config_for(&bare.auto_iface_group_id(), "eth0".into(), 2, addr);
            assert_eq!(
                d.group_id,
                min_transport::auto_iface::DEFAULT_GROUP_ID.to_vec()
            );
        }
    }

    /// Backlog line `ANNOUNCE-RATE-CAP-ACCEPTS-NEGATIVE-AND-NAN`: an operator's typo
    /// in a numeric field makes the node unreachable, and the loader stays silent.
    /// Printing is an execution proof (which value the arm actually
    /// saw in the parsed config), so `print_stdout` is lifted specifically.
    #[allow(clippy::print_stdout)]
    mod announce_numeric {
        use super::*;

        fn write_tmp_config(tag: &str, body: &str) -> std::path::PathBuf {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-config-{tag}-{}-{}.toml",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::write(&p, body).expect("write tmp config");
            p
        }

        /// A refusal at load time, not saturation at runtime. The TEXT is checked:
        /// a message that does not name the field and the value seen does not let
        /// the operator find the line in their own `config.toml`.
        #[test]
        fn negative_and_nan_rate_cap_are_refused_by_name() {
            for (tag, body) in [
                ("neg", "announce.rate_cap_percent = -1.0\n"),
                ("nan", "announce.rate_cap_percent = nan\n"),
                ("inf", "announce.rate_cap_percent = inf\n"),
                ("over", "announce.rate_cap_percent = 101.0\n"),
            ] {
                // Execution proof: the scene ACTUALLY carries an invalid
                // value, that is, the checked branch is reachable, and not "did not
                // crash on an empty config".
                let parsed: Config = toml::from_str(body).expect("the scene parses");
                let seen = parsed.announce.rate_cap_percent;
                println!("ARM rate_cap tag={tag} parsed={seen}");
                assert!(
                    !seen.is_finite() || !(0.0..=100.0).contains(&seen),
                    "scene {tag} must carry an invalid percent, but carries {seen}"
                );

                let path = write_tmp_config(tag, body);
                let loaded = Config::load_or_default(&path);
                let _ = std::fs::remove_file(&path);

                let err = loaded.expect_err("an invalid percent must be rejected");
                assert!(
                    matches!(err, ConfigError::Unsupported { .. }),
                    "{tag}: expected Unsupported, got {err:?}"
                );
                let msg = format!("{err:#}");
                println!("ARM rate_cap refusal {tag}: {msg}");
                assert!(
                    msg.contains("announce.rate_cap_percent"),
                    "{tag}: the refusal must name the field — {msg}"
                );
            }
        }

        /// Positive control: legitimate values still load.
        /// Zero is an expressible intent to "stay silent" (three e2e arms rely on it
        /// `min-node/tests`), not a finger slip, and it must not be rejected.
        #[test]
        fn legal_rate_cap_values_still_load() {
            for (tag, body, want) in [
                ("zero", "announce.rate_cap_percent = 0.0\n", 0.0f32),
                ("two", "announce.rate_cap_percent = 2.0\n", 2.0),
                ("full", "announce.rate_cap_percent = 100.0\n", 100.0),
            ] {
                let path = write_tmp_config(tag, body);
                let loaded = Config::load_or_default(&path);
                let _ = std::fs::remove_file(&path);
                let cfg = loaded.unwrap_or_else(|e| panic!("{tag} must load: {e:#}"));
                println!(
                    "ARM rate_cap ok tag={tag} value={}",
                    cfg.announce.rate_cap_percent
                );
                assert!((cfg.announce.rate_cap_percent - want).abs() < 1e-6);
            }
        }
    }

    /// TASK-213: the IFAC passphrase is a shared secret of the segment;
    /// `Debug` of the config must not print it.
    #[test]
    fn interface_debug_does_not_print_the_passphrase() {
        let iface = InterfaceConfig {
            mode: InterfaceMode::default(),
            network_name: Some("net".into()),
            passphrase: Some("hunter2-segment".into()),
            ifac_size: None,
        };
        let shown = format!("{iface:?}");
        assert!(!shown.contains("hunter2"), "passphrase in Debug: {shown}");
        assert!(shown.contains("net"));
    }
}
