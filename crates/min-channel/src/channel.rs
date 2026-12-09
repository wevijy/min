// SPDX-License-Identifier: Apache-2.0
//! Channel receive machine (slice S2a). Transcript of `python-rns/RNS/
//! Channel.py` — the line numbers in comments are the real upstream source.
//!
//! Sans-io: `receive(raw)` — a pure state function (no I/O, no async),
//! returns the delivered in-order messages (RORO). Python calls
//! callbacks from `_run_callbacks`; sans-io returns a `Vec` upward — the driver
//! dispatches. Wire semantics (order/dedup/drop) are identical; threads and the
//! callback inversion are dropped as a Python artifact.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::message::{ChannelMessage, RegisterableMessage};
use crate::outlet::{ChannelOutlet, MessageState, PacketId};

/// `Channel.SEQ_MAX` (:278).
pub const SEQ_MAX: u16 = 0xFFFF;
/// `Channel.SEQ_MODULUS` (:279) = `SEQ_MAX + 1`. u32: 0x10000 > u16::MAX.
pub const SEQ_MODULUS: u32 = 0x1_0000;
/// `Channel.WINDOW_MAX_FAST` (:259) — window ceiling on a fast Link.
pub const WINDOW_MAX_FAST: u16 = 48;
/// `Channel.WINDOW_MAX` (:261) = `WINDOW_MAX_FAST` — the global window maximum;
/// receive uses it for the guard segment of window overflow (:428).
pub const WINDOW_MAX: u16 = WINDOW_MAX_FAST;
/// `Channel.WINDOW` (:242) — starting window (not-slow Link).
pub const WINDOW: u16 = 2;
/// `Channel.WINDOW_MIN` (:245).
pub const WINDOW_MIN: u16 = 2;
/// `Channel.WINDOW_MAX_SLOW` (:251) — window ceiling on a slow Link,
/// also the STARTING ceiling for any Link (:305).
pub const WINDOW_MAX_SLOW: u16 = 5;
/// `Channel.WINDOW_MAX_MEDIUM` (:255) — window ceiling on a medium Link.
pub const WINDOW_MAX_MEDIUM: u16 = 12;
/// `Channel.WINDOW_MIN_LIMIT_MEDIUM` (:247) — window floor after raising the
/// ceiling to [`WINDOW_MAX_MEDIUM`].
pub const WINDOW_MIN_LIMIT_MEDIUM: u16 = 5;
/// `Channel.WINDOW_MIN_LIMIT_FAST` (:248) — window floor after raising the
/// ceiling to [`WINDOW_MAX_FAST`].
pub const WINDOW_MIN_LIMIT_FAST: u16 = 16;
/// `Channel.FAST_RATE_THRESHOLD` (:265) — this many consecutive deliveries on a
/// fast (resp. medium) RTT are needed to raise the window ceiling.
pub const FAST_RATE_THRESHOLD: u32 = 10;
/// `Channel.WINDOW_FLEXIBILITY` (:276).
pub const WINDOW_FLEXIBILITY: u16 = 4;
/// `Channel.RTT_FAST` (:269) s — below → accumulate `fast_rate_rounds`.
pub const RTT_FAST: f64 = 0.18;
/// `Channel.RTT_MEDIUM` (:270) s.
pub const RTT_MEDIUM: f64 = 0.75;
/// `Channel.RTT_SLOW` (:271) s — above → the starting window collapses to 1.
pub const RTT_SLOW: f64 = 1.45;
/// `Channel._max_tries` (:294) — after this many attempts the
/// retry-exhausted policy fires.
pub const MAX_TRIES: u32 = 5;
/// RTT ceiling, s (`CHAN-RTT-UNBOUNDED-TIMEOUT`; upstream has none).
/// The RTT comes from the Link, that is from outside, and `inf`,
/// `NaN`, negative and `1e300` get through an `f64`. Without clamping, `1e300`/`1e19` drive
/// [`Channel::packet_timeout`] into a panic in `Duration::from_secs_f64`, and
/// `NaN` silently breaks the RTT tiering: `NaN > RTT_FAST` = `false`, so
/// an "unmeasured" link reads as FAST and raises the window ceiling.
/// The value is the upper bound of a plausible mesh RTT (>> [`RTT_SLOW`]).
pub const RTT_MAX: f64 = 30.0;
/// Ceiling of one retry window (`CHAN-RTT-UNBOUNDED-TIMEOUT`). Even with
/// [`RTT_MAX`] clamped, the formula `_get_packet_timeout_time` grows as
/// `1.5^(tries-1) * rtt*2.5 * (len(tx_ring)+1.5)` and on a full window
/// ([`WINDOW_MAX`]) gives hours — that is, an envelope that is never
/// re-sent within the session's lifetime.
pub const PACKET_TIMEOUT_MAX: Duration = Duration::from_secs(120);
/// `Channel.mdu` (:622): `outlet.mdu - 6` (msgtype+seq+len header of the
/// Envelope), but no more than `0xFFFF`.
const ENVELOPE_OVERHEAD: usize = 6;

/// Why the channel refused a message, inbound or outbound.
#[derive(Debug, Error)]
pub enum ChannelError {
    /// The Envelope codec (S1, `min-packet`) did not parse the frame.
    #[error("envelope decode: {0}")]
    EnvelopeDecode(#[from] min_packet::channel::ChannelCodecError),
    /// `msgtype` is not registered. `Channel.py` ME_NOT_REGISTERED
    /// (:184): the whole `_receive` is aborted, the packet is dropped (its
    /// sequence will NEVER be delivered — it can stall the contiguous
    /// stream; a property of upstream RNS, reproduced exactly).
    #[error("msgtype {0:#06x} not registered")]
    NotRegistered(u16),
    /// Registering a NON-system type with `MSGTYPE >= 0xF000`
    /// (`Channel._register_message_type` :335-337).
    #[error("msgtype {0:#06x} is system-reserved (>= 0xF000)")]
    SystemReserved(u16),
    /// `send()` on a not-ready window. `Channel.py` ME_LINK_NOT_READY
    /// (:591): the window is full of outstanding packets, or the outlet is not usable.
    #[error("channel not ready to send (window full or outlet unusable)")]
    NotReady,
    /// A packed message larger than `Channel.mdu`. `Channel.py`
    /// ME_TOO_BIG (:602).
    #[error("packed message {size} > channel mdu {mdu}")]
    TooBig {
        /// Packed size of the refused message.
        size: usize,
        /// The channel's MDU at the time.
        mdu: usize,
    },
}

type DecodeFn = fn(&[u8]) -> Result<Box<dyn ChannelMessage>, ChannelError>;

/// The only point where RTT is read from the outlet (`CHAN-RTT-UNBOUNDED-TIMEOUT`):
/// `NaN` → `0.0` (the same "RTT not measured yet" as at `:504`), the rest
/// clamped to `[0.0, RTT_MAX]`. Everything that computes from the RTT — the starting window,
/// the retry timeout, the ceiling tiering — must go through here.
fn sanitize_rtt(raw: f64) -> f64 {
    if raw.is_nan() {
        return 0.0;
    }
    raw.clamp(0.0, RTT_MAX)
}

struct RxEntry {
    sequence: u16,
    message: Box<dyn ChannelMessage>,
}

/// tx_ring entry: a sent Envelope that is not yet acknowledged.
struct TxEnvelope {
    packet_id: PacketId,
    tries: u32,
    /// Retry deadline (sans-io: computed from `now`, checked in `tick`,
    /// NOT a sleep). `Channel.py` calls this `packet.receipt.timeout`.
    deadline: Instant,
}

/// Event that `send`/`tick` hand to the driver (sans-io: instead of
/// python callback threads `_run_callbacks`/`receipt` callbacks). The driver
/// (S3 `node_loop`) reacts: UI status, Link teardown, etc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelEvent {
    /// Envelope re-sent (`outlet.resend`), window compressed.
    Retried(PacketId),
    /// retry budget exhausted, policy = `FailMessageKeepLink`: this
    /// message is recognised as undelivered, the Link stays alive.
    DeliveryFailed(PacketId),
    /// retry budget exhausted, policy = `TeardownLink` (python parity):
    /// the whole Link is torn down (`outlet.timed_out`), tx_ring cleared.
    LinkTimedOut,
}

/// Policy on exhausting the retry budget (`tries >= MAX_TRIES`) for
/// one envelope. Reference `Channel.py:551-555`: upstream
/// UNCONDITIONALLY tears down the whole Link (`_shutdown` + `outlet.timed_out` →
/// `link.teardown`).
///
/// **A fork with a real UX impact on the messenger** (the choice is up to
/// the user, not silent):
/// - [`TeardownLink`](RetryExhaustedAction::TeardownLink) = python-
///   parity. One undelivered message kills the WHOLE Link → all
///   in-flight messages fail, a new handshake is needed. Simple,
///   RNS-compatible, but "one bad message breaks the session".
/// - [`FailMessageKeepLink`](RetryExhaustedAction::FailMessageKeepLink):
///   `DeliveryFailed(id)`, drop only this envelope, the Link stays alive,
///   the other messages go on. Better UX (Telegram reference:
///   a red "!" on the message, the chat stays alive), but a deliberate deviation from
///   RNS semantics (`docs/how-min-works.md` §8 "Deliberate deviations from Reticulum").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryExhaustedAction {
    /// Tear the Link down, as RNS does.
    TeardownLink,
    /// Fail this message only and keep the Link.
    FailMessageKeepLink,
}

/// RNS `Channel` on top of [`ChannelOutlet`]. S2a receive + S2b send/window/
/// retry + S2c adaptive RTT window tiers (sans-io: `tick(now)` instead of the
/// watchdog thread).
pub struct Channel<O: ChannelOutlet> {
    outlet: O,
    /// `_rx_ring` (:289) — sorted by sequence, by the rule
    /// `_emplace_envelope` (:388-409, wrap-aware).
    rx_ring: VecDeque<RxEntry>,
    /// `_next_rx_sequence` (:292).
    next_rx_sequence: u16,
    /// `_message_factories` (:293): msgtype → constructor.
    factories: HashMap<u16, DecodeFn>,
    /// `_tx_ring` (:288) — sent, unacknowledged. The tx sequence is
    /// monotonic (++mod) → `_emplace_envelope` always appends
    /// (`push_back`; the ordered insert degenerates).
    tx_ring: VecDeque<TxEnvelope>,
    /// `_next_sequence` (:291).
    next_sequence: u16,
    /// `window`/`window_min`/`window_max`/`window_flexibility`
    /// (:298-307). `window_max` grows to medium/fast by the RTT tiers
    /// ([`Channel::note_delivery`]) and shrinks on retry (:568-571).
    window: u16,
    window_min: u16,
    window_max: u16,
    window_flexibility: u16,
    /// Retry-exhausted policy (see [`RetryExhaustedAction`]) — a choice of
    /// the user (a UX fork), not a silent default.
    retry_policy: RetryExhaustedAction,
    /// `fast_rate_rounds` (:295) — consecutive deliveries at an RTT ≤
    /// [`RTT_FAST`]. On reaching [`FAST_RATE_THRESHOLD`] they raise the
    /// window ceiling to [`WINDOW_MAX_FAST`].
    fast_rate_rounds: u32,
    /// `medium_rate_rounds` (:296) — the same for an RTT in
    /// (`RTT_FAST`, [`RTT_MEDIUM`]] → [`WINDOW_MAX_MEDIUM`].
    medium_rate_rounds: u32,
}

impl<O: ChannelOutlet> Channel<O> {
    /// `Channel.__init__` (:281, :298-307). The window depends on the outlet's RTT:
    /// slow Link (`rtt > RTT_SLOW`) → everything at 1; otherwise the starting
    /// WINDOW/WINDOW_MIN/WINDOW_MAX_SLOW/WINDOW_FLEXIBILITY.
    /// retry policy by default = `FailMessageKeepLink` (the decision
    /// 2026-05-17: messenger UX, the Telegram reference goal —
    /// **a deliberate deviation from RNS** `TeardownLink`, which tears down the whole Link
    /// because of one undelivered message; rationale — `docs/how-min-works.md`
    /// §8 "Deliberate deviations from Reticulum"); python parity is available through
    /// [`with_retry_policy`](Channel::with_retry_policy).
    pub fn new(outlet: O) -> Self {
        let slow = sanitize_rtt(outlet.rtt()) > RTT_SLOW;
        let (window, window_min, window_max, window_flexibility) = if slow {
            (1, 1, 1, 1)
        } else {
            (WINDOW, WINDOW_MIN, WINDOW_MAX_SLOW, WINDOW_FLEXIBILITY)
        };
        Self {
            outlet,
            rx_ring: VecDeque::new(),
            next_rx_sequence: 0,
            factories: HashMap::new(),
            tx_ring: VecDeque::new(),
            next_sequence: 0,
            window,
            window_min,
            window_max,
            window_flexibility,
            retry_policy: RetryExhaustedAction::FailMessageKeepLink,
            fast_rate_rounds: 0,
            medium_rate_rounds: 0,
        }
    }

    /// Select a [`RetryExhaustedAction`] (the UX fork — the decision).
    /// Builder style.
    pub fn with_retry_policy(mut self, policy: RetryExhaustedAction) -> Self {
        self.retry_policy = policy;
        self
    }

    /// `self._outlet` (Buffer S4: `channel._outlet.link.rtt`). Also
    /// honestly removes "field unused" in an S2a-only build (rather than
    /// `#[allow(dead_code)]`): this is a documented seam, not junk.
    pub fn outlet(&self) -> &O {
        &self.outlet
    }

    /// The outlet, mutably: for the driver that feeds it.
    pub fn outlet_mut(&mut self) -> &mut O {
        &mut self.outlet
    }

    /// `register_message_type` (:317) — a user type.
    pub fn register_message_type<T: RegisterableMessage>(&mut self) -> Result<(), ChannelError> {
        self.register_internal::<T>(false)
    }

    /// `_register_message_type(.., is_system_type=True)` (:327) —
    /// system type (allowed `MSGTYPE >= 0xF000`, e.g.
    /// `StreamDataMessage` 0xFF00, Buffer S4).
    pub fn register_system_message_type<T: RegisterableMessage>(
        &mut self,
    ) -> Result<(), ChannelError> {
        self.register_internal::<T>(true)
    }

    fn register_internal<T: RegisterableMessage>(
        &mut self,
        is_system: bool,
    ) -> Result<(), ChannelError> {
        // :335-337 — the only runtime check; subclassing and
        // no-arg constructibility are guaranteed by the type system in Rust.
        if T::MSGTYPE >= 0xF000 && !is_system {
            return Err(ChannelError::SystemReserved(T::MSGTYPE));
        }
        // :344 — re-registration silently overwrites (like a python dict).
        self.factories.insert(T::MSGTYPE, |raw| {
            T::decode(raw).map(|m| Box::new(m) as Box<dyn ChannelMessage>)
        });
        Ok(())
    }

    /// `_receive(raw)` (:421-465). Returns the delivered in-order
    /// messages (0..N). `Err` = packet dropped (severity mapping:
    /// `NotRegistered` — python LOG_ERROR; stale/dup —
    /// LOG_EXTREME → here `Ok(vec![])`, not a protocol error).
    pub fn receive(&mut self, raw: &[u8]) -> Result<Vec<Box<dyn ChannelMessage>>, ChannelError> {
        // Envelope.unpack (:180-186): decode + constructor lookup.
        let env = min_packet::channel::Envelope::from_bytes(raw)?;
        let sequence = env.sequence;

        // A TWO-SIDED window guard. Upstream (:427-435) discards
        // only "lagging" sequences and does not bound the ones going FORWARD
        // at all: dedup by `u16` gives a ceiling of 65,536 entries in `rx_ring`,
        // against the declared [`WINDOW_MAX`], each with a payload
        // of arbitrary size (`CHAN-RX-RING-UNBOUNDED-FORWARD`).
        // The justification in the upstream comment ("the rings are tiny, window
        // <= 48") refers to the SENDING window — the guard was watching the wrong pair.
        //
        // The modular forward distance is equivalent to the upstream condition on
        // the "lagging" half (including the legitimate wrap inside the window:
        // `next_rx=0xFFF0`, `seq=0x0002` gives a distance of 18) and additionally
        // cuts off the runaway ones; the equality is checked by enumerating all 65,536
        // sequences in `upstream_guard_is_a_subset_of_the_window_guard`.
        //
        // AUDIT-4: the guard runs before the payload is decoded (upstream
        // decodes first, :421-427), so a frame the window drops anyway costs
        // no decode.
        if Self::forward_distance(self.next_rx_sequence, sequence) >= WINDOW_MAX {
            return Ok(vec![]);
        }
        let decode = *self
            .factories
            .get(&env.msgtype)
            .ok_or(ChannelError::NotRegistered(env.msgtype))?;
        let message = decode(&env.data)?;

        // _emplace_envelope into rx_ring (:388-409): ordered insert + dedup.
        if !self.emplace(sequence, message) {
            return Ok(vec![]); // is_new == False → duplicate, drop (:439).
        }

        // Contiguous in-order extraction (:443-462). Equivalent to a single
        // pass + nested rescan: "merge the maximal contiguous modular
        // prefix from next_rx_sequence". The rings are tiny (window <= 48).
        let mut delivered: Vec<Box<dyn ChannelMessage>> = Vec::new();
        while let Some(idx) = self
            .rx_ring
            .iter()
            .position(|e| e.sequence == self.next_rx_sequence)
        {
            let entry = self.rx_ring.remove(idx).expect("idx valid");
            delivered.push(entry.message);
            // (seq + 1) % SEQ_MODULUS == u16 wrapping_add (SEQ_MODULUS
            // = u16::MAX + 1).
            self.next_rx_sequence = self.next_rx_sequence.wrapping_add(1);
        }
        Ok(delivered)
    }

    /// Whether a frame with this `sequence` may be proved to its sender
    /// (TASK-22). Ask BEFORE [`Self::receive`], and prove only if that
    /// returned `Ok`.
    ///
    /// Upstream proves every Channel frame it can decrypt, before receiving
    /// it (`Link.py:1168`). That is safe upstream only because its receive
    /// keeps every forward frame. Here the window guard of [`Self::receive`]
    /// drops a frame [`WINDOW_MAX`] or more ahead, so proving it would tell
    /// the sender "delivered" for a frame that is gone. Proved are:
    /// - a frame inside the window: it is held, or delivered right now;
    /// - a frame up to [`WINDOW_MAX`] behind `next_rx`: it was delivered
    ///   already and its proof was lost, so the sender resends it, and
    ///   without a new proof would retry it into a false failure.
    ///
    /// Behind by more cannot come from the peer's window: its unproved
    /// frames start no lower than `next_rx - WINDOW_MAX`.
    pub fn proves(&self, sequence: u16) -> bool {
        let ahead = Self::forward_distance(self.next_rx_sequence, sequence);
        let behind = self.next_rx_sequence.wrapping_sub(sequence);
        ahead < WINDOW_MAX || (1..=WINDOW_MAX).contains(&behind)
    }

    /// Distance from `next_rx` to `sequence` FORWARD modulo
    /// [`SEQ_MODULUS`] (`CHAN-RX-RING-UNBOUNDED-FORWARD`). `0` = exactly
    /// the expected one, `WINDOW_MAX-1` = the last legitimate one in the window.
    fn forward_distance(next_rx: u16, sequence: u16) -> u16 {
        sequence.wrapping_sub(next_rx)
    }

    /// `_emplace_envelope` (:388-409) for rx_ring. `true` = added,
    /// `false` = duplicate sequence. Supports wrap-aware ordering.
    fn emplace(&mut self, sequence: u16, message: Box<dyn ChannelMessage>) -> bool {
        let nrs = self.next_rx_sequence as i32;
        let seq = sequence as i32;
        // SEQ_MAX//2 = 32767 (integer division, like python `//`).
        let half = (SEQ_MAX as i32) / 2;
        for (i, existing) in self.rx_ring.iter().enumerate() {
            if sequence == existing.sequence {
                return false; // :394-396 duplicate.
            }
            // :398 — insert-before: seq < existing AND NOT (nrs - seq > half).
            // `(nrs-seq) <= half` is identical to python `not (... > ...)`
            // (the clippy-clean form; the wrap-aware semantics are the same).
            if sequence < existing.sequence && (nrs - seq) <= half {
                self.rx_ring.insert(i, RxEntry { sequence, message });
                return true;
            }
        }
        self.rx_ring.push_back(RxEntry { sequence, message }); // :407
        true
    }

    /// `Channel.mdu` (:612-625): how many bytes are available to a message in one
    /// send (`outlet.mdu - ENVELOPE_OVERHEAD`, cap `0xFFFF`).
    pub fn mdu(&self) -> usize {
        let mdu = self.outlet.mdu().saturating_sub(ENVELOPE_OVERHEAD);
        mdu.min(0xFFFF)
    }

    /// `is_ready_to_send` (:467-486): outlet usable AND outstanding
    /// (= the size of tx_ring; delivered ones are removed from there by `on_delivered`)
    /// is below the window.
    pub fn is_ready_to_send(&self) -> bool {
        self.outlet.is_usable() && (self.tx_ring.len() as u16) < self.window
    }

    /// `_get_packet_timeout_time(tries)` (:545-547):
    /// `1.5^(tries-1) * max(rtt*2.5, 0.025) * (len(tx_ring)+1.5)` s.
    fn packet_timeout(&self, tries: u32) -> Duration {
        let base = (sanitize_rtt(self.outlet.rtt()) * 2.5).max(0.025);
        let secs = 1.5_f64.powi(tries as i32 - 1) * base * (self.tx_ring.len() as f64 + 1.5);
        // `CHAN-RTT-UNBOUNDED-TIMEOUT`: `from_secs_f64` PANICS on a non-finite or
        // negative value, and on a merely huge one gives a window longer than the
        // session. `try_` removes the panic whether or not [`sanitize_rtt`] survived
        // upstream; `min` covers the second half.
        Duration::try_from_secs_f64(secs)
            .unwrap_or(PACKET_TIMEOUT_MAX)
            .min(PACKET_TIMEOUT_MAX)
    }

    /// `send(message)` (:581-610). **A deliberate deviation (not wire):**
    /// python emplaces into tx_ring BEFORE the size check (:595→:601-602) →
    /// on ME_TOO_BIG an orphan envelope stays behind. We check the size
    /// BEFORE mutating the state — the bytes on the wire are the same, with no orphan.
    pub fn send(
        &mut self,
        message: &dyn ChannelMessage,
        now: Instant,
    ) -> Result<PacketId, ChannelError> {
        if !self.is_ready_to_send() {
            return Err(ChannelError::NotReady); // :591 ME_LINK_NOT_READY.
        }
        let data = message.pack();
        let size = ENVELOPE_OVERHEAD + data.len();
        let outlet_mdu = self.outlet.mdu();
        if size > outlet_mdu {
            // :601-602 ME_TOO_BIG (checked against outlet.mdu, not
            // Channel.mdu — faithful).
            return Err(ChannelError::TooBig {
                size,
                mdu: outlet_mdu,
            });
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1); // (+1)%MOD.
        let raw = min_packet::channel::Envelope {
            msgtype: message.msgtype(),
            sequence,
            data,
        }
        .to_bytes();
        let packet_id = self.outlet.send(&raw);
        // tx sequence is monotonic → append (:407, the ordered insert degenerates).
        self.tx_ring.push_back(TxEnvelope {
            packet_id,
            tries: 1,      // :605 tries += 1 (from 0).
            deadline: now, // overwritten below (timeout from len with this env).
        });
        let timeout = self.packet_timeout(1);
        self.tx_ring.back_mut().expect("just pushed").deadline = now + timeout;
        Ok(packet_id)
    }

    /// `_packet_delivered`/`_packet_tx_op(op=true)` (:535-536, :488-528):
    /// remove the envelope from tx_ring, the window grows (`window < window_max`),
    /// the window ceiling is raised to match the link's speed.
    pub fn on_delivered(&mut self, packet_id: PacketId) {
        if let Some(idx) = self.tx_ring.iter().position(|e| e.packet_id == packet_id) {
            self.tx_ring.remove(idx);
            self.note_delivery();
        }
        // not found → spurious (:533), ignore.
    }

    /// The tail of `_packet_tx_op` after the envelope is removed from the ring (:498-527):
    /// a window step up plus the RTT tiering of the window CEILING.
    ///
    /// `RNS-C2-S2c`/`PKT-F3`. Before this the ceiling was chosen ONCE in
    /// [`Channel::new`] (slow branch `1`, otherwise [`WINDOW_MAX_SLOW`] = 5), and
    /// after that it could only go down on retry (:568-569) — that is 5
    /// in-flight against RNS's 48, and nothing to raise it with. `RTT_FAST`/
    /// `fast_rate_rounds` lay unused in the meantime.
    ///
    /// The tiering is taken from RNS verbatim, including its two asymmetries:
    /// (1) `medium_rate_rounds` is NOT reset in the fast branch — only in the
    /// clearly slow one (`rtt > RTT_MEDIUM`); (2) the comparison is `== THRESHOLD`,
    /// not `>=`, so the raise fires exactly once per tier.
    /// The window FLOOR (`WINDOW_MIN_LIMIT_*`) is raised together with the ceiling —
    /// otherwise the retry shrink (:563-564) would slide straight back to 2 and the tier
    /// would not hold.
    fn note_delivery(&mut self) {
        if self.window < self.window_max {
            self.window += 1; // :498-499.
        }
        let rtt = sanitize_rtt(self.outlet.rtt());
        if rtt == 0.0 {
            return; // :504 — RTT not measured yet, the tier is not touched.
        }
        if rtt > RTT_FAST {
            self.fast_rate_rounds = 0; // :506.
            if rtt > RTT_MEDIUM {
                self.medium_rate_rounds = 0; // :509.
                return;
            }
            self.medium_rate_rounds += 1; // :512.
            if self.window_max < WINDOW_MAX_MEDIUM && self.medium_rate_rounds == FAST_RATE_THRESHOLD
            {
                self.window_max = WINDOW_MAX_MEDIUM; // :514.
                self.window_min = WINDOW_MIN_LIMIT_MEDIUM; // :515.
            }
            return;
        }
        self.fast_rate_rounds += 1; // :521.
        if self.window_max < WINDOW_MAX_FAST && self.fast_rate_rounds == FAST_RATE_THRESHOLD {
            self.window_max = WINDOW_MAX_FAST; // :523.
            self.window_min = WINDOW_MIN_LIMIT_FAST; // :524.
        }
    }

    /// Sans-io watchdog: check the deadlines (instead of the python receipt
    /// callback thread, :549-579). Returns the events for the driver.
    pub fn tick(&mut self, now: Instant) -> Vec<ChannelEvent> {
        let mut events = Vec::new();
        // Snapshot of the expired ids (an immutable read before the mutations).
        let expired: Vec<PacketId> = self
            .tx_ring
            .iter()
            .filter(|e| e.deadline <= now)
            .map(|e| e.packet_id)
            .collect();

        for pid in expired {
            let Some(idx) = self.tx_ring.iter().position(|e| e.packet_id == pid) else {
                continue; // already removed (teardown/delivery) in this tick.
            };
            // :578 guard — the outlet says "delivered" → treat as a delivery.
            if self.outlet.packet_state(pid) == MessageState::Delivered {
                self.tx_ring.remove(idx);
                self.note_delivery();
                continue;
            }
            let tries = self.tx_ring[idx].tries;
            if tries >= MAX_TRIES {
                // :551-555 retry budget exhausted → the policy fork.
                match self.retry_policy {
                    RetryExhaustedAction::TeardownLink => {
                        // `_shutdown` (:553) → `_clear_rings` (:379-386)
                        // clears BOTH rings. `CHAN-TEARDOWN-KEEPS-RX-RING`:
                        // the receive ring used to survive, carrying into the next
                        // session both the accumulated payloads and the hole at
                        // which `next_rx_sequence` stood.
                        self.tx_ring.clear();
                        self.rx_ring.clear();
                        self.outlet.timed_out(); // → link.teardown (:554).
                        events.push(ChannelEvent::LinkTimedOut);
                        break; // the Link is dead — do not process further.
                    }
                    RetryExhaustedAction::FailMessageKeepLink => {
                        self.tx_ring.remove(idx);
                        events.push(ChannelEvent::DeliveryFailed(pid));
                        continue;
                    }
                }
            }
            // :557-576 retry: ++tries, resend, new deadline, window ↓.
            self.tx_ring[idx].tries += 1;
            self.outlet.resend(pid);
            let new_tries = self.tx_ring[idx].tries;
            let timeout = self.packet_timeout(new_tries);
            self.tx_ring[idx].deadline = now + timeout;
            if self.window > self.window_min {
                self.window -= 1; // :563-564.
                if self.window_max > self.window_min + self.window_flexibility {
                    self.window_max -= 1; // :568-569.
                }
            }
            events.push(ChannelEvent::Retried(pid));
        }
        events
    }
}

/// Test-only introspection (like the S2a setter: test scaffolding, not prod API).
#[cfg(test)]
impl<O: ChannelOutlet> Channel<O> {
    fn window(&self) -> u16 {
        self.window
    }
    fn window_max(&self) -> u16 {
        self.window_max
    }
    fn tx_len(&self) -> usize {
        self.tx_ring.len()
    }
    fn rx_len(&self) -> usize {
        self.rx_ring.len()
    }
}

#[cfg(test)]
mod tests;
