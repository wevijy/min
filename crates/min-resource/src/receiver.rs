// SPDX-License-Identifier: Apache-2.0
//! Receiver state-machine Resource (sans-io). Transcript of
//! `python-rns/RNS/Resource.py`, the receiving side:
//! `accept` (`:166-243`) → `hashmap_update` (`:492-503`) →
//! `request_next` (`:931-979`) → `receive_part` (`:828-928`) →
//! `assemble` (`:672-723`) → `prove` (`:752-757`).
//!
//! **Sans-io** (like `min-channel`): the core does no I/O and knows nothing about
//! threading. `threading`/`Lock`/`sleep(receiving_part)` in Python are an artifact
//! of multithreading; a single-threaded sans-io core does not need them.
//! The driver calls `on_part`/`take_request`/`assemble`, sends packets,
//! and runs the `decrypt` seam.
//!
//! **Deliberate scope of R2 (honest boundary, advisor-approved):**
//! the functional path of a successful receipt + window growth. RTT/EIFR/
//! adaptive-rate rounds/watchdog timeouts (`:543-670,835-925`) are
//! reliability tuning, NOT correctness of a successful transfer → deferred
//! (like S2c adaptive). The wire is already locked by R1 byte-exact.

use crate::consts::retry_extra_wait;
use crate::consts::{
    clamp_part_rtx_timeout, decompress_ceiling, EARLY_REQUEST_PASSED_PARTS, FAST_RATE_THRESHOLD,
    HMU_WAIT_FACTOR, MAX_PARTS, MAX_PART_RTX_TIMEOUT, MAX_RETRIES, MAX_TRANSFER_SIZE,
    PART_RTX_TIMEOUT, PART_TIMEOUT_FACTOR_AFTER_RTT, PROOF_ECHO_TIME_WAIT, RATE_FAST,
    RATE_VERY_SLOW, RESOURCE_WINDOW_LOG_MAX, RETRY_GRACE_TIME, VERY_SLOW_RATE_THRESHOLD, WINDOW,
    WINDOW_FLEXIBILITY, WINDOW_MAX, WINDOW_MAX_FAST, WINDOW_MAX_VERY_SLOW, WINDOW_MIN,
};
use crate::hash::{expected_proof, map_hash, resource_hash};
use min_packet::resource::{
    pack_resource_proof, ResourceAdvertisement, HASHMAP_IS_EXHAUSTED, HASHMAP_IS_NOT_EXHAUSTED,
};
use min_packet::{HASHMAP_MAX_LEN, MAPHASH_LEN, RANDOM_HASH_SIZE};
use std::collections::HashMap;
use std::io::Read;
use thiserror::Error;

/// `WINDOW_MAX_SLOW`, the starting ceiling of the receiver's window
/// (`accept` `:192`: `window_max = Resource.WINDOW_MAX_SLOW`).
use crate::consts::WINDOW_MAX_SLOW;

/// Receive errors of a Resource.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReceiverError {
    /// The advertisement field is incompatible (size/sdu/parts).
    #[error("invalid advertisement: {0}")]
    InvalidAdvertisement(&'static str),
    /// `assemble` before all parts have been received.
    #[error("assemble called before all parts received")]
    NotComplete,
    /// zstd decompression bomb (`Resource.py:688-692` uses bz2; S7 changed
    /// the algorithm, the mechanism is the same).
    #[error("decompressed resource exceeded maximum size")]
    DecompressionBomb,
    /// Corrupt zstd stream.
    #[error("zstd decompress error: {0}")]
    Decompress(String),
}

/// Outcome of `on_part`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartOutcome {
    /// This part does NOT belong to this receiver (map_hash matched none
    /// of the window slots) — a pure no-op, state unchanged. The demux
    /// (min-node) uses this as an explicit "not mine" signal instead of
    /// inferring the owner from the side effect of `progress()` growing.
    NoMatch,
    /// The part was accepted (matched), the window is not exhausted yet — wait.
    InFlight,
    /// The window is exhausted (`outstanding_parts==0`), or its last part
    /// came in with holes before it (TASK-437) — the driver must call
    /// [`ResourceReceiver::take_request`] and send a REQ.
    NeedRequest,
    /// All parts received — the driver calls [`ResourceReceiver::assemble`].
    ReadyToAssemble,
}

/// Outcome of `tick(now)` of the receiver (driver retry/timeout loop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RxTick {
    /// The deadline has not expired or there was progress — nothing to send.
    Idle,
    /// Part timeout without progress → re-send REQ for the missing
    /// parts in the window (the driver sends `context=RESOURCE_REQ`).
    Request(Vec<u8>),
    /// `MAX_RETRIES` exhausted without progress → receive failed; the driver
    /// sends `RESOURCE_RCL` (hash) and removes the receiver.
    Failed,
}

/// Successful assembly of the resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembled {
    /// Payload data (metadata already separated).
    pub data: Vec<u8>,
    /// `umsgpack` metadata (if `has_metadata` ∧ `segment_index==1`).
    pub metadata: Option<Vec<u8>>,
    /// `RESOURCE_PRF` payload (`hash[32]+proof[32]`) — the driver sends it
    /// as a packet with `context=RESOURCE_PRF`, `packet_type=PROOF`.
    pub proof_payload: Vec<u8>,
}

/// Outcome of `assemble`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssembleOutcome {
    /// The hash matched — the resource is assembled, a proof must be sent.
    Complete(Assembled),
    /// `calculated_hash != hash` (`Resource.py:715`) — CORRUPT.
    Corrupt,
}

/// `PKT-F1`: a trace of the assembled resource, living on after the receiver dies.
///
/// **Why.** `RESOURCE_PRF` was one-shot: the receiver formed the proof in
/// [`ResourceReceiver::assemble`], the driver deleted it, and losing THIS packet
/// cost the sender a full retry cycle — even though the data was already with
/// the receiver. python-rns handles this differently (`Resource.py:639-658`:
/// `Transport.cache_request(proof_hash)` — ask the network to replay the packet by
/// hash), but we have no packet cache at all (`PKT-F2`), and building one for
/// a single control packet costs more than surviving its loss here.
///
/// **Deliberate deviation from RNS:** there the receiver is deleted right away on
/// `resource_concluded` (`Link.py:1281-1287`); ours survives the assembly for
/// [`PROOF_ECHO_TIME_WAIT`] in this trimmed form.
///
/// **What we store and why exactly this.** A part carries no resource hash, so
/// "whose knock is it" is decided only by recomputing `map_hash(part, random_hash)`. Hence
/// three fields instead of the whole receiver: `random_hash` (salt), the `map_hash`
/// of the LAST part (the sender side knocks with exactly it), and the ready
/// `proof_payload`. The part buffer (up to 1 MiB) goes away together with the
/// receiver — TIME_WAIT must not cost memory.
#[derive(Debug, Clone)]
pub struct ProofEcho {
    random_hash: Vec<u8>,
    knock_map_hash: [u8; MAPHASH_LEN],
    proof_payload: Vec<u8>,
    /// TIME_WAIT deadline (absolute, s). `None` until the first [`Self::tick`] —
    /// the same lazy pattern as the receiver's `tick_deadline`: the sans-io core
    /// learns the time only from the driver.
    deadline: Option<f64>,
    /// `PKT-F1b`: how many replies the trace has left (see [`Self::matches`]).
    ///
    /// `Cell`, not `&mut`, so the budget is spent exactly where the reply is
    /// decided — in the predicate by which the driver picks the trace from the map
    /// via a shared reference. Unlike a `&mut` variant, where "choose" and "debit"
    /// come apart into two operations and the debit can be forgotten.
    answers_left: std::cell::Cell<u32>,
}

impl ProofEcho {
    /// Whether this is a knock — and **whether it may still be answered**. A hit spends
    /// one reply from the trace's budget; once exhausted, the trace stays silent.
    ///
    /// We check exactly ONE part, not the whole hashmap, deliberately: matching against
    /// any part would turn every late duplicate (reorder/window repeat) into an extra
    /// `RESOURCE_PRF` — a waste of airtime for no reason.
    ///
    /// **`PKT-F1b`.** Checking against the last part alone is not enough: `map_hash`
    /// also matches a regular retransmission of the same part, and the check was
    /// clean, so EVERY arrival of it within the 30 s TIME_WAIT cost yet another
    /// proof. Measured on `ble_sparse` r=30: **372** knocks against
    /// **4081** echoes — roughly an eleven-fold overpayment in a scene
    /// bounded by airtime (the measurement showed no harm only because the proof
    /// is small).
    ///
    /// The budget is derived, not chosen: the sender knocks at most
    /// [`MAX_PROOF_KNOCKS`](crate::consts::MAX_PROOF_KNOCKS) times, after which it
    /// has either received the proof or already failed. A reply beyond that number
    /// has by construction no one left to listen.
    pub fn matches(&self, part_data: &[u8]) -> bool {
        let left = self.answers_left.get();
        if left == 0 {
            return false;
        }
        if map_hash(part_data, &self.random_hash) != self.knock_map_hash {
            return false;
        }
        self.answers_left.set(left - 1);
        true
    }

    /// How many replies the trace has left (measurement/introspection).
    pub fn answers_left(&self) -> u32 {
        self.answers_left.get()
    }

    /// `RESOURCE_PRF` payload for re-sending.
    pub fn proof_payload(&self) -> &[u8] {
        &self.proof_payload
    }

    /// TIME_WAIT tick: `true` ⇒ the trace expired, the driver must remove it.
    ///
    /// `PKT-F1b`: an exhausted reply budget is also an expiry. Keeping a trace
    /// that by construction will answer no one costs memory and a hash check on every
    /// incoming part until the end of TIME_WAIT.
    pub fn tick(&mut self, now: f64) -> bool {
        if self.answers_left.get() == 0 {
            return true;
        }
        match self.deadline {
            None => {
                self.deadline = Some(now + PROOF_ECHO_TIME_WAIT);
                false
            }
            Some(d) => now >= d,
        }
    }
}

/// Sans-io receiver of one Resource segment.
#[derive(Debug, Clone)]
pub struct ResourceReceiver {
    encrypted: bool,
    compressed: bool,
    has_metadata: bool,
    segment_index: u64,
    /// `resource.hash` (adv.h) — the expected full_hash.
    hash: Vec<u8>,
    /// `resource.random_hash` (adv.r, 4B).
    random_hash: Vec<u8>,
    total_parts: usize,
    /// `RES-INCOMING-UNCAPPED`: `adv.t` as it arrived. Stored for the Link's
    /// budget: the ceiling "how many declared bytes we accept at once"
    /// is computed by walking the live receivers, not by a counter field — a field
    /// would have four update sites for four deletion places, and would silently
    /// drift from the map.
    declared_size: usize,
    /// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: `adv.d` — the declared
    /// size of the UNPACKED data. The only consumer is
    /// [`crate::consts::decompress_ceiling`]: the decompression ceiling must be
    /// computed from what the sender declared, not from a sender-side constant
    /// that knows nothing about `d`.
    declared_data_size: usize,
    received_count: usize,
    /// Python `int` (can go negative on a duplicate) → i64.
    outstanding_parts: i64,
    parts: Vec<Option<Vec<u8>>>,
    hashmap: Vec<Option<[u8; MAPHASH_LEN]>>,
    hashmap_height: usize,
    consecutive_completed_height: i64,
    window: usize,
    window_max: usize,
    /// TASK-738 regression: how high a whole round at the ceiling may raise
    /// a ceiling a loss lowered: the tier's ceiling ([`WINDOW_MAX_SLOW`] at
    /// the start, [`WINDOW_MAX_FAST`] once the fast tier fires), and `0`, no
    /// climb, once the very slow tier fires: there the losses keep the
    /// ceiling down, as in RNS.
    regrow_ceiling: usize,
    /// TASK-791: the transmit queue of the path, frames: no window, ceiling
    /// or tier goes above it ([`Self::set_window_cap`]). [`WINDOW_MAX`]
    /// until the driver says, which caps nothing.
    window_cap: usize,
    /// TASK-793: no part of this Resource has been lost yet, so a whole
    /// round doubles the window instead of adding one.
    doubling: bool,
    window_min: usize,
    waiting_for_hmu: bool,
    failed: bool,
    /// Deadline of the next `tick` check (s, absolute `now`). `None` until the
    /// first `tick` (the driver sets the reference point on the first call).
    tick_deadline: Option<f64>,
    /// Counter of consecutive retry windows without progress (cap
    /// `MAX_RETRIES`). Reset on any advance.
    tick_retries: u32,
    /// Snapshot of `progress_marker` at the moment `tick_deadline` was set.
    /// Progress = the marker grew ⇒ reset the retry counter.
    tick_marker: u64,
    /// Monotonic progress marker: +1 for each stored part and each new
    /// hashmap hash (HMU). Growing ⇒ the transfer is alive.
    progress_marker: u64,
    /// RNS-C2-S3b: part-rtx timeout (s). Default [`PART_RTX_TIMEOUT`];
    /// the driver overrides it from the measured link RTT via
    /// [`ResourceReceiver::set_part_rtx_timeout`].
    part_rtx_timeout: f64,
    /// TASK-437: `last_activity` (`Resource.py:832,970`) — when a part was
    /// last stored or a request last taken, s. Fed only by the clocked entry
    /// points ([`Self::on_part_at`], [`Self::take_request_at`]); `None`
    /// keeps [`Self::tick`] on its clockless rule.
    last_activity: Option<f64>,
    /// `req_sent` (`:971`) — when the driver took the last REQ, s. `None`
    /// until the clock is fed (see [`ResourceReceiver::take_request_at`]).
    req_sent: Option<f64>,
    /// `rtt_rxd_bytes` (`:871`) — how many part bytes have been received in total.
    rtt_rxd_bytes: usize,
    /// `rtt_rxd_bytes_at_part_req` (`:973`) — snapshot at the REQ; the difference
    /// from the current value = volume delivered during the window round.
    rtt_rxd_bytes_at_part_req: usize,
    /// `fast_rate_rounds` (`:914-918`) — window rounds with speed above
    /// [`RATE_FAST`]; at [`FAST_RATE_THRESHOLD`] the ceiling → [`WINDOW_MAX_FAST`].
    fast_rate_rounds: usize,
    /// `very_slow_rate_rounds` (`:920-924`) — rounds below [`RATE_VERY_SLOW`];
    /// at [`VERY_SLOW_RATE_THRESHOLD`] the ceiling → [`WINDOW_MAX_VERY_SLOW`].
    very_slow_rate_rounds: usize,
    /// TASK-437: the part indices the last REQ asked for, ascending. The
    /// sender answers a REQ with its parts in index order
    /// (`ResourceSender::on_request`), so once the last of them is in, a part
    /// still missing that [`EARLY_REQUEST_PASSED_PARTS`] later parts have
    /// passed was lost, not overtaken.
    round: Vec<usize>,
    /// TASK-440: which parts some REQ has already asked for — a second ask
    /// for one of them is a re-ask (see [`Self::premature_rerequests`]).
    asked: Vec<bool>,
    /// TASK-440: the re-asked parts not yet answered by a second copy, by
    /// `map_hash`: the part index, and whether the part timeout made the
    /// latest re-ask. One mark per part, so the record is bounded by
    /// `total_parts` however many times a silent peer forces a re-ask, and a
    /// second copy is found in O(1). A `map_hash` shared by two far-apart
    /// parts keeps the later mark: the count can fall short, never over.
    reasked: HashMap<[u8; MAPHASH_LEN], (usize, bool)>,
    /// TASK-440: set by [`Self::tick`] around its own REQ, so a re-ask can
    /// name its cause.
    asking_on_timeout: bool,
    /// TASK-440: see [`Self::premature_rerequests`].
    premature: (u64, u64),
    /// TASK-440: `self.sdu` (`Resource.py:340`, `link.mdu`) — the part size
    /// the deadline prices the outstanding parts at.
    sdu: usize,
    /// TASK-440: `req_data_rtt_rate` (`:910`) — bytes/s of the last priced
    /// window round. `None` until a round is priced; the deadline is the
    /// RTT-derived one until then.
    req_data_rtt_rate: Option<f64>,
    /// TASK-440: whether the part deadline follows the measured rate
    /// (default) — `false` is the measurement's counterfactual arm.
    part_deadline_from_eifr: bool,
}

impl ResourceReceiver {
    /// `Resource.accept` (`:166-243`): initialization from the advertisement
    /// plus the initial `hashmap_update(0, adv.m)`. `sdu` = `link.mdu`
    /// ([`crate::consts::SDU`] for Min↔Min; the value is not duplicated — it is derived from
    /// `min_packet::mtu::LINK_MDU`, and a copy in a comment would not be recalculated: this one
    /// has already drifted, promising RNS's 431
    /// while the actual was 414, and is 438 since TASK-636).
    pub fn accept(adv: &ResourceAdvertisement, sdu: usize) -> Result<Self, ReceiverError> {
        if sdu == 0 {
            return Err(ReceiverError::InvalidAdvertisement("sdu==0"));
        }
        let (e, c, _s, _u, _p, x) = adv.flags();
        // total_parts = ceil(size / sdu); size = adv.t (transfer size).
        let size = adv.t as usize;
        // `RES-INCOMING-UNCAPPED`: the primary ceiling applies to the DECLARED size, and
        // it comes before any arithmetic. An honest sender does not produce more than
        // `MAX_TRANSFER_SIZE` (segmentation), and a dishonest one must be
        // refused before we allocate anything.
        if size > MAX_TRANSFER_SIZE {
            return Err(ReceiverError::InvalidAdvertisement(
                "transfer size exceeds maximum",
            ));
        }
        let total_parts = size.div_ceil(sdu);
        // Secondary ceiling, and it guards something ELSE. `t` is already bounded, but the slicing
        // is computed from the caller's `sdu`: with a tiny `sdu` a bounded `t` still
        // yields an enormous `vec![None; total_parts]`. An adversary cannot reach this
        // (`sdu` is the local Link MDU): an adversary cannot reach it, but
        // a misuse of the sans-io API can.
        if total_parts > MAX_PARTS {
            return Err(ReceiverError::InvalidAdvertisement(
                "total_parts exceeds maximum",
            ));
        }
        let mut r = ResourceReceiver {
            encrypted: e,
            compressed: c,
            has_metadata: x,
            segment_index: adv.i,
            hash: adv.h.clone(),
            random_hash: adv.r.clone(),
            total_parts,
            declared_size: size,
            declared_data_size: adv.d as usize,
            received_count: 0,
            outstanding_parts: 0,
            parts: vec![None; total_parts],
            hashmap: vec![None; total_parts],
            hashmap_height: 0,
            consecutive_completed_height: -1,
            window: WINDOW,
            window_max: WINDOW_MAX_SLOW,
            regrow_ceiling: WINDOW_MAX_SLOW,
            window_cap: WINDOW_MAX,
            doubling: true,
            window_min: WINDOW_MIN,
            waiting_for_hmu: false,
            failed: false,
            tick_deadline: None,
            tick_retries: 0,
            tick_marker: 0,
            progress_marker: 0,
            part_rtx_timeout: PART_RTX_TIMEOUT,
            last_activity: None,
            req_sent: None,
            rtt_rxd_bytes: 0,
            rtt_rxd_bytes_at_part_req: 0,
            fast_rate_rounds: 0,
            very_slow_rate_rounds: 0,
            round: Vec::new(),
            asked: vec![false; total_parts],
            reasked: HashMap::new(),
            asking_on_timeout: false,
            premature: (0, 0),
            sdu,
            req_data_rtt_rate: None,
            part_deadline_from_eifr: true,
        };
        // accept → resource.hashmap_update(0, resource.hashmap_raw)
        r.absorb_hashmap(0, &adv.m);
        Ok(r)
    }

    /// `RES-INCOMING-UNCAPPED`: the declared size of this Resource (`adv.t`).
    pub fn declared_size(&self) -> usize {
        self.declared_size
    }

    /// TASK-420: the declared size of the data this Resource carries
    /// (`adv.d`), before compression and the random prefix. A caller that
    /// asked for an answer of a known length tells it from other Resources
    /// on the same Link by this, before the data is assembled.
    pub fn declared_data_size(&self) -> usize {
        self.declared_data_size
    }

    /// RNS-C2-S3b: override the part-rtx timeout (s) from the measured link RTT
    /// (the driver calls this right after `accept`, see [`crate::consts::
    /// part_rtx_timeout_for_rtt`]). Without the call — the conservative default.
    ///
    /// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: clamped HERE, not only in the
    /// derivation from RTT. Previously this was a bare assignment, so the whole clamp
    /// could be bypassed with one setter call — and the value comes from the peer
    /// (`LRRTT`).
    pub fn set_part_rtx_timeout(&mut self, timeout: f64) {
        self.part_rtx_timeout = clamp_part_rtx_timeout(timeout);
    }

    /// `hashmap_update(segment, hashmap)` (`:492-503`) — without
    /// `request_next` (the driver initiates it via `take_request`).
    /// HMU packet: the driver decodes it with `unpack_resource_hmu` and calls this.
    pub fn on_hashmap_update(&mut self, segment: u64, hashmap: &[u8]) {
        if self.failed {
            return;
        }
        self.absorb_hashmap(segment as usize, hashmap);
        self.waiting_for_hmu = false;
    }

    fn absorb_hashmap(&mut self, segment: usize, hashmap: &[u8]) {
        // P0: reject a hashmap blob larger than the (capped) part count allows.
        // The per-iteration `break` below already prevents OOB writes; this is
        // an explicit early-out so bogus oversized input cannot waste work.
        if hashmap.len() > self.hashmap.len().saturating_mul(MAPHASH_LEN) {
            return;
        }
        let seg_len = HASHMAP_MAX_LEN;
        // `RES-SEGMENT-OFFSET-UNCHECKED`: `segment` comes FROM THE WIRE
        // (`unpack_resource_hmu` yields a `u64` with no ceiling) and is multiplied by
        // `seg_len` — in a debug build that is an overflow panic from ONE
        // HMU packet. The base is computed once and checked; an unrepresentable
        // offset is read exactly as "a segment outside the map", i.e. with the same
        // outcome as `idx >= len` below.
        let Some(base) = segment.checked_mul(seg_len) else {
            return;
        };
        if base >= self.hashmap.len() {
            return;
        }
        let hashes = hashmap.len() / MAPHASH_LEN;
        for i in 0..hashes {
            // `base < self.hashmap.len()` and `i < hashes <= len` ⇒ the sum
            // is representable without a check.
            let idx = i + base;
            if idx >= self.hashmap.len() {
                break;
            }
            if self.hashmap[idx].is_none() {
                self.hashmap_height += 1;
                self.progress_marker += 1;
            }
            let mut mh = [0u8; MAPHASH_LEN];
            mh.copy_from_slice(&hashmap[i * MAPHASH_LEN..(i + 1) * MAPHASH_LEN]);
            self.hashmap[idx] = Some(mh);
        }
    }

    /// `request_next` (`:931-979`) — payload for `context=RESOURCE_REQ`
    /// (`[exhausted](+last_map_hash[4])+hash[32]+requested_hashes`).
    /// `None` if failed or `waiting_for_hmu` (nothing to ask for).
    ///
    /// No clock: the round speed is not measured, the window ceiling stays at its
    /// starting value. The clock is supplied by [`Self::take_request_at`].
    pub fn take_request(&mut self) -> Option<Vec<u8>> {
        self.request_inner(None)
    }

    /// TASK-791: the narrowest transmit queue of the path the parts come
    /// by, frames. A window above it is cut by the queue: the parts past it
    /// are dropped before the air and the round waits for the part timer
    /// (`plans/transfer-speed-2026-12.md` §4.8). The window, its ceiling and
    /// every tier's ceiling stay at or under `cap` from here on; a cap under
    /// [`WINDOW_MIN`] lowers the floor with it, and `0` counts as `1`.
    pub fn set_window_cap(&mut self, cap: usize) {
        let cap = cap.max(1);
        self.window_cap = cap;
        self.window = self.window.min(cap);
        self.window_max = self.window_max.min(cap);
        self.window_min = self.window_min.min(cap);
        self.regrow_ceiling = self.regrow_ceiling.min(cap);
    }

    /// `RES-WARM-WINDOW`: start not from the cold [`WINDOW`], but from the window
    /// with which the previous Resource of the same Link ended
    /// (`Resource.py:216-219` ← `Link.last_resource_window`).
    ///
    /// Without this, every resource again pays the "+1 per round" ramp from 4, and a
    /// multi-part first-contact transfer is limited by the number of REQ rounds rather
    /// than by the window ceiling. The state lives on the Link, so the driver supplies
    /// it — the core does not know its Link.
    ///
    /// TASK-792: carried as far as the path's transmit queue
    /// ([`Self::set_window_cap`]), and the starting ceiling rises to the
    /// carried window. Until then it was clamped to the starting ceiling
    /// [`WINDOW_MAX_SLOW`], so every segment of a file began again at 10 and
    /// a wire spent 17–19 rounds a segment climbing (`plans/transfer-speed-2026-12.md`
    /// §3); python-rns carries it unclamped. The very slow tier still lowers
    /// the ceiling: a fresh receiver has priced no fast round.
    pub fn set_start_window(&mut self, window: usize) {
        self.window = window.clamp(self.window_min, self.window_cap);
        self.window_max = self.window_max.max(self.window);
    }

    /// `request_next` with the driver's clock (`:971-973`: `req_sent`,
    /// `rtt_rxd_bytes_at_part_req`) — opens a window round whose speed
    /// [`Self::on_part_at`] will measure. `now` is the absolute time, s.
    pub fn take_request_at(&mut self, now: f64) -> Option<Vec<u8>> {
        self.request_inner(Some(now))
    }

    fn request_inner(&mut self, now: Option<f64>) -> Option<Vec<u8>> {
        if self.failed || self.waiting_for_hmu {
            return None;
        }
        // :971-973 — the reference point of the window round.
        self.req_sent = now;
        if now.is_some() {
            self.last_activity = now;
        }
        self.rtt_rxd_bytes_at_part_req = self.rtt_rxd_bytes;
        self.outstanding_parts = 0;
        self.round.clear();
        let mut exhausted = HASHMAP_IS_NOT_EXHAUSTED;
        let mut requested_hashes: Vec<u8> = Vec::new();

        let mut i = 0usize;
        let mut pn = (self.consecutive_completed_height + 1) as usize;
        let search_start = pn;
        let search_size = self.window;
        let end = (search_start + search_size).min(self.parts.len());
        while pn < end {
            if self.parts[pn].is_none() {
                match self.hashmap[pn] {
                    Some(ph) => {
                        requested_hashes.extend_from_slice(&ph);
                        self.outstanding_parts += 1;
                        self.round.push(pn);
                        if self.asked[pn] {
                            self.reasked.insert(ph, (pn, self.asking_on_timeout));
                        }
                        self.asked[pn] = true;
                        i += 1;
                    }
                    None => exhausted = HASHMAP_IS_EXHAUSTED,
                }
            }
            pn += 1;
            if i >= self.window || exhausted == HASHMAP_IS_EXHAUSTED {
                break;
            }
        }

        let mut payload = Vec::with_capacity(1 + MAPHASH_LEN + self.hash.len());
        // last_map_hash = self.hashmap[self.hashmap_height-1]
        let last = if exhausted == HASHMAP_IS_EXHAUSTED {
            self.hashmap
                .get(self.hashmap_height.wrapping_sub(1))
                .and_then(|o| o.as_ref())
                .copied()
        } else {
            None
        };
        // `RES-EMPTY-HASHMAP-REQ-UNPARSEABLE`: the EXHAUSTED flag REQUIRES the paired
        // decoder to read `last_map_hash` (`unpack_resource_req`:
        // `pad = 1 + MAPHASH_LEN`). With an empty map (`hashmap_height == 0`,
        // reachable from a hostile peer with `m = b""` and `t > 0`) there is no anchor — and
        // the REQ went out with the flag but WITHOUT an anchor, i.e. unparseable. The flag
        // is set only together with the anchor: without one there is nothing to ask
        // continuation with, so the transfer dies honestly on the part timeout.
        match last {
            Some(lmh) => {
                payload.push(HASHMAP_IS_EXHAUSTED);
                payload.extend_from_slice(&lmh);
                self.waiting_for_hmu = true;
            }
            None => payload.push(HASHMAP_IS_NOT_EXHAUSTED),
        }
        payload.extend_from_slice(&self.hash);
        payload.extend_from_slice(&requested_hashes);
        Some(payload)
    }

    /// `receive_part(packet)` (`:828-928`, the functional core):
    /// dedup in `parts[]`, advance of `consecutive_completed_height`,
    /// window growth at `outstanding_parts==0`.
    ///
    /// No clock: the window round is not priced, the ceiling stays at its starting
    /// value (exactly the previous behavior). The clock is supplied by [`Self::on_part_at`].
    pub fn on_part(&mut self, part_data: &[u8]) -> PartOutcome {
        self.part_inner(part_data, None)
    }

    /// `receive_part` with the driver's clock — enables pricing of the window round
    /// (`:905-924`) and, with it, raising/lowering of the window CEILING. `now` is the
    /// absolute time, s.
    ///
    /// **Why the clock is a separate entry point.** The round speed in RNS is
    /// bytes/second (`req_transferred/rtt`), so time here is a genuine input of the
    /// operation, not the environment. The sans-io core has no clock of its own, and it
    /// may not take it from `tick` (the driver period is 1 s): a window round on a fast link
    /// is shorter than a tick, and such a measurement would round the speed to noise.
    /// So it is not an implicit clock in the state, but an explicit argument —
    /// and the old pair of methods stays exactly with the previous behavior.
    pub fn on_part_at(&mut self, part_data: &[u8], now: f64) -> PartOutcome {
        self.part_inner(part_data, Some(now))
    }

    fn part_inner(&mut self, part_data: &[u8], now: Option<f64>) -> PartOutcome {
        if self.failed {
            // Failed receiver takes no parts ⇒ for demux this is "not mine"
            // (otherwise an outcome-based owner would wrongly point to it).
            return PartOutcome::NoMatch;
        }
        let part_hash = map_hash(part_data, &self.random_hash);

        let ci = self.consecutive_completed_height.max(0) as usize;
        let scan_end = (ci + self.window).min(self.hashmap.len());
        let mut idx = ci;
        // C6: count the outcome ONLY if this part actually matched in this
        // call. The demultiplexer (min-node) tries the part on each
        // receiver: a foreign one has no match ⇒ `matched=false` ⇒ a genuine
        // no-op (InFlight). Otherwise the tail below would recount the window by the
        // current `outstanding_parts==0` (e.g. `waiting_for_hmu`) and silently
        // inflate the flow control `window`/`window_min` without `progress` growing.
        //
        // `RES-PART-FANOUT-ONE-PACKET-FILLS-WINDOW`: the loop exits on the FIRST
        // match. Without the exit one packet landed in ALL window slots whose
        // `map_hash` matched — and a map with repeated hashes comes from the
        // peer: backlog measurement 2533 slots on 634 packets, amplification 4.0×
        // (control without duplicates — 1.00×). The deviation from python-rns
        // (`Resource.py:865-890` has no exit) is deliberate and safe: the sender guarantees
        // the uniqueness of `map_hash` within the band
        // `COLLISION_GUARD_SIZE` = 224, and the receiver window is at most
        // `WINDOW_MAX` = 75 ⇒ two legitimate matches cannot occur in one window.
        let mut matched = false;
        while idx < scan_end {
            if self.hashmap[idx] == Some(part_hash) && self.parts[idx].is_none() {
                matched = true;
                self.parts[idx] = Some(part_data.to_vec());
                self.rtt_rxd_bytes += part_data.len(); // :871
                self.received_count += 1;
                self.progress_marker += 1;
                if now.is_some() {
                    self.last_activity = now; // :832
                }
                self.outstanding_parts -= 1;
                if idx as i64 == self.consecutive_completed_height + 1 {
                    self.consecutive_completed_height = idx as i64;
                }
                let mut cp = (self.consecutive_completed_height + 1) as usize;
                while cp < self.parts.len() && self.parts[cp].is_some() {
                    self.consecutive_completed_height = cp as i64;
                    cp += 1;
                }
                break;
            }
            idx += 1;
        }

        if !matched {
            self.note_second_copy(&part_hash);
            return PartOutcome::NoMatch;
        }

        if self.received_count == self.total_parts {
            PartOutcome::ReadyToAssemble
        } else if self.outstanding_parts == 0 {
            // TASK-738 regression, a deviation from RNS: a whole round at a
            // ceiling a loss lowered raises the ceiling a step, up to the
            // tier's (`regrow_ceiling`). In RNS only the fast tier raises it, and a round of
            // `window_min` parts is not fast on a round trip above
            // `window_min × part / RATE_FAST` (about 140 ms for two parts),
            // so a ceiling the losses floored before the tier fired stayed
            // there for the rest of the transfer.
            if self.window == self.window_max && self.window_max < self.regrow_ceiling {
                self.window_max += 1;
            }
            // window adapt (`:900-904`). TASK-793, a deviation from RNS:
            // until the first loss a whole round doubles the window, up to
            // the ceiling and so the path's queue, as a TCP slow start
            // does; from it on, +1 a round as in RNS. Without it a wire
            // spent most of a segment climbing (`plans/transfer-speed-2026-12.md` §3).
            if self.window < self.window_max {
                self.window = if self.doubling {
                    (self.window * 2).min(self.window_max)
                } else {
                    self.window + 1
                };
                if (self.window - self.window_min) > (WINDOW_FLEXIBILITY - 1) {
                    self.window_min += 1;
                }
            }
            self.rate_adapt_window_max(now); // :905-924
            PartOutcome::NeedRequest
        } else if self.round.last() == Some(&idx)
            && !self.waiting_for_hmu
            && self.round_holes_lost()
        {
            // TASK-437: the round's last part is in and a part before it,
            // passed by later ones, is not: lost, not late (the sender sends
            // a round in index order). Waiting for the part timeout here is
            // what kept a pull on a lossy BLE link idle most of its time; the
            // hole is asked again now, and the window pays for the loss as on
            // the timeout path. Deliberate deviation from RNS, which waits
            // for the timeout.
            self.round.clear();
            self.shrink_window_on_loss();
            PartOutcome::NeedRequest
        } else {
            PartOutcome::InFlight
        }
    }

    /// TASK-440: a part that matched no empty slot may be the second copy of
    /// a part asked again; if so, that re-ask was premature.
    fn note_second_copy(&mut self, part_hash: &[u8; MAPHASH_LEN]) {
        let Some(&(at, on_timeout)) = self.reasked.get(part_hash) else {
            return;
        };
        if self.parts[at].is_none() {
            return;
        }
        self.reasked.remove(part_hash);
        if on_timeout {
            self.premature.0 += 1;
        } else {
            self.premature.1 += 1;
        }
    }

    /// TASK-437: every hole of the round has at least
    /// [`EARLY_REQUEST_PASSED_PARTS`] of the round's parts in after it. One
    /// part ahead of a hole is not proof of loss: a short last part can
    /// overtake the full ones before it on a wire that times a packet by its
    /// size (`first_message_once_sim`, lossless, re-asked a whole round).
    fn round_holes_lost(&self) -> bool {
        let Some(&highest_hole) = self.round.iter().rev().find(|&&i| self.parts[i].is_none())
        else {
            return false;
        };
        let passed = self
            .round
            .iter()
            .filter(|&&i| i > highest_hole && self.parts[i].is_some())
            .count();
        passed >= EARLY_REQUEST_PASSED_PARTS
    }

    /// Closing of the window round and tiering of the window CEILING
    /// (`Resource.py:905-924`). Called exactly where RNS calls it — right after the
    /// step `window += 1`, when `outstanding_parts` reached zero.
    ///
    /// `PKT-F3`. Before this, `window_max` was set in [`Self::accept`] to
    /// [`WINDOW_MAX_SLOW`] and NEVER changed — neither up nor down — because of which
    /// [`WINDOW_MAX_FAST`], [`WINDOW_MAX_VERY_SLOW`],
    /// [`FAST_RATE_THRESHOLD`], [`VERY_SLOW_RATE_THRESHOLD`], [`RATE_FAST`] and
    /// [`RATE_VERY_SLOW`] sat unused in `consts.rs`.
    ///
    /// Both RNS branches are kept verbatim, including the condition `fast_rate_rounds
    /// == 0` for the slow one: a link that has once shown a fast speed is no longer tiered
    /// down. That is the safeguard — the window goes down only on a link that WAS slow
    /// all the time.
    fn rate_adapt_window_max(&mut self, now: Option<f64>) {
        // `:905 `if self.req_sent != 0` — no clock ⇒ the round is not priced.
        let (Some(now), Some(req_sent)) = (now, self.req_sent) else {
            return;
        };
        let elapsed = now - req_sent;
        if elapsed <= 0.0 {
            return; // :909 `if rtt != 0` (a negative time is not a time).
        }
        let transferred = self.rtt_rxd_bytes - self.rtt_rxd_bytes_at_part_req;
        let rate = transferred as f64 / elapsed; // :910
        self.rtt_rxd_bytes_at_part_req = self.rtt_rxd_bytes; // :912
        if rate > 0.0 {
            self.req_data_rtt_rate = Some(rate);
        }

        if rate > RATE_FAST && self.fast_rate_rounds < FAST_RATE_THRESHOLD {
            self.fast_rate_rounds += 1; // :915
            if self.fast_rate_rounds == FAST_RATE_THRESHOLD {
                // TASK-791: the fast tier stops at the path's queue.
                self.window_max = WINDOW_MAX_FAST.min(self.window_cap); // :918
                self.regrow_ceiling = self.window_max;
            }
        }
        if self.fast_rate_rounds == 0
            && rate < RATE_VERY_SLOW
            && self.very_slow_rate_rounds < VERY_SLOW_RATE_THRESHOLD
        {
            self.very_slow_rate_rounds += 1; // :921
            if self.very_slow_rate_rounds == VERY_SLOW_RATE_THRESHOLD {
                self.window_max = WINDOW_MAX_VERY_SLOW.min(self.window_cap); // :924
                                                                             // clamp: window may exceed the new ceiling
                                                                             // else lowering is a dead write.
                self.window = self.window.min(self.window_max);
                self.window_min = self.window_min.min(self.window_max);
                self.regrow_ceiling = 0;
            }
        }
    }

    /// Compression of the window on loss (`Resource.py:613-620`), the watchdog branch
    /// `retries_left > 0`.
    ///
    /// `PKT-F17` G5. The window could only grow: `on_part` raised it on a closed round,
    /// but the retry path touched neither `window` nor `window_max`.
    /// While the ceiling was pinned to 10 the cost was bounded; after
    /// `PKT-F3`, where the ceiling reaches 75, the absence of this branch would mean
    /// that a link which started losing packets keeps requesting 75
    /// parts per round — that is, raising the ceiling would be removing the safeguard
    /// rather than adapting.
    ///
    /// The double step of the ceiling in RNS is not a typo: the first returns the ceiling to the
    /// window, the second additionally tightens the "slack" if it is wider than
    /// [`WINDOW_FLEXIBILITY`]. So the ceiling catches up with the fallen window within a reasonable
    /// number of losses, not in 65.
    fn shrink_window_on_loss(&mut self) {
        self.doubling = false;
        if self.window <= self.window_min {
            return;
        }
        self.window -= 1;
        if self.window_max > self.window_min {
            self.window_max -= 1;
            if self.window_max.saturating_sub(self.window) > (WINDOW_FLEXIBILITY - 1) {
                self.window_max -= 1;
            }
        }
    }

    /// The current window and its ceiling — for measurement and driver telemetry.
    /// A number, not a fraction: rounds add up, a fraction does not.
    pub fn window(&self) -> (usize, usize) {
        (self.window, self.window_max)
    }

    /// `(fast_rate_rounds, very_slow_rate_rounds)` — how many window rounds were
    /// **priced** by each tier.
    ///
    /// `RES-TICK-UNPRICED-ROUND`: [`Self::window`] answers "where the ceiling is now",
    /// but on a lossy link the ceiling is also moved by
    /// [`Self::shrink_window_on_loss`], and from its value alone one cannot tell
    /// whether a round was paid or skipped. The discriminator is these two counters: only
    /// [`Self::rate_adapt_window_max`] moves them and nothing else. Without them a
    /// measurement of "the round is now priced" would read a shadow.
    ///
    /// Both saturate at their threshold ([`FAST_RATE_THRESHOLD`],
    /// [`VERY_SLOW_RATE_THRESHOLD`]) — verbatim as in RNS (`:914`, `:920`).
    pub fn rate_rounds(&self) -> (usize, usize) {
        (self.fast_rate_rounds, self.very_slow_rate_rounds)
    }

    /// `assemble` (`:672-723`) + `prove` (`:752-757`). `decrypt` —
    /// the link-decrypt seam (sans-io: XChaCha20 keystream in the driver; `None` ⇒ decryption
    /// error ⇒ CORRUPT, like a Python exception).
    pub fn assemble<F>(&mut self, decrypt: F) -> Result<AssembleOutcome, ReceiverError>
    where
        F: FnOnce(&[u8]) -> Option<Vec<u8>>,
    {
        if self.received_count != self.total_parts {
            return Err(ReceiverError::NotComplete);
        }
        // stream = b"".join(self.parts)
        // with_capacity: without it, assembling a 1 MiB resource gave ~20 reallocations
        // with a copy of everything accumulated on each.
        let mut stream = Vec::with_capacity(self.parts.iter().flatten().map(Vec::len).sum());
        for p in &self.parts {
            match p {
                Some(b) => stream.extend_from_slice(b),
                None => return Err(ReceiverError::NotComplete),
            }
        }

        let decrypted = if self.encrypted {
            match decrypt(&stream) {
                Some(d) => d,
                None => {
                    self.failed = true;
                    return Ok(AssembleOutcome::Corrupt);
                }
            }
        } else {
            stream
        };

        // strip random hash prefix (`:682`: data = data[RANDOM_HASH_SIZE:])
        if decrypted.len() < RANDOM_HASH_SIZE {
            return Ok(AssembleOutcome::Corrupt);
        }
        let body = &decrypted[RANDOM_HASH_SIZE..];

        let self_data = if !self.compressed {
            body.to_vec()
        } else {
            // `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: the ceiling from the
            // DECLARED size of this resource, not from the sender constant
            // `AUTO_COMPRESS_MAX_SIZE` (that one is 64× wider than the sender's own
            // invariant and does not look at `adv.d`
            // at all).
            match decompress_bombguarded(body, decompress_ceiling(self.declared_data_size)) {
                Ok(d) => d,
                Err(ReceiverError::DecompressionBomb) => {
                    self.failed = true;
                    return Ok(AssembleOutcome::Corrupt);
                }
                Err(e) => return Err(e),
            }
        };

        // calculated_hash = full_hash(self.data + self.random_hash)
        let calculated = resource_hash(&self_data, &self.random_hash);
        if calculated.as_slice() != self.hash.as_slice() {
            return Ok(AssembleOutcome::Corrupt);
        }

        // prove: proof = full_hash(self.data + self.hash).
        // Computed BEFORE the metadata parse, so that `self_data` can be handed over
        // by the move below: otherwise the else branch cloned the whole payload.
        // The three early `return Corrupt` inside the proof parse do not use it —
        // the cost of an error: one extra SHA-256 on a rare corrupt path.
        let proof = expected_proof(&self_data, &self.hash);

        // metadata extract (`:696-706`): only seg 1 ∧ has_metadata.
        let (metadata, data) = if self.has_metadata && self.segment_index == 1 {
            if self_data.len() < 3 {
                return Ok(AssembleOutcome::Corrupt);
            }
            let msize = (self_data[0] as usize) << 16
                | (self_data[1] as usize) << 8
                | (self_data[2] as usize);
            if 3 + msize > self_data.len() {
                return Ok(AssembleOutcome::Corrupt);
            }
            (
                Some(self_data[3..3 + msize].to_vec()),
                self_data[3 + msize..].to_vec(),
            )
        } else {
            (None, self_data)
        };

        let proof_payload = pack_resource_proof(&self.hash, &proof);

        Ok(AssembleOutcome::Complete(Assembled {
            data,
            metadata,
            proof_payload,
        }))
    }

    /// Received `RESOURCE_RCL`/error → mark failed (`cancel`).
    pub fn cancel(&mut self) {
        self.failed = true;
        self.reasked = HashMap::new();
    }

    /// `PKT-F1`: turn the assembled receiver into a [`ProofEcho`] (TIME_WAIT).
    ///
    /// Consumes the receiver — the driver deletes it right after
    /// [`Self::assemble`] anyway, and consumption makes impossible the state "alive and
    /// echo at the same time" (a double reply to one part).
    ///
    /// `None` — there was no assembly (a resource without parts or an unknown
    /// `map_hash` of the last one): there is nothing to knock with, and the trace is useless.
    pub fn into_proof_echo(self, proof_payload: Vec<u8>) -> Option<ProofEcho> {
        let knock_map_hash = (*self.hashmap.last()?)?;
        Some(ProofEcho {
            random_hash: self.random_hash,
            knock_map_hash,
            proof_payload,
            deadline: None,
            answers_left: std::cell::Cell::new(crate::consts::MAX_PROOF_KNOCKS),
        })
    }

    /// Driver retry/timeout loop (faithful bounded port of the watchdog
    /// `Resource.py:835-925`). The driver calls it periodically (node
    /// `watchdog_tick`, 1 s). `now` is the absolute time, s.
    ///
    /// Logic: on the first call we set the deadline `PART_RTX_TIMEOUT`.
    /// On expiry — if there was progress (`progress_marker` grew),
    /// we extend and reset the retry counter. Otherwise, silence from the peer:
    /// retry++, and while `≤ MAX_RETRIES` — re-request the missing
    /// parts of the window ([`Self::take_request_at`]); beyond the limit — `Failed`.
    ///
    /// `RES-TICK-UNPRICED-ROUND`: the re-request is taken WITH THE CLOCK, because
    /// `now` is already here, and in RNS `request_next` is one for both paths — the normal
    /// (`:926`) and the watchdog one (`:626`) — and it always sets
    /// `req_sent` (`:971`). The clockless variant left `req_sent = None`,
    /// so a round that closed AFTER the timeout was not priced
    /// ([`Self::rate_adapt_window_max`] exits via let-else). On a link
    /// that loses parts, the normal path `on_part → NeedRequest` never fires; only this
    /// re-request closes the round, so tiering was losing not one round among many,
    /// but exactly the rounds that are the only ones on a lossy link.
    ///
    /// **What is deliberately accepted here.** The re-request usually carries
    /// one missing part, and it is measured with the full RTT, so such a
    /// round reads as SLOW and pushes the ceiling down (two are enough:
    /// [`VERY_SLOW_RATE_THRESHOLD`] = 2). This is not a side effect but a
    /// deliberate choice: a link that again and again goes into part timeout
    /// really does deliver few bytes per second, and clamping its window is the right
    /// reaction, not a punishment. The decision is reversible (`fast_rate_rounds`
    /// raises the ceiling back as soon as the link speeds up) and verbatim
    /// RNS: the reference's `request_next` is one for both paths. The cost
    /// is measured — `tests/window_scaling.rs`,
    /// `a_lossy_slow_link_pays_for_the_fuse_in_rounds`: +11 rounds out of 19 on a
    /// slow link with the loss of every ninth transfer. Since TASK-793 both
    /// arms of that scene fire the fuse on the same round and the cost there
    /// is zero.
    ///
    /// Closes the hang: the loss of a part leaves `outstanding_parts>0`
    /// forever (the normal `on_part` path gives no `NeedRequest`), and
    /// this tick forcibly re-requests the hole.
    pub fn tick(&mut self, now: f64) -> RxTick {
        if self.failed || self.received_count == self.total_parts {
            return RxTick::Idle;
        }
        if self.tick_deadline.is_none() {
            // first tick — set the reference point and progress snapshot.
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            self.tick_marker = self.progress_marker;
            return RxTick::Idle;
        }
        // TASK-437: with the driver's clock the window runs from the last
        // activity, as `Resource.py:604` has it (`last_activity + …`), and
        // not from the tick that saw progress: that re-set the deadline on
        // the tick grid, and a hole after the round's last part was asked
        // again up to a whole timeout late. Progress resets the retries
        // here, as on the deadline below.
        if let Some(at) = self.last_activity {
            if self.progress_marker > self.tick_marker {
                self.tick_marker = self.progress_marker;
                self.tick_retries = 0;
            }
            self.tick_deadline = Some(at + self.part_wait() + retry_extra_wait(self.tick_retries));
        }
        let Some(deadline) = self.tick_deadline else {
            return RxTick::Idle;
        };
        if now < deadline {
            return RxTick::Idle;
        }
        if self.progress_marker > self.tick_marker {
            // progress since the last deadline — the transfer is alive.
            self.tick_marker = self.progress_marker;
            self.tick_retries = 0;
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            return RxTick::Idle;
        }
        // silence in the part-timeout window.
        self.tick_retries += 1;
        if self.tick_retries > MAX_RETRIES {
            self.failed = true;
            self.reasked = HashMap::new();
            return RxTick::Failed;
        }
        // `RES-RETRY-NO-BACKOFF`: the window of each next unanswered attempt
        // is longer than the previous one by `PER_RETRY_DELAY` (`Resource.py:596-597`,
        // `:604`). Before the fix the windows were constant, and a dropped link got
        // `MAX_RETRIES` re-requests at an even pace.
        self.tick_deadline =
            Some(now + self.part_rtx_timeout + retry_extra_wait(self.tick_retries));
        self.tick_marker = self.progress_marker;
        if self.last_activity.is_some() {
            // The attempt itself restarts the window, as the deadline above
            // does; a request that cannot be taken must not leave a stale
            // reference behind for the next tick.
            self.last_activity = Some(now);
        }
        self.shrink_window_on_loss(); // :613-620
                                      // a lost HMU may exhaust the map: clear the flag,
                                      // so the re-request asks for the continuation again.
        self.waiting_for_hmu = false;
        // `:626` — the same `request_next` as on the normal path, so with a
        // clock: a round that closes with this re-request must be priced
        // (`RES-TICK-UNPRICED-ROUND`).
        self.asking_on_timeout = true;
        let req = self.take_request_at(now);
        self.asking_on_timeout = false;
        match req {
            Some(req) => RxTick::Request(req),
            None => RxTick::Idle,
        }
    }

    /// Receive progress `[0.0,1.0]` (`get_segment_progress` `:1183-1192`).
    pub fn progress(&self) -> f64 {
        if self.total_parts == 0 {
            return 1.0;
        }
        (self.received_count as f64 / self.total_parts as f64).min(1.0)
    }

    /// `(received, total)` parts — raw numbers, not a fraction.
    ///
    /// [`Self::progress`] answers the UI question ("how much to draw"), and this
    /// method answers the measurement question: how many parts an abandoned transfer has.
    /// transfer. A fraction does not suit there: fractions of different transfers cannot be summed,
    /// but parts can.
    pub fn parts(&self) -> (usize, usize) {
        (self.received_count, self.total_parts)
    }

    /// How many times the transfer moved on: a new part or a new hashmap
    /// entry. A copy of either moves nothing; the tick's retry fuse reads it.
    pub fn progress_marker(&self) -> u64 {
        self.progress_marker
    }

    /// TASK-440: premature re-requests, `(after a part timeout, after
    /// progress)` — a part this receiver asked for again that then arrived
    /// twice, so one of its serves was wasted air. "After progress" is the
    /// early re-request of TASK-437 or a hashmap continuation.
    ///
    /// Counted on the second copy, at most once per part, by the cause of
    /// its latest re-ask. The mark outlives the part's slot passing under
    /// `consecutive_completed_height` on purpose: the late original is
    /// usually the hole that held it, so the re-served copy lands below it,
    /// and dropping the mark there would blind the count. A second copy that
    /// arrives after assembly goes to the TIME_WAIT trace and is not seen
    /// here: the count can fall short, never over.
    pub fn premature_rerequests(&self) -> (u64, u64) {
        self.premature
    }

    /// TASK-440: measurement arm only — `false` keeps the RTT-derived part
    /// timeout after a round has been priced.
    pub fn set_part_deadline_from_eifr(&mut self, on: bool) {
        self.part_deadline_from_eifr = on;
    }

    /// TASK-440: how long after the last activity the outstanding parts
    /// may still come — `Resource.py:599-604` without its `extra_wait`
    /// (the caller adds [`retry_extra_wait`], `:596-597`).
    ///
    /// `eifr` is the bit rate of the last priced round (`update_eifr`,
    /// `:549-550`). Until a round of this Resource is priced the wait is the
    /// RTT-derived [`Self::set_part_rtx_timeout`]: RNS would fall back to the
    /// previous Resource's rate or the Link's establishment rate (`:551-555`),
    /// and its unpriced branch (`:606`) mixes bytes with bits; neither is
    /// ported, and the old rule costs at most the first round of a segment.
    ///
    /// No floor but `RETRY_GRACE_TIME`, as in RNS: the 1 s floor of the old
    /// rule was what kept a round whose last part was lost waiting far longer
    /// than the part takes. Capped at [`MAX_PART_RTX_TIMEOUT`], so a crawl
    /// cannot stretch the retry cycle past the Link's horizon.
    fn part_wait(&self) -> f64 {
        let Some(rate) = self
            .req_data_rtt_rate
            .filter(|_| self.part_deadline_from_eifr)
        else {
            return self.part_rtx_timeout;
        };
        let eifr = rate * 8.0;
        let part_bits = (self.sdu * 8) as f64;
        let outstanding = self.outstanding_parts.max(0) as f64;
        let tof = outstanding * part_bits / eifr; // :601
        let hmu = if self.waiting_for_hmu || self.outstanding_parts == 0 {
            part_bits * HMU_WAIT_FACTOR / eifr // :600
        } else {
            0.0
        };
        (PART_TIMEOUT_FACTOR_AFTER_RTT * tof + hmu + RETRY_GRACE_TIME).min(MAX_PART_RTX_TIMEOUT)
    }
}

/// zstd decompression with a decompression-bomb guard (WIRE-CRYPTO-2 S7;
/// bz2→zstd switched symmetrically with [`crate::compress::auto_compress`]).
/// A streaming decoder plus a `limit` on the output size, the caller's
/// [`decompress_ceiling`] — the bomb guard does NOT rely on trusting the
/// header. The header's window is capped at [`RESOURCE_WINDOW_LOG_MAX`]: zstd
/// reserves it before decoding a byte (TASK-325).
fn decompress_bombguarded(data: &[u8], limit: usize) -> Result<Vec<u8>, ReceiverError> {
    let mut dec = match zstd::stream::read::Decoder::new(data) {
        Ok(d) => d,
        Err(e) => return Err(ReceiverError::Decompress(e.to_string())),
    };
    if let Err(e) = dec.window_log_max(RESOURCE_WINDOW_LOG_MAX) {
        return Err(ReceiverError::Decompress(e.to_string()));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > limit {
                    return Err(ReceiverError::DecompressionBomb);
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => return Err(ReceiverError::Decompress(e.to_string())),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
