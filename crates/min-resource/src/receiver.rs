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
    clamp_part_rtx_timeout, decompress_ceiling, FAST_RATE_THRESHOLD, MAX_PARTS, MAX_RETRIES,
    MAX_TRANSFER_SIZE, PART_RTX_TIMEOUT, PROOF_ECHO_TIME_WAIT, RATE_FAST, RATE_VERY_SLOW,
    VERY_SLOW_RATE_THRESHOLD, WINDOW, WINDOW_FLEXIBILITY, WINDOW_MAX_FAST, WINDOW_MAX_VERY_SLOW,
    WINDOW_MIN,
};
use crate::hash::{expected_proof, map_hash, resource_hash};
use min_packet::resource::{
    pack_resource_proof, ResourceAdvertisement, HASHMAP_IS_EXHAUSTED, HASHMAP_IS_NOT_EXHAUSTED,
};
use min_packet::{HASHMAP_MAX_LEN, MAPHASH_LEN, RANDOM_HASH_SIZE};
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
    /// The window is exhausted (`outstanding_parts==0`) — the driver must
    /// call [`ResourceReceiver::take_request`] and send a REQ.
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
}

impl ResourceReceiver {
    /// `Resource.accept` (`:166-243`): initialization from the advertisement
    /// plus the initial `hashmap_update(0, adv.m)`. `sdu` = `link.mdu`
    /// ([`crate::consts::SDU`] for Min↔Min; the value is not duplicated — it is derived from
    /// `min_packet::mtu::LINK_MDU`, and a copy in a comment would not be recalculated: this one
    /// has already drifted, promising RNS's 431
    /// while the actual is 414).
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
            window_min: WINDOW_MIN,
            waiting_for_hmu: false,
            failed: false,
            tick_deadline: None,
            tick_retries: 0,
            tick_marker: 0,
            progress_marker: 0,
            part_rtx_timeout: PART_RTX_TIMEOUT,
            req_sent: None,
            rtt_rxd_bytes: 0,
            rtt_rxd_bytes_at_part_req: 0,
            fast_rate_rounds: 0,
            very_slow_rate_rounds: 0,
        };
        // accept → resource.hashmap_update(0, resource.hashmap_raw)
        r.absorb_hashmap(0, &adv.m);
        Ok(r)
    }

    /// `RES-INCOMING-UNCAPPED`: the declared size of this Resource (`adv.t`).
    pub fn declared_size(&self) -> usize {
        self.declared_size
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

    /// `RES-WARM-WINDOW`: start not from the cold [`WINDOW`], but from the window
    /// with which the previous Resource of the same Link ended
    /// (`Resource.py:216-219` ← `Link.last_resource_window`).
    ///
    /// Without this, every resource again pays the "+1 per round" ramp from 4, and a
    /// multi-part first-contact transfer is limited by the number of REQ rounds rather
    /// than by the window ceiling. The state lives on the Link, so the driver supplies
    /// it — the core does not know its Link.
    ///
    /// Clamped to `[window_min, window_max]`: a carried-over window has no right
    /// to end up above the ceiling the receiver was just created with —
    /// otherwise a "warm start" would silently cancel the downward tiering.
    pub fn set_start_window(&mut self, window: usize) {
        self.window = window.clamp(self.window_min, self.window_max);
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
        self.rtt_rxd_bytes_at_part_req = self.rtt_rxd_bytes;
        self.outstanding_parts = 0;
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
            return PartOutcome::NoMatch;
        }

        if self.received_count == self.total_parts {
            PartOutcome::ReadyToAssemble
        } else if self.outstanding_parts == 0 {
            // window adapt (`:900-904`)
            if self.window < self.window_max {
                self.window += 1;
                if (self.window - self.window_min) > (WINDOW_FLEXIBILITY - 1) {
                    self.window_min += 1;
                }
            }
            self.rate_adapt_window_max(now); // :905-924
            PartOutcome::NeedRequest
        } else {
            PartOutcome::InFlight
        }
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

        if rate > RATE_FAST && self.fast_rate_rounds < FAST_RATE_THRESHOLD {
            self.fast_rate_rounds += 1; // :915
            if self.fast_rate_rounds == FAST_RATE_THRESHOLD {
                self.window_max = WINDOW_MAX_FAST; // :918
            }
        }
        if self.fast_rate_rounds == 0
            && rate < RATE_VERY_SLOW
            && self.very_slow_rate_rounds < VERY_SLOW_RATE_THRESHOLD
        {
            self.very_slow_rate_rounds += 1; // :921
            if self.very_slow_rate_rounds == VERY_SLOW_RATE_THRESHOLD {
                self.window_max = WINDOW_MAX_VERY_SLOW; // :924
                                                        // clamp: window may exceed the new ceiling
                                                        // else lowering is a dead write.
                self.window = self.window.min(self.window_max);
                self.window_min = self.window_min.min(self.window_max);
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
    /// slow link with the loss of every ninth transfer.
    ///
    /// Closes the hang: the loss of a part leaves `outstanding_parts>0`
    /// forever (the normal `on_part` path gives no `NeedRequest`), and
    /// this tick forcibly re-requests the hole.
    pub fn tick(&mut self, now: f64) -> RxTick {
        if self.failed || self.received_count == self.total_parts {
            return RxTick::Idle;
        }
        let Some(deadline) = self.tick_deadline else {
            // first tick — set the reference point and progress snapshot.
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            self.tick_marker = self.progress_marker;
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
            return RxTick::Failed;
        }
        // `RES-RETRY-NO-BACKOFF`: the window of each next unanswered attempt
        // is longer than the previous one by `PER_RETRY_DELAY` (`Resource.py:596-597`,
        // `:604`). Before the fix the windows were constant, and a dropped link got
        // `MAX_RETRIES` re-requests at an even pace.
        self.tick_deadline =
            Some(now + self.part_rtx_timeout + retry_extra_wait(self.tick_retries));
        self.tick_marker = self.progress_marker;
        self.shrink_window_on_loss(); // :613-620
                                      // a lost HMU may exhaust the map: clear the flag,
                                      // so the re-request asks for the continuation again.
        self.waiting_for_hmu = false;
        // `:626` — the same `request_next` as on the normal path, so with a
        // clock: a round that closes with this re-request must be priced
        // (`RES-TICK-UNPRICED-ROUND`).
        match self.take_request_at(now) {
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
}

/// zstd decompression with a decompression-bomb guard (WIRE-CRYPTO-2 S7;
/// bz2→zstd switched symmetrically with [`crate::compress::auto_compress`]).
/// A streaming decoder plus a limit of `AUTO_COMPRESS_MAX_SIZE` (64 MiB) on the
/// output size — the bomb guard does NOT rely on trusting the header.
fn decompress_bombguarded(data: &[u8], limit: usize) -> Result<Vec<u8>, ReceiverError> {
    let mut dec = match zstd::stream::read::Decoder::new(data) {
        Ok(d) => d,
        Err(e) => return Err(ReceiverError::Decompress(e.to_string())),
    };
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
mod tests {
    use super::*;
    use crate::consts::AUTO_COMPRESS_MAX_SIZE;
    use min_packet::resource::compose_adv_flags;

    /// Build adv + parts for plaintext (identity "encryption"),
    /// without compression. A small `sdu` → several parts.
    fn make_plain(payload: &[u8], sdu: usize) -> (ResourceAdvertisement, Vec<Vec<u8>>) {
        let random_hash = vec![0x01, 0x02, 0x03, 0x04];
        // sender: data = random_hash[:4] + payload (no compress, no enc)
        let mut stream = random_hash.clone();
        stream.extend_from_slice(payload);
        // resource.hash = full_hash(payload + random_hash)  (data before the
        // random prefix/encryption = the original payload; see R3).
        let rhash = resource_hash(payload, &random_hash);
        let total_parts = stream.len().div_ceil(sdu);
        let mut parts = Vec::new();
        let mut hashmap = Vec::new();
        for i in 0..total_parts {
            let chunk = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
            hashmap.extend_from_slice(&map_hash(&chunk, &random_hash));
            parts.push(chunk);
        }
        let adv = ResourceAdvertisement {
            t: stream.len() as u64,
            d: payload.len() as u64,
            n: total_parts as u64,
            h: rhash.to_vec(),
            r: random_hash,
            o: rhash.to_vec(),
            i: 1,
            l: 1,
            q: None,
            f: compose_adv_flags(false, false, false, false, false, false),
            m: hashmap,
        };
        (adv, parts)
    }

    #[test]
    fn receiver_full_path_no_enc_no_compress() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();

        // the hashmap fits in one adv (n < HASHMAP_MAX_LEN) — REQ is ready.
        let req = rx.take_request().expect("first request");
        assert_eq!(req[0], HASHMAP_IS_NOT_EXHAUSTED);

        // Feed the parts (in order) until ReadyToAssemble.
        let mut outcome = PartOutcome::InFlight;
        for p in &parts {
            outcome = rx.on_part(p);
        }
        assert_eq!(outcome, PartOutcome::ReadyToAssemble);
        assert_eq!(rx.progress(), 1.0);

        match rx.assemble(|s| Some(s.to_vec())).unwrap() {
            AssembleOutcome::Complete(a) => {
                assert_eq!(a.data, payload, "round-trip payload");
                assert_eq!(a.metadata, None);
                assert_eq!(a.proof_payload.len(), 64);
                assert_eq!(&a.proof_payload[..32], adv.h.as_slice());
            }
            AssembleOutcome::Corrupt => panic!("должно собраться"),
        }
    }

    #[test]
    fn receiver_corrupt_on_wrong_hash() {
        let payload = b"corrupt me".to_vec();
        let sdu = 64;
        let (mut adv, parts) = make_plain(&payload, sdu);
        adv.h = vec![0xFF; 32]; //         adv.h = vec![0xFF; 32]; // a forged hash
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        assert_eq!(
            rx.assemble(|s| Some(s.to_vec())).unwrap(),
            AssembleOutcome::Corrupt
        );
    }

    #[test]
    fn receiver_compressed_path_roundtrip() {
        let payload: Vec<u8> = (0..3000u32).map(|x| (x % 17) as u8).collect();
        let random_hash = vec![0x09, 0x08, 0x07, 0x06];
        // sender: stream = random_hash[:4] + zstd(payload) (S7 cutover)
        let compressed = zstd::encode_all(&payload[..], 19).unwrap();
        let mut stream = random_hash.clone();
        stream.extend_from_slice(&compressed);
        let rhash = resource_hash(&payload, &random_hash);

        let sdu = 200;
        let total = stream.len().div_ceil(sdu);
        let mut parts = Vec::new();
        let mut hm = Vec::new();
        for i in 0..total {
            let ch = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
            hm.extend_from_slice(&map_hash(&ch, &random_hash));
            parts.push(ch);
        }
        let adv = ResourceAdvertisement {
            t: stream.len() as u64,
            d: payload.len() as u64,
            n: total as u64,
            h: rhash.to_vec(),
            r: random_hash,
            o: rhash.to_vec(),
            i: 1,
            l: 1,
            q: None,
            f: compose_adv_flags(false, true, false, false, false, false), // compressed
            m: hm,
        };
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        match rx.assemble(|s| Some(s.to_vec())).unwrap() {
            AssembleOutcome::Complete(a) => assert_eq!(a.data, payload),
            AssembleOutcome::Corrupt => panic!("compressed round-trip должен собраться"),
        }
    }

    /// S7: sender-side `auto_compress` and receiver-side `decompress_bombguarded`
    /// are symmetric (one zstd algorithm) — the sender compressed, the receiver restored.
    #[test]
    fn sender_compress_then_receiver_decompress_symmetric() {
        let payload: Vec<u8> = (0..5000u32).map(|x| (x % 13) as u8).collect();
        let (stream, compressed) = crate::compress::auto_compress(&payload);
        assert!(compressed, "повторяющийся payload zstd сожмёт");
        let restored = decompress_bombguarded(&stream, AUTO_COMPRESS_MAX_SIZE).unwrap();
        assert_eq!(restored, payload, "round-trip auto_compress→decompress");
    }

    /// Build a scene "compressed resource with a LYING `adv.d`": the stream honestly
    /// decompresses into `plain`, but `declared_d` is declared.
    fn make_compressed_with_declared_d(
        plain: &[u8],
        declared_d: u64,
        sdu: usize,
    ) -> (ResourceAdvertisement, Vec<Vec<u8>>) {
        let random_hash = vec![0x11, 0x22, 0x33, 0x44];
        let compressed = zstd::encode_all(plain, 19).unwrap();
        let mut stream = random_hash.clone();
        stream.extend_from_slice(&compressed);
        let rhash = resource_hash(plain, &random_hash);
        let total = stream.len().div_ceil(sdu);
        let mut parts = Vec::new();
        let mut hm = Vec::new();
        for i in 0..total {
            let ch = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
            hm.extend_from_slice(&map_hash(&ch, &random_hash));
            parts.push(ch);
        }
        let adv = ResourceAdvertisement {
            t: stream.len() as u64,
            d: declared_d,
            n: total as u64,
            h: rhash.to_vec(),
            r: random_hash,
            o: rhash.to_vec(),
            i: 1,
            l: 1,
            q: None,
            f: compose_adv_flags(false, true, false, false, false, false), // compressed
            m: hm,
        };
        (adv, parts)
    }

    /// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: the decompression ceiling
    /// is computed from the DECLARED size, not from a sender-side constant.
    ///
    /// The scene must tell the two ceilings apart, otherwise the test guards nothing:
    /// the control arm runs the same stream at the old
    /// [`AUTO_COMPRESS_MAX_SIZE`] and requires that it unfolds IN FULL.
    #[test]
    fn the_declared_size_bounds_the_decompression_ceiling() {
        // A value from the backlog measurement: declared 8 213 B.
        const DECLARED: usize = 8_213;
        const BOMB_PLAIN: usize = 4 * 1024 * 1024;
        let bomb = zstd::encode_all(&vec![0u8; BOMB_PLAIN][..], 19).unwrap();
        assert!(
            bomb.len() <= DECLARED,
            "бомба обязана влезать в объявленные {DECLARED} Б, иначе сцена другая"
        );

        // With the fix: ceiling = min(d, MAX_EFFICIENT_SIZE) + slack ⇒ the guard fires.
        assert_eq!(
            decompress_bombguarded(&bomb, decompress_ceiling(DECLARED)),
            Err(ReceiverError::DecompressionBomb),
            "потолок от объявленного размера обязан отвергнуть бомбу"
        );

        // Control arm — the old ceiling (a sender-side constant).
        let unguarded = decompress_bombguarded(&bomb, AUTO_COMPRESS_MAX_SIZE)
            .expect("прежний потолок пропускал");
        assert_eq!(unguarded.len(), BOMB_PLAIN);
        assert!(
            unguarded.len() / DECLARED > 500,
            "усиление прежнего потолка: {} из объявленных {DECLARED}",
            unguarded.len()
        );

        // The second arm of the ceiling: `d` is also from the adversary, and without a clamp
        // "the ceiling from the declared size" would again be unbounded.
        assert_eq!(
            decompress_ceiling(usize::MAX),
            crate::consts::MAX_EFFICIENT_SIZE + crate::consts::DECOMPRESS_CEILING_SLACK
        );
    }

    /// The same ceiling, but via the production path `accept → on_part → assemble`:
    /// proves it is ENABLED in the assembly, not merely declared in `consts`.
    #[test]
    fn a_bomb_declared_small_is_refused_by_assemble() {
        const DECLARED: u64 = 8_213;
        let plain = vec![0u8; 4 * 1024 * 1024];
        let sdu = 200;

        let (adv, parts) = make_compressed_with_declared_d(&plain, DECLARED, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        let mut fed = 0usize;
        for p in &parts {
            rx.on_part(p);
            fed += 1;
        }
        assert_eq!(
            fed,
            parts.len(),
            "справка об исполнении: скормлены все part'ы"
        );
        assert_eq!(rx.progress(), 1.0, "приём обязан дойти до сборки");
        assert_eq!(
            rx.assemble(|s| Some(s.to_vec())).unwrap(),
            AssembleOutcome::Corrupt,
            "лживое объявление обязано умереть на страже бомбы"
        );

        // Control arm: a compressed resource with an HONEST `d` is assembled.
        // Without it, "Corrupt" would be right at any ceiling. The size here is
        // deliberately different: an honest sender never produces 4 MiB in one
        // segment (`SenderError::NeedsSegmentation`), so the control arm must
        // stay under `MAX_EFFICIENT_SIZE`.
        let plain = vec![0u8; 512 * 1024];
        let (adv_ok, parts_ok) = make_compressed_with_declared_d(&plain, plain.len() as u64, sdu);
        let mut rx_ok = ResourceReceiver::accept(&adv_ok, sdu).unwrap();
        for p in &parts_ok {
            rx_ok.on_part(p);
        }
        match rx_ok.assemble(|s| Some(s.to_vec())).unwrap() {
            AssembleOutcome::Complete(a) => assert_eq!(a.data.len(), plain.len()),
            AssembleOutcome::Corrupt => panic!("честное объявление обязано собраться"),
        }
    }

    #[test]
    fn receiver_dedup_idempotent_parts() {
        let payload = b"dedupe".to_vec();
        let sdu = 4;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        // Send each part twice — received_count must not overflow.
        for p in &parts {
            rx.on_part(p);
            rx.on_part(p);
        }
        assert_eq!(rx.received_count, parts.len());
        match rx.assemble(|s| Some(s.to_vec())).unwrap() {
            AssembleOutcome::Complete(a) => assert_eq!(a.data, payload),
            AssembleOutcome::Corrupt => panic!(),
        }
    }

    /// `RES-EMPTY-HASHMAP-REQ-UNPARSEABLE`: a REQ that the paired decoder
    /// does not parse has no right to go out on the wire.
    ///
    /// An empty map (`m = b""`, `t > 0`) is reachable only from a hostile
    /// peer, but the outcome was a silently broken wire: the EXHAUSTED flag obliges
    /// `unpack_resource_req` to read `last_map_hash`, which is not in the packet,
    /// and the parse slid by 4 bytes.
    #[test]
    fn an_empty_hashmap_never_emits_an_unparseable_request() {
        use min_packet::resource::unpack_resource_req;

        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (mut adv, _parts) = make_plain(&payload, sdu);
        adv.m.clear(); //         adv.m.clear(); // a hostile calling card: no map at all

        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        assert_eq!(rx.hashmap_height, 0, "сцена: карта обязана быть пустой");
        let req = rx.take_request().expect("REQ обязан быть сформирован");
        let decoded = unpack_resource_req(&req).expect("REQ обязан разбираться");
        assert!(
            !decoded.wants_more_hashmap,
            "без якоря флаг EXHAUSTED ставить нечем"
        );
        assert_eq!(decoded.hash, adv.h, "hash обязан лечь на своё место");
        assert!(decoded.requested_hashes.is_empty());

        // ── Control arm: with a NON-empty map the flag is still set
        // together with the anchor, so the HMU mechanism is not disabled too. ──
        let big: Vec<u8> = (0..12_000u32).map(|x| (x % 251) as u8).collect();
        let (mut adv2, parts2) = make_plain(&big, sdu);
        assert!(
            adv2.n as usize > HASHMAP_MAX_LEN,
            "сцена: part'ов {} обязано быть больше одного сегмента карты",
            adv2.n
        );
        adv2.m.truncate(HASHMAP_MAX_LEN * MAPHASH_LEN); // as `pack(0)`
        let mut rx2 = ResourceReceiver::accept(&adv2, sdu).unwrap();
        rx2.take_request();
        let mut fed = 0usize;
        let mut exhausted_req = None;
        for p in parts2.iter().take(HASHMAP_MAX_LEN) {
            fed += 1;
            if rx2.on_part(p) != PartOutcome::NeedRequest {
                continue;
            }
            let Some(bytes) = rx2.take_request() else {
                break;
            };
            let d = unpack_resource_req(&bytes).expect("REQ обязан разбираться");
            if d.wants_more_hashmap {
                exhausted_req = Some(d);
                break;
            }
        }
        assert!(fed > 0, "справка об исполнении: part'ов скормлено {fed}");
        let decoded2 = exhausted_req.expect("приёмник обязан дойти до края карты");
        assert!(
            decoded2.last_map_hash.is_some(),
            "флаг EXHAUSTED обязан ехать с якорем"
        );
        assert_eq!(decoded2.hash, adv2.h, "hash обязан лечь на своё место");
    }

    /// `RES-SEGMENT-OFFSET-UNCHECKED`: `segment` arrives from the wire as a `u64`
    /// with no ceiling, and `i + segment * seg_len` panics in a debug build on
    /// overflow — that is, ONE HMU packet brought down any debug build.
    #[test]
    fn one_hmu_packet_cannot_overflow_the_segment_offset() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, _parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        let before = rx.hashmap_height;

        // Offsets at which `segment * HASHMAP_MAX_LEN` is unrepresentable.
        let mut applied = 0usize;
        for segment in [
            u64::MAX,
            u64::MAX / 2,
            (usize::MAX / HASHMAP_MAX_LEN) as u64 + 1,
        ] {
            rx.on_hashmap_update(segment, &[0xAA; MAPHASH_LEN]);
            applied += 1;
        }
        assert_eq!(applied, 3, "справка об исполнении: путь пройден трижды");
        assert_eq!(
            rx.hashmap_height, before,
            "сегмент вне карты не имеет права её менять"
        );

        // Control arm: a legitimate segment 0 DOES change the map — otherwise the test
        // would also pass if `absorb_hashmap` never did anything.
        let mut rx2 = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx2.hashmap[0] = None;
        rx2.hashmap_height = 0;
        rx2.on_hashmap_update(0, &[0xAA; MAPHASH_LEN]);
        assert_eq!(rx2.hashmap_height, 1, "сегмент 0 обязан примениться");
    }

    /// `RES-PART-FANOUT-ONE-PACKET-FILLS-WINDOW`: one packet lands in ONE
    /// slot, even if the peer's map repeats the same `map_hash`.
    ///
    /// Backlog measurement: 2533 slots on 634 packets = 4.0×; control (a map without
    /// duplicates) — 1.00×. Here is the same pair, only at window scale.
    #[test]
    fn one_packet_fills_one_slot_not_the_whole_window() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (mut adv, parts) = make_plain(&payload, sdu);

        // Hostile map: ALL slots carry the `map_hash` of the first part.
        let dup = map_hash(&parts[0], &adv.r);
        for slot in adv.m.chunks_exact_mut(MAPHASH_LEN) {
            slot.copy_from_slice(&dup);
        }

        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
        let (filled, total) = rx.parts();
        assert_eq!(
            filled, 1,
            "один пакет обязан занять один слот из {total}, занял {filled}"
        );

        // Scene discriminator: the window is LARGER than one slot, else "1" comes out
        // by itself and mean nothing.
        assert!(
            rx.window > 1,
            "сцена обязана иметь окно > 1, иначе фанаут негде наблюдать"
        );

        // Control arm: an honest map — the same packet is still accepted.
        let (adv_ok, parts_ok) = make_plain(&payload, sdu);
        let mut rx_ok = ResourceReceiver::accept(&adv_ok, sdu).unwrap();
        rx_ok.take_request();
        assert_eq!(rx_ok.on_part(&parts_ok[0]), PartOutcome::InFlight);
        assert_eq!(rx_ok.parts().0, 1, "честный приём не пострадал");
    }

    /// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: the timeout comes FROM THE PEER
    /// and used to be assigned bare, without an upper clamp — any arbitrarily
    /// large value jammed the Resource transfer over this Link forever.
    #[test]
    fn a_peer_supplied_part_timeout_is_clamped_above() {
        use crate::consts::{
            clamp_part_rtx_timeout, part_rtx_timeout_for_rtt, LINK_STALE_HORIZON, MAX_EXTRA_WAIT,
            MAX_PART_RTX_TIMEOUT, MIN_PART_RTX_TIMEOUT, WATCHDOG_MAX_SLEEP,
        };

        // Arithmetic arms of the clamp.
        assert_eq!(clamp_part_rtx_timeout(f64::MAX), MAX_PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(1e300), MAX_PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(0.0), MIN_PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(-1.0), MIN_PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(f64::NAN), PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(f64::INFINITY), PART_RTX_TIMEOUT);
        assert_eq!(part_rtx_timeout_for_rtt(Some(1e300)), MAX_PART_RTX_TIMEOUT);
        // Ceiling derivation: the `MAX_RETRIES` cycle fits within the Link's lifetime
        // TOGETHER WITH the back-off (`RES-RETRY-NO-BACKOFF`) — in RNS `max_extra_wait`
        // is also a term of `max_wait` (`Resource.py:631-632`), not a free
        // addition on top of the budget.
        assert!(
            (MAX_RETRIES as f64 + 1.0) * MAX_PART_RTX_TIMEOUT + MAX_EXTRA_WAIT
                <= LINK_STALE_HORIZON,
            "потолок обязан быть выведен из горизонта Link'а с учётом отката"
        );

        // Production path: a receiver to which the peer assigned "wait forever" must
        // REACH Failed. Without the clamp the deadline ran away to 1e308 s and `tick`
        // returned Idle until the end of time.
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.set_part_rtx_timeout(f64::MAX);
        rx.take_request();
        rx.on_part(&parts[0]);

        // The clock is advanced by the REAL driver period (`Resource.py:137` = 1 s),
        // not "exactly one window": windows vary with the back-off, and a large step would
        // measure not the budget but its own coarseness (`PKT-F7`).
        let step = WATCHDOG_MAX_SLEEP;
        let mut now = 0.0f64;
        let mut ticks = 0usize;
        let mut failed_at = None;
        while now < LINK_STALE_HORIZON * 2.0 {
            if rx.tick(now) == RxTick::Failed {
                failed_at = Some(now);
                break;
            }
            ticks += 1;
            now += step;
        }
        let failed_at = failed_at.expect("зажатый таймаут обязан довести до Failed");
        assert!(
            ticks >= MAX_RETRIES as usize,
            "справка об исполнении: тиков пройдено {ticks}"
        );
        // The upper bound = the budget itself plus the driver's rounding, one
        // period for each of the `MAX_RETRIES + 1` windows.
        let driver_rounding = (MAX_RETRIES as f64 + 1.0) * step;
        assert!(
            failed_at <= LINK_STALE_HORIZON + driver_rounding,
            "отказ обязан наступить в пределах жизни Link'а, а не на {failed_at} с"
        );
        // And the lower one: the budget must be SPENT, otherwise the clamp would catch
        // "an arbitrarily large timeout" by turning it into an instant failure.
        assert!(
            failed_at >= LINK_STALE_HORIZON * 0.9,
            "зажатый цикл обязан выбрать почти весь горизонт, а не {failed_at} с"
        );
    }

    /// RESOURCE-RETRY: a loss of a part leaves `outstanding>0` and
    /// the normal path gets stuck; `tick` after a part timeout without
    /// progress must re-request (RxTick::Request).
    #[test]
    fn tick_rerequests_on_part_timeout() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        // Deliver only the first part — the rest is "lost".
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
        assert!(rx.progress() < 1.0);

        // First tick — sets the deadline (Idle).
        assert_eq!(rx.tick(0.0), RxTick::Idle);
        // Progress happened BEFORE the first tick (part[0]): the snapshot counted it,
        // so the next silence window ⇒ re-request.
        match rx.tick(crate::consts::PART_RTX_TIMEOUT + 0.5) {
            RxTick::Request(req) => assert!(!req.is_empty(), "re-request непустой"),
            other => panic!("ожидался Request, получено {other:?}"),
        }
    }

    /// PKT-F7: the cost of a coarse driver.
    ///
    /// Tests around it move the clock EXACTLY by the timeout and therefore see an ideal
    /// watchdog. The real driver (`min_node::node_loop`) calls `tick` with a
    /// fixed period, and a period LONGER than the timeout does not "lag slightly" —
    /// it rounds the window UP to a multiple of itself. It is precisely on
    /// this that the 5-second `Link.WATCHDOG_MAX_SLEEP` lived under the 6-second
    /// [`PART_RTX_TIMEOUT`], although `Resource.py:137` requires 1 s.
    #[test]
    fn driver_period_coarser_than_timeout_inflates_the_retry_window() {
        /// `Link.py::WATCHDOG_MAX_SLEEP = 5` — the period at which the node loop
        /// ticked UNTIL PKT-F7. A literal: `min-resource` cannot depend on
        /// `min-node`, where the original constant lives.
        const LINK_WATCHDOG_MAX_SLEEP: f64 = 5.0;
        /// Sweep ceiling: the windows are certainly longer than both periods need.
        const MAX_DRIVER_STEPS: usize = 64;

        /// Second at which the receiver first re-requests a lost part,
        /// if the driver calls `tick` every `period` seconds.
        fn first_rerequest_at(period: f64) -> f64 {
            let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
            let sdu = 128;
            let (adv, parts) = make_plain(&payload, sdu);
            let mut rx = ResourceReceiver::accept(&adv, sdu).expect("accept");
            rx.take_request();
            // The first part arrived, the rest are "lost" — silence afterwards.
            assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
            for step in 0..MAX_DRIVER_STEPS {
                let now = step as f64 * period;
                if let RxTick::Request(_) = rx.tick(now) {
                    return now;
                }
            }
            panic!("пере-запрос не случился за {MAX_DRIVER_STEPS} тиков по {period} с");
        }

        // The tick from `Resource.py` resolves the window exactly: the cost is zero.
        assert_eq!(
            first_rerequest_at(crate::consts::WATCHDOG_MAX_SLEEP),
            PART_RTX_TIMEOUT,
            "тик 1 с обязан пере-запросить ровно на PART_RTX_TIMEOUT"
        );
        // The tick from `Link.py` rounds the same window up to 10 s.
        let coarse = first_rerequest_at(LINK_WATCHDOG_MAX_SLEEP);
        assert!(
            coarse > PART_RTX_TIMEOUT,
            "5-секундный тик обязан раздуть 6-секундное окно, получено {coarse}"
        );
        assert_eq!(
            coarse,
            (PART_RTX_TIMEOUT / LINK_WATCHDOG_MAX_SLEEP).ceil() * LINK_WATCHDOG_MAX_SLEEP,
            "раздутие = округление вверх до кратного периоду драйвера"
        );
    }

    /// `PKT-F17` G3: the measured RTT must also hold on the retry path.
    ///
    /// The defect the test closes: extending the deadline AFTER silence took the
    /// constant [`PART_RTX_TIMEOUT`] (6 s), whereas the initial setting and the
    /// extension-by-progress took the adaptive `self.part_rtx_timeout`. So
    /// RTT adaptation (`RNS-C2-S3b`) lived exactly one window and silently
    /// evaporated where it was most needed — in ARQ on loss.
    ///
    /// We measure the intervals between re-requests, not "a Request arrived": the presence
    /// of a re-request does not distinguish the defect (it was there before the fix); only
    /// its PERIOD distinguishes it.
    #[test]
    fn measured_rtt_survives_the_retry_path() {
        /// Certainly not equal to [`PART_RTX_TIMEOUT`] and divisible by the clock step.
        const FAST_RTX: f64 = 1.0;
        /// A small driver step, so that the deadline does not round up (`PKT-F7`).
        const STEP: f64 = 0.05;

        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.set_part_rtx_timeout(FAST_RTX);
        rx.take_request();
        // One part arrived, then silence — the hole is re-requested on timeout.
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);

        // Collecting the moments of the first three re-requests.
        let mut at: Vec<f64> = Vec::new();
        let mut now = 0.0f64;
        while at.len() < 3 && now < 100.0 {
            if let RxTick::Request(_) = rx.tick(now) {
                at.push(now);
            }
            now += STEP;
        }
        assert_eq!(at.len(), 3, "ожидались три пере-запроса, получено {at:?}");

        // The first — from the adaptive window (this half worked before the fix).
        assert!(
            (at[0] - FAST_RTX).abs() < STEP * 1.5,
            "первый пере-запрос обязан прийти по измеренному RTT, а не по {PART_RTX_TIMEOUT}: {at:?}"
        );
        // The second and third — the very retry path. BEFORE the fix the interval here
        // jumped to the constant 6 s. The base is still measured, but to it
        // the `RES-RETRY-NO-BACKOFF` back-off is added: the window of the n-th unanswered
        // attempt = `FAST_RTX + n * PER_RETRY_DELAY`.
        for (n, w) in at.windows(2).enumerate() {
            let gap = w[1] - w[0];
            let expected = FAST_RTX + crate::consts::retry_extra_wait(n as u32 + 1);
            assert!(
                (gap - expected).abs() < STEP * 1.5,
                "интервал retry {gap} обязан быть {expected} (измеренный \
                 {FAST_RTX} + откат), а не константа {PART_RTX_TIMEOUT}: {at:?}"
            );
        }
    }

    /// `RES-RETRY-NO-BACKOFF`: the window of each next unanswered attempt
    /// is longer than the previous one by `PER_RETRY_DELAY` (`Resource.py:596-597`).
    ///
    /// We measure NOT "the re-request arrived" — it did arrive before the fix — but the
    /// intervals and the total silence budget until `Failed`. The control arm is computed
    /// on the same scene from the constants: without back-off all `MAX_RETRIES + 1` windows
    /// are equal, and the difference must be exactly [`MAX_EXTRA_WAIT`].
    #[test]
    fn retry_windows_grow_by_per_retry_delay() {
        use crate::consts::{MAX_EXTRA_WAIT, PER_RETRY_DELAY};
        /// Divides evenly both `PART_RTX_TIMEOUT` (6 s) and `PER_RETRY_DELAY`
        /// (0.5 s) — the firing moment lands exactly on the clock grid.
        const STEP: f64 = 0.25;
        /// Ceiling of the run: certainly more than the budget of both arms.
        const HORIZON: f64 = 600.0;

        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        // One part arrived, then the peer is silent forever.
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);

        let (mut at, mut ticks, mut failed_at) = (Vec::new(), 0usize, None);
        let mut now = 0.0f64;
        while now <= HORIZON {
            ticks += 1;
            match rx.tick(now) {
                RxTick::Request(_) => at.push(now),
                RxTick::Failed => {
                    failed_at = Some(now);
                    break;
                }
                RxTick::Idle => {}
            }
            now += STEP;
        }
        let failed_at = failed_at.expect("молчащий пир обязан довести до Failed");
        // Production evidence: the path was traversed, not "did not crash."
        assert_eq!(
            at.len(),
            MAX_RETRIES as usize,
            "пере-запросов обязано быть MAX_RETRIES, получено {at:?}"
        );
        assert!(ticks > 600, "тиков прогнано: {ticks}");

        // Each window is longer than the previous one by exactly PER_RETRY_DELAY.
        for (k, w) in at.windows(2).enumerate() {
            let gap = w[1] - w[0];
            let expected = PART_RTX_TIMEOUT + (k as f64 + 1.0) * PER_RETRY_DELAY;
            assert!(
                (gap - expected).abs() < STEP,
                "окно #{k} обязано быть {expected} с, получено {gap} с: {at:?}"
            );
        }

        // Against the control arm: how much silence was paid in total before the failure.
        let without_backoff = (MAX_RETRIES as f64 + 1.0) * PART_RTX_TIMEOUT;
        assert!(
            (without_backoff - 102.0).abs() < f64::EPSILON,
            "ДО: {without_backoff} с ровным темпом"
        );
        assert!(
            (failed_at - 170.0).abs() < STEP,
            "ПОСЛЕ: {failed_at} с с нарастающим окном"
        );
        assert!(
            (failed_at - without_backoff - MAX_EXTRA_WAIT).abs() < STEP,
            "разница обязана быть ровно MAX_EXTRA_WAIT = {MAX_EXTRA_WAIT} с, \
             получено {}",
            failed_at - without_backoff
        );
    }

    /// RESOURCE-RETRY: under complete silence of the peer `tick` exhausts
    /// `MAX_RETRIES` and marks the receive as failed (`RxTick::Failed`) —
    /// the UI does not hang forever.
    #[test]
    fn tick_fails_after_max_retries() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, _parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        // Never deliver the parts; tick, advancing the clock. The step must
        // cover the LONGEST window: after `RES-RETRY-NO-BACKOFF` the windows
        // grow, and a step of one `PART_RTX_TIMEOUT` is no longer enough.
        let step = PART_RTX_TIMEOUT + crate::consts::retry_extra_wait(MAX_RETRIES) + 0.5;
        let mut now = 0.0;
        let mut failed = false;
        for _ in 0..(MAX_RETRIES as usize + 3) {
            if rx.tick(now) == RxTick::Failed {
                failed = true;
                break;
            }
            now += step;
        }
        assert!(failed, "приёмник обязан провалиться после MAX_RETRIES");
    }

    /// `PKT-F1`: the TIME_WAIT trace answers a KNOCK and only it.
    ///
    /// Three properties the mechanism rests on: (1) the knock — the last part —
    /// is recognized; (2) any other part, including its own first one, is NOT
    /// counted as a knock (otherwise every late duplicate would be paid with an extra
    /// `RESOURCE_PRF`); (3) the trace is time-bounded, i.e. node memory does not
    /// grow with the number of received Resources.
    #[test]
    fn proof_echo_answers_only_the_knock_and_expires() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        assert!(parts.len() > 1, "нужен многочастевой ресурс");
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
            panic!("ресурс обязан собраться");
        };

        let mut echo = rx.into_proof_echo(a.proof_payload.clone()).expect("след");
        assert_eq!(echo.proof_payload(), a.proof_payload.as_slice());
        assert!(
            echo.matches(parts.last().expect("last")),
            "стук последним part'ом обязан быть узнан"
        );
        assert!(
            !echo.matches(&parts[0]),
            "не-последний part стуком не считается"
        );
        assert!(!echo.matches(b"chunk from another resource entirely"));

        // TIME_WAIT: the first tick sets the reference point (as for the receiver).
        assert!(!echo.tick(100.0), "первый tick только ставит дедлайн");
        assert!(!echo.tick(100.0 + PROOF_ECHO_TIME_WAIT - 0.1), "ещё живой");
        assert!(
            echo.tick(100.0 + PROOF_ECHO_TIME_WAIT),
            "след обязан истечь"
        );
    }

    /// `PKT-F1b` MEASUREMENT: how many echoes one assembled resource costs.
    ///
    /// The backlog premise ("the echo answers ANY matching part") was WRONG —
    /// the check always went only against the last part. Also wrong was the
    /// proposed recipe "tell a knock from a regular retransmission by the fact that"
    /// the knock is the last part of an assembled resource": exactly this was
    /// implemented. The real defect: the check was CLEAN, i.e.
    /// unbounded in the number of firings: a regular retransmission of the last
    /// part is indistinguishable from a knock BY CONTENT, and every arrival of it in the
    /// 30 s TIME_WAIT was paid with an extra proof.
    ///
    /// Measured on one scene: 20 arrivals of the last part.
    #[test]
    fn echo_budget_bounds_the_answers_to_the_knock_schedule() {
        /// Arrivals of the last part in the scene (of which at most
        /// [`MAX_PROOF_KNOCKS`](crate::consts::MAX_PROOF_KNOCKS) are knocks; the rest —
        /// regular retransmissions and mesh duplicates).
        const ARRIVALS: usize = 20;

        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
            panic!("ресурс обязан собраться");
        };
        let echo = rx.into_proof_echo(a.proof_payload).expect("след");

        let last = parts.last().expect("last");
        let echoes = (0..ARRIVALS).filter(|_| echo.matches(last)).count();

        assert_eq!(
            echoes,
            crate::consts::MAX_PROOF_KNOCKS as usize,
            "эхо обязано быть ограничено бюджетом стуков, а не числом прибытий"
        );
        // Control "before": the check was clean ⇒ it would answer all 20.
        assert!(
            echoes < ARRIVALS,
            "до правки эх было ровно столько же, сколько прибытий ({ARRIVALS})"
        );
        assert_eq!(echo.answers_left(), 0, "бюджет израсходован");
    }

    /// `PKT-F1b`: an exhausted trace must expire immediately — otherwise it
    /// would survive to the end of TIME_WAIT, paying memory and a hash check on every
    /// incoming part, while answering no one by construction.
    #[test]
    fn a_spent_echo_expires_without_waiting_out_time_wait() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
            panic!("ресурс обязан собраться");
        };
        let mut echo = rx.into_proof_echo(a.proof_payload).expect("след");

        assert!(!echo.tick(0.0), "свежий след живёт");
        let last = parts.last().expect("last");
        for _ in 0..crate::consts::MAX_PROOF_KNOCKS {
            assert!(echo.matches(last));
        }
        assert!(
            echo.tick(0.0),
            "истратив бюджет, след обязан истечь сразу, а не через TIME_WAIT"
        );
    }

    /// `PKT-F1`: TIME_WAIT must overlap the knock schedule — otherwise the
    /// receiver dies before the last knock, and the mechanism fixes only the
    /// first losses. Derivation in `consts.rs`; a test holds it against drift.
    #[test]
    fn time_wait_outlives_the_knock_schedule() {
        let last_knock_at =
            crate::consts::MAX_PROOF_KNOCKS as f64 * crate::consts::PART_RTX_TIMEOUT;
        assert!(
            PROOF_ECHO_TIME_WAIT > last_knock_at,
            "TIME_WAIT {PROOF_ECHO_TIME_WAIT} не покрывает последний стук на {last_knock_at}"
        );
    }

    /// C6: the demultiplexer (min-node) tries each incoming part on
    /// all receivers of the Link. A foreign part must NOT inflate the flow control
    /// of a non-owner receiver. Regression: with `outstanding_parts==0` the tail of
    /// `on_part` incremented `window`/`window_min` on a non-matching part.
    #[test]
    fn on_part_no_match_at_zero_outstanding_is_pure_noop() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, _parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();

        // Fresh receiver: outstanding_parts==0, no progress.
        assert_eq!(rx.outstanding_parts, 0);
        let window_before = rx.window;
        let window_min_before = rx.window_min;
        let progress_before = rx.progress_marker;

        // A foreign part (not from this resource) — no matches in the hashmap ⇒
        // an explicit NoMatch (the demux uses it as "not mine").
        let foreign = b"this chunk belongs to another resource entirely";
        assert_eq!(rx.on_part(foreign), PartOutcome::NoMatch);

        // A genuine no-op: the window and progress did not move.
        assert_eq!(
            rx.window, window_before,
            "чужой part не должен растить window"
        );
        assert_eq!(
            rx.window_min, window_min_before,
            "чужой part не должен растить window_min"
        );
        assert_eq!(rx.progress_marker, progress_before);
        assert_eq!(rx.received_count, 0);
    }

    // ─────────────── RES-INCOMING-UNCAPPED: ceiling on adv.t ───────────────

    /// A sender exactly at the segmentation boundary. Returns its
    /// advertisement — the very one that reception must accept.
    ///
    /// Built with the real `min_crypto::xor_resource_stream`, not a stub: the
    /// boundary is about how much the stream adds on top of the payload, and
    /// a stub would answer that for the cipher. The cipher also whitens the
    /// repeated `0xA5` chunks, which would otherwise collide on `map_hash`.
    fn advertisement_at_the_segmentation_boundary() -> ResourceAdvertisement {
        let payload = vec![0xA5u8; crate::consts::MAX_EFFICIENT_SIZE];
        let stream_nonce = crate::hash::resource_hash(&payload, &[5, 6, 7, 8]);
        let (_tx, adv) = crate::sender::ResourceSender::new(
            &payload,
            &payload,
            false,
            &[1, 2, 3, 4],
            &[5, 6, 7, 8],
            crate::consts::SDU,
            None,
            |p| {
                let mut stream = p.to_vec();
                min_crypto::xor_resource_stream(&[0x11u8; 64], &stream_nonce, &mut stream);
                stream
            },
        )
        .expect("на самой границе отправитель обязан собраться");
        adv
    }

    /// A ceiling guard, and it guards a PAIR of quantities, not one.
    ///
    /// The naive `adv.t <= MAX_EFFICIENT_SIZE` looks obviously correct and
    /// rejects our own honest maximum: segmentation looks at
    /// `original.len()`, while the advertisement carries `t = stream.len()`, the
    /// already-encrypted stream. If they diverged silently, the symptom would be
    /// "large attachments do not arrive" and one would search for it in encryption.
    ///
    /// Therefore two assertions at once: that the boundary PASSES and that it
    /// passes NOT with a margin (`t` is indeed larger than `MAX_EFFICIENT_SIZE`).
    /// The second is required: without it the unit would stay green even in the case
    /// where the stream expansion once became zero — that is, it would stop
    /// guarding exactly what it was created for.
    #[test]
    fn the_largest_honest_transfer_is_still_accepted() {
        let adv = advertisement_at_the_segmentation_boundary();
        let t = adv.t as usize;
        assert!(
            t > crate::consts::MAX_EFFICIENT_SIZE,
            "поток не набрал ничего поверх нагрузки ({t} <= {}) — значит эта \
             рука больше не сторожит расхождение двух величин, ради которого \
             написана",
            crate::consts::MAX_EFFICIENT_SIZE
        );
        assert!(
            t <= crate::consts::MAX_TRANSFER_SIZE,
            "честный максимум {t} перерос собственный потолок {} — the stream \
             grew, STREAM_OVERHEAD_MAX is out of date",
            crate::consts::MAX_TRANSFER_SIZE
        );
        ResourceReceiver::accept(&adv, crate::consts::SDU)
            .expect("честный максимум обязан приниматься");
    }

    /// One byte over the ceiling — a refusal. A pair to the arm above: it holds the lower
    /// bound of the admission window, this one the upper; neither alone would
    /// distinguish "the ceiling in place" from "no ceiling at all".
    #[test]
    fn a_transfer_one_byte_over_the_cap_is_refused() {
        let mut adv = advertisement_at_the_segmentation_boundary();
        adv.t = (crate::consts::MAX_TRANSFER_SIZE + 1) as u64;
        let err = ResourceReceiver::accept(&adv, crate::consts::SDU)
            .expect_err("размер сверх потолка обязан быть отвергнут");
        assert!(
            matches!(err, ReceiverError::InvalidAdvertisement(w) if w.contains("transfer size")),
            "отказ обязан назвать ПРИЧИНУ: {err}"
        );
    }

    /// The cost of one accepted receiver BEFORE the first byte, as a number, not in
    /// words.
    ///
    /// Computed from type sizes, not by an RSS measurement: the allocator rounds, and
    /// a measurement would answer for it. The point of the arm: to fix that the ceiling on
    /// `t` really LOWERS the cost, and to name by how much: until this
    /// number is named, "the cap is overstated sixfold" remains an opinion.
    #[test]
    fn the_cap_names_the_price_of_one_receiver_before_the_first_byte() {
        let per_part =
            std::mem::size_of::<Option<Vec<u8>>>() + std::mem::size_of::<Option<[u8; 4]>>();

        let honest_parts = crate::consts::MAX_TRANSFER_SIZE.div_ceil(crate::consts::SDU);
        let honest = honest_parts * per_part;
        let widest = crate::consts::MAX_PARTS * per_part;

        assert_eq!(honest_parts, 2533, "честный максимум частей при SDU = 414");
        assert!(
            widest / honest >= 6,
            "вторичный потолок перестал быть шире первичного ({widest} против \
             {honest}) — значит роли стражей смешались"
        );
        assert!(
            honest < 128 * 1024,
            "приёмник до первого байта стоит {honest} Б — потолок на `t` \
             больше не держит цену"
        );
    }
}
