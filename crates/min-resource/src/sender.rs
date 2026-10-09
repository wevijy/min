// SPDX-License-Identifier: Apache-2.0
//! Sender (initiator) state machine of Resource (sans-io). Transcript of the
//! `python-rns/RNS/Resource.py` sending side:
//! `__init__`-initiator (`:384-478`: prep+encrypt+hashmap) →
//! `advertise`/`ResourceAdvertisement` (`:508-541,1278-1355`) →
//! `request` (`:982-1074`: handing out parts + HMU) → `validate_proof`
//! (`:782-797`).
//!
//! **Sans-io seams** (as in `min-channel`): two independent 4-byte
//! randoms and the link encryption are supplied by the driver/RNG — determinism for
//! golden/round-trip tests (the pattern of monkeypatching `get_random_hash` in the
//! Channel/LRRTT generators):
//!   * `prefix_random` (`Resource.py:405/412`) — the prefix before encrypt
//!     (the receiver strips it blindly, R2);
//!   * `resource_random` (`:440`) — `self.random_hash`: the basis
//!     `hash`/`map_hash`/`adv.r`.
//!
//! **Deliberate scope R3 (advisor-sanctioned carry):** a single segment
//! (≤`MAX_EFFICIENT_SIZE` 1 MiB-1 — the ATTACH/FILE case). >1 MiB
//! `__prepare_next_segment`/recursive-segments (`:765-826`) +
//! RTT/EIFR/watchdog-retry = carry (as S2c/R2). Collision guard:
//! sans-io has no RNG → a `map_hash` collision in the window = `Err` to the driver
//! (python `:457-460` regenerates random_hash; here it is a driver retry).

use crate::consts::{
    retry_extra_wait, MAX_ADV_RETRIES, MAX_EFFICIENT_SIZE, MAX_HMU_RESENDS, MAX_PART_RESENDS,
    MAX_PROOF_KNOCKS, MAX_RETRIES, PART_RTX_TIMEOUT, STATUS_ADVERTISED, STATUS_AWAITING_PROOF,
    STATUS_COMPLETE, STATUS_FAILED,
};
use crate::hash::{expected_proof, map_hash, resource_hash};
use min_packet::resource::{pack_resource_hmu, ResourceAdvertisement, ResourceReq};
use min_packet::{COLLISION_GUARD_SIZE, HASHMAP_MAX_LEN, MAPHASH_LEN, RANDOM_HASH_SIZE};
use thiserror::Error;

/// `Resource.WINDOW_MAX` (=75) — used in `receiver_min_consecutive_
/// height` backoff (`Resource.py:1038`).
use crate::consts::WINDOW_MAX;

/// Errors of sending a Resource.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SenderError {
    /// `metadata_size + len(data)` or the segment is > `MAX_EFFICIENT_SIZE`
    /// — segmentation is needed (carry; R3 = a single segment).
    #[error("resource exceeds single-segment limit (segmentation is carry)")]
    NeedsSegmentation,
    /// A `map_hash` collision in the window of `COLLISION_GUARD_SIZE` — the driver
    /// must retry with a new `resource_random` (python `:457-460`).
    #[error("map_hash collision in guard window; retry with new resource_random")]
    MapHashCollision,
    /// The `random` slice is not `RANDOM_HASH_SIZE` bytes.
    #[error("random must be {RANDOM_HASH_SIZE} bytes")]
    BadRandom,
}

/// One part of the sender (`Resource.py` `Packet(...,RESOURCE)`+`.pack`).
#[derive(Debug, Clone)]
struct SenderPart {
    /// The slice of the encrypted stream (= the wire data of the RESOURCE packet).
    data: Vec<u8>,
    map_hash: [u8; MAPHASH_LEN],
    sent: bool,
    /// Serves after the first one (`RESOURCE-RESERVE-UNBOUNDED`), capped by
    /// [`MAX_PART_RESENDS`].
    resends: u32,
}

/// Outcome of the sender's `tick(now)` (the driver's retry/timeout loop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxTick {
    /// The deadline has not expired or there was progress — nothing to do.
    Idle,
    /// `SIM-FIND-13-S3`: not a single `REQ` since the announcement —
    /// **the advertisement was lost**, so we repeat it (`MAX_ADV_RETRIES`,
    /// `Resource.py` `__advertise_job`/watchdog). The driver re-packs
    /// [`ResourceSender::advertisement`] and sends `context=RESOURCE_ADV`.
    ///
    /// Without this, one loss of a small ADV killed the whole transfer: the receiver
    /// does not exist (it is born FROM the advertisement), so there is nobody to
    /// re-request the hole — the receiving side does not even know anything is being sent.
    Readvertise,
    /// `PKT-F1`: all parts were sent, the proof is silent — we **knock** by repeating
    /// the last part (`context=RESOURCE`). A receiver that is still alive in TIME_WAIT
    /// ([`crate::consts::PROOF_ECHO_TIME_WAIT`]) will answer with a repeated
    /// `RESOURCE_PRF`.
    ///
    /// Why a part and not a re-announcement: the knock must be **inert** for
    /// the one who is already gone. Repeating the ADV would raise a new
    /// receiver and re-run the WHOLE resource; an extra part matches no
    /// `map_hash` and dies silently. The cost of a miss is one part, not
    /// the whole transfer.
    KnockProof(Vec<u8>),
    /// `MAX_RETRIES` expired without any activity from the peer (silent in
    /// `AWAITING_PROOF` — the proof/part was lost, the receiver is dead) → the send
    /// has failed. The driver sends `RESOURCE_ICL` (hash), emits `Failed`,
    /// and the sender is removed. This removes the eternal hang in `AWAITING_PROOF`.
    Failed,
}

/// Actions after `on_request` — the driver sends them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestActions {
    /// Parts to send (`context=RESOURCE`), in request order.
    pub parts: Vec<Vec<u8>>,
    /// `RESOURCE_HMU` payload when the receiver needs the continued map
    /// (`hash[32]+umsgpack([segment,hashmap])`) and the segment is still under
    /// its cap [`MAX_HMU_RESENDS`].
    pub hmu: Option<Vec<u8>>,
    /// All parts sent → moved to `AWAITING_PROOF`.
    pub awaiting_proof: bool,
}

/// Sans-io sender of a single Resource segment.
#[derive(Debug, Clone)]
pub struct ResourceSender {
    hash: Vec<u8>,
    expected_proof: Vec<u8>,
    /// The full hashmap (concat of all `map_hash`, `n*MAPHASH_LEN` bytes).
    hashmap: Vec<u8>,
    parts: Vec<SenderPart>,
    sent_parts: usize,
    receiver_min_consecutive_height: usize,
    /// `RESOURCE-HMU-RESERVE-UNBOUNDED`: the highest
    /// `receiver_min_consecutive_height` ever set. The height itself moves
    /// both ways, as in python-rns; the fuse counts only a rise above this
    /// mark as progress, never a return to ground already covered.
    height_high_water: usize,
    /// `RESOURCE-SENDER-FUSE-KILLS-HONEST-UNDER-LOSS`: the highest index of
    /// the lowest part a REQ has asked for. An honest receiver asks from its
    /// first missing slot (`request_inner`), so this floor rises exactly when
    /// the receiver has stored the part below it — progress the sender cannot
    /// see otherwise, because the part that closed the gap was a re-serve.
    /// A high-water mark, like [`Self::height_high_water`], so a peer can
    /// raise it at most once per part.
    floor_high_water: usize,
    /// `RESOURCE-HMU-RESERVE-UNBOUNDED`: HMU serves per hashmap segment,
    /// capped by `1 + MAX_HMU_RESENDS`.
    hmu_serves: Vec<u32>,
    status: u8,
    /// The deadline of the next `tick` check (s, absolute `now`). `None` until
    /// the first `tick`.
    tick_deadline: Option<f64>,
    /// Consecutive retry windows without peer activity (cap
    /// `MAX_RETRIES`).
    tick_retries: u32,
    /// A snapshot of `progress_marker` at the moment `tick_deadline` was set.
    tick_marker: u64,
    /// A monotonic marker: +1 on each `on_request` (the peer is alive/asking).
    /// Growth ⇒ the transfer is active; a freeze ⇒ the peer is silent.
    progress_marker: u64,
    /// `SIM-FIND-13-S3`: how many times the advertisement was repeated (cap
    /// [`MAX_ADV_RETRIES`]). A separate counter from `tick_retries`: silence BEFORE
    /// the first `REQ` means "I was not heard" and is cured by repeating the ADV, while
    /// silence AFTER — "the receiver is dead" — is cured only by failing.
    adv_retries: u32,
    /// The advertisement itself — so as to repeat it without re-assembling.
    advertisement: ResourceAdvertisement,
    /// `PKT-F1`: how many knocks have already been made in `AWAITING_PROOF` (cap
    /// [`Self::proof_knock_cap`]). A separate counter from `tick_retries`, because
    /// a knock does NOT change the failure moment: it travels inside the same silence windows.
    proof_knocks: u32,
    /// `PKT-F1`: the knock ceiling. Default [`MAX_PROOF_KNOCKS`]; `0` disables
    /// the mechanism completely (the control arm of the measurement and an emergency switch for
    /// scenes limited by the air).
    proof_knock_cap: u32,
    /// RNS-C2-S3b: the part-rtx timeout (s). Default [`PART_RTX_TIMEOUT`]
    /// (the conservative ASSUMED_RTT); the driver overrides it from the measured
    /// link RTT via [`ResourceSender::set_part_rtx_timeout`].
    part_rtx_timeout: f64,
}

impl ResourceSender {
    /// `__init__`-initiator (`:384-478`) + `ResourceAdvertisement`
    /// (`:1278-1355`). Returns `(sender, advertisement)`. `encrypt`
    /// = the link-encrypt seam (sans-io: an XChaCha20 keystream in the driver; identity in
    /// round-trip tests with R2 identity-decrypt). `auto_compress`+
    /// `compressed_data` — the driver has already decided/compressed (we only set the
    /// `c` flag and the prefix): the final `payload_stream` is passed
    /// (compressed or raw) + the `compressed` flag.
    #[allow(clippy::too_many_arguments)]
    pub fn new<F>(
        original: &[u8],
        payload_stream: &[u8],
        compressed: bool,
        prefix_random: &[u8],
        resource_random: &[u8],
        sdu: usize,
        request_id: Option<Vec<u8>>,
        encrypt: F,
    ) -> Result<(Self, ResourceAdvertisement), SenderError>
    where
        F: FnOnce(&[u8]) -> Vec<u8>,
    {
        if prefix_random.len() != RANDOM_HASH_SIZE || resource_random.len() != RANDOM_HASH_SIZE {
            return Err(SenderError::BadRandom);
        }
        if original.len() > MAX_EFFICIENT_SIZE {
            return Err(SenderError::NeedsSegmentation);
        }

        // self.data = prefix_random[:4] + (compressed|raw); then encrypt.
        let mut pre = Vec::with_capacity(RANDOM_HASH_SIZE + payload_stream.len());
        pre.extend_from_slice(prefix_random);
        pre.extend_from_slice(payload_stream);
        let stream = encrypt(&pre);

        let size = stream.len();
        let total_parts = size.div_ceil(sdu);

        // hash/proof over the ORIGINAL payload (`:441-443`).
        let hash = resource_hash(original, resource_random).to_vec();
        let exp_proof = expected_proof(original, &hash).to_vec();

        // hashmap: map_hash of each sdu-slice of the CIPHERTEXT + collision guard.
        let mut parts = Vec::with_capacity(total_parts);
        let mut hashmap = Vec::with_capacity(total_parts * MAPHASH_LEN);
        let mut guard: std::collections::VecDeque<[u8; MAPHASH_LEN]> =
            std::collections::VecDeque::new();
        for i in 0..total_parts {
            let chunk = stream[i * sdu..((i + 1) * sdu).min(size)].to_vec();
            let mh = map_hash(&chunk, resource_random);
            if guard.contains(&mh) {
                return Err(SenderError::MapHashCollision);
            }
            guard.push_back(mh);
            if guard.len() > COLLISION_GUARD_SIZE {
                guard.pop_front();
            }
            hashmap.extend_from_slice(&mh);
            parts.push(SenderPart {
                data: chunk,
                map_hash: mh,
                sent: false,
                resends: 0,
            });
        }

        let adv = ResourceAdvertisement {
            t: size as u64,
            d: original.len() as u64,
            n: total_parts as u64,
            h: hash.clone(),
            r: resource_random.to_vec(),
            o: hash.clone(), // original_hash == hash (a single segment)
            i: 1,
            l: 1,
            q: request_id,
            f: min_packet::resource::compose_adv_flags(
                true,       // e: encrypted (Resource always encrypts)
                compressed, // c
                false,      // s: split (a single segment)
                false,      // u: is_request — the driver sets it when q is present
                false,      // p: is_response
                false,      // x: has_metadata (carry; R3 has no metadata)
            ),
            m: hashmap.clone(),
        };

        Ok((
            ResourceSender {
                hash,
                expected_proof: exp_proof,
                hashmap,
                parts,
                sent_parts: 0,
                receiver_min_consecutive_height: 0,
                height_high_water: 0,
                floor_high_water: 0,
                hmu_serves: vec![0; total_parts.div_ceil(HASHMAP_MAX_LEN)],
                status: STATUS_ADVERTISED,
                tick_deadline: None,
                tick_retries: 0,
                tick_marker: 0,
                progress_marker: 0,
                part_rtx_timeout: PART_RTX_TIMEOUT,
                adv_retries: 0,
                advertisement: adv.clone(),
                proof_knocks: 0,
                proof_knock_cap: MAX_PROOF_KNOCKS,
            },
            adv,
        ))
    }

    /// `SIM-FIND-13-S3`: the advertisement of this transfer — for a repeat via
    /// [`TxTick::Readvertise`]. Packing is left to the driver: the segment index
    /// (`pack(0)`) is its decision, and duplicating it here would mean having two
    /// places where it is chosen.
    pub fn advertisement(&self) -> &ResourceAdvertisement {
        &self.advertisement
    }

    /// RNS-C2-S3b: override the part-rtx timeout (s) from the measured link RTT
    /// (the driver calls this right after `new`, see [`crate::consts::
    /// part_rtx_timeout_for_rtt`]). Without the call — the conservative default.
    ///
    /// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: clamped HERE, not only
    /// in the derivation from RTT — the value arrives from the peer (`LRRTT`), and
    /// a bare assignment bypassed the clamp with one call to the setter.
    pub fn set_part_rtx_timeout(&mut self, timeout: f64) {
        self.part_rtx_timeout = crate::consts::clamp_part_rtx_timeout(timeout);
    }

    /// `PKT-F1`: override the knock ceiling (see [`Self::proof_knock_cap`]).
    /// `0` — the mechanism is disabled completely.
    pub fn set_proof_knock_cap(&mut self, cap: u32) {
        self.proof_knock_cap = cap;
    }

    /// `request(request_data)` (`:982-1074`): hand over the requested
    /// parts (by `map_hash` in the window `[rmch .. rmch+COLLISION_GUARD]`),
    /// with `wants_more_hashmap` — the HMU of the next map segment;
    /// all parts sent → `AWAITING_PROOF`.
    ///
    /// `RES-REQ-REPLAY-AMPLIFIES-EGRESS`. There are two different safeguards here, and
    /// earlier there was not a single one:
    ///
    /// 1. **The response is bounded by the receiver's window, not by the guard band.** An honest
    ///    receiver asks for no more than its window ([`crate::receiver::ResourceReceiver`]
    ///    `request_inner`: exit by `i >= self.window`, and `window` is clamped by
    ///    [`WINDOW_MAX`] = 75). The loop, however, walked the whole band
    ///    `COLLISION_GUARD_SIZE` = 224, so a single REQ could pull 224
    ///    parts — 92 736 B of response for 929 B of request (backlog measurement, 99.8×).
    /// 2. **A REQ repeat no longer counts as progress.** `progress_marker`
    ///    grew on EVERY REQ, and `tick` reset `tick_retries` when it grew — that is,
    ///    repeating the same REQ cancelled the [`MAX_RETRIES`] safeguard, and the
    ///    transfer lived on the air for the whole observation horizon. Progress is now
    ///    MOVEMENT of the state: a newly handed-out part, or a rise of
    ///    `receiver_min_consecutive_height` above the former maximum
    ///    (see `RESOURCE-HMU-RESERVE-UNBOUNDED` below).
    ///    A repeated REQ is still served (the normal path of loss recovery),
    ///    but it no longer moves the failure clock.
    ///
    /// `RESOURCE-RESERVE-UNBOUNDED` adds the third one: **a per-part count of
    /// re-serves**, capped by [`MAX_PART_RESENDS`]. Point 2 bounds replays in
    /// TIME (silence windows), not in number: inside one window every replay
    /// was served in full. The count is what bounds egress; its value is the
    /// honest receiver's own retry fuse (derivation at the constant).
    ///
    /// `RESOURCE-HMU-RESERVE-UNBOUNDED` closes the same two holes for HMU,
    /// and needs both halves, because each closes only one:
    /// - TIME: `last_map_hash` moves the height both ways (python-rns
    ///   `Resource.py:1038`, kept), and ANY move counted as progress, so
    ///   alternating two values kept the fuse disarmed indefinitely. Progress
    ///   is now a rise above the height's high-water mark; honest heights only
    ///   rise, so honest progress is unchanged.
    /// - NUMBER: every such REQ got an HMU. Each segment is now served at most
    ///   `1 + MAX_HMU_RESENDS` times (derivation at the constant).
    ///
    /// `RESOURCE-SENDER-FUSE-KILLS-HONEST-UNDER-LOSS` adds a third kind of
    /// progress: a rise of the REQ's floor (its lowest requested part) above
    /// its high-water mark. Under loss the receiver closes a gap with a
    /// re-served part — progress for it, silence for the sender — and the
    /// next REQ starts one slot higher; that rise is the only trace of it the
    /// sender gets. python-rns needs no such signal: it re-arms on every REQ
    /// (`Resource.py:992`), which is exactly the replay hole closed above. A
    /// high-water mark keeps the replay protection: a peer raises the floor
    /// at most once per part, so the lifetime it can buy stays O(parts)
    /// windows, the class the "new part" and "height" signals already have,
    /// and egress stays bounded by the caps.
    pub fn on_request(&mut self, req: &ResourceReq) -> RequestActions {
        let mut actions = RequestActions::default();
        // AUDIT-4: `FAILED` is terminal too — the driver has already reported
        // `Failed` upward, and a late REQ must not set the transfer going again.
        if self.status == STATUS_COMPLETE || self.status == STATUS_FAILED {
            return actions;
        }
        self.status = crate::consts::STATUS_TRANSFERRING;
        let sent_before = self.sent_parts;

        // requested map_hashes (`:1004-1006`), no more than the receiver's window.
        let req_mh: Vec<[u8; MAPHASH_LEN]> = req
            .requested_hashes
            .chunks_exact(MAPHASH_LEN)
            .take(WINDOW_MAX)
            .map(|c| {
                let mut a = [0u8; MAPHASH_LEN];
                a.copy_from_slice(c);
                a
            })
            .collect();

        let search_start = self.receiver_min_consecutive_height;
        let search_end = (search_start + COLLISION_GUARD_SIZE).min(self.parts.len());
        let floor = (search_start..search_end).find(|&i| req_mh.contains(&self.parts[i].map_hash));
        let floor_rose = floor.is_some_and(|f| f > self.floor_high_water);
        if let Some(f) = floor.filter(|_| floor_rose) {
            self.floor_high_water = f;
        }
        for idx in search_start..search_end {
            let part = &mut self.parts[idx];
            if req_mh.contains(&part.map_hash) {
                if !part.sent {
                    part.sent = true;
                    self.sent_parts += 1;
                } else if part.resends < MAX_PART_RESENDS {
                    part.resends += 1;
                } else {
                    // Past its cap: this part only; the rest of the REQ is served.
                    continue;
                }
                actions.parts.push(part.data.clone());
            }
        }

        // wants_more_hashmap → HMU (`:1027-1064`)
        if req.wants_more_hashmap {
            if let Some(lmh) = req.last_map_hash {
                let mut part_index = self.receiver_min_consecutive_height;
                let s_start = part_index;
                let s_end = (self.receiver_min_consecutive_height + COLLISION_GUARD_SIZE)
                    .min(self.parts.len());
                for idx in s_start..s_end {
                    part_index += 1;
                    if self.parts[idx].map_hash == lmh {
                        break;
                    }
                }
                self.receiver_min_consecutive_height = part_index.saturating_sub(1 + WINDOW_MAX);

                if part_index % HASHMAP_MAX_LEN == 0 {
                    let segment = part_index / HASHMAP_MAX_LEN;
                    // A segment past the map has nothing to update (an honest
                    // receiver never asks for one), and a segment past its cap
                    // gets no HMU.
                    if let Some(serves) = self.hmu_serves.get_mut(segment) {
                        if *serves <= MAX_HMU_RESENDS {
                            *serves += 1;
                            let hstart = segment * HASHMAP_MAX_LEN;
                            let hend = ((segment + 1) * HASHMAP_MAX_LEN).min(self.parts.len());
                            let slice = &self.hashmap[hstart * MAPHASH_LEN..hend * MAPHASH_LEN];
                            actions.hmu =
                                Some(pack_resource_hmu(&self.hash, segment as u64, slice));
                        }
                    }
                }
                // part_index % HASHMAP_MAX_LEN != 0 → python: sequencing
                // error → cancel. Here: we do not send HMU (the driver will see
                // the timeout). A correct handshake is always a multiple of HML.
            }
        }

        if self.sent_parts == self.parts.len() {
            self.status = STATUS_AWAITING_PROOF;
            actions.awaiting_proof = true;
        }
        // Progress marker for the tick watchdog — only when the state moved on:
        // a new part, a height above any reached before, or a request floor
        // above any reached before (the receiver stored a re-served part).
        let height_rose = self.receiver_min_consecutive_height > self.height_high_water;
        if height_rose {
            self.height_high_water = self.receiver_min_consecutive_height;
        }
        if self.sent_parts > sent_before || height_rose || floor_rose {
            self.progress_marker += 1;
        }
        actions
    }

    /// `validate_proof(proof_data)` (`:782-797`): `len==64` ∧
    /// `proof_data[32:] == expected_proof` → COMPLETE.
    ///
    /// AUDIT-4: a proof after `FAILED` is not taken, and the comparison is
    /// constant-time.
    pub fn on_proof(&mut self, proof_data: &[u8]) -> bool {
        if self.status == STATUS_FAILED {
            return false;
        }
        if proof_data.len() == 64 && min_crypto::ct_eq(&proof_data[32..], &self.expected_proof[..])
        {
            self.status = STATUS_COMPLETE;
            true
        } else {
            false
        }
    }

    /// Whether the transfer has completed (the proof was accepted).
    pub fn is_complete(&self) -> bool {
        self.status == STATUS_COMPLETE
    }

    /// Whether the send failed (the tick watchdog exhausted its retries).
    pub fn is_failed(&self) -> bool {
        self.status == STATUS_FAILED
    }

    /// The driver's retry/timeout loop of the sender (faithful bounded port of the
    /// `Resource.py` watchdog). The driver calls it periodically.
    ///
    /// Recovery of lost parts is done by the receiver (its REQ
    /// re-requests the hole; `on_request` re-sends the already `sent` parts). The role
    /// of the sender tick is NOT to hang forever: if the peer stopped sending REQ
    /// (the final proof was lost and the receiver is dead, or the receiver gave up),
    /// `progress_marker` freezes → after `MAX_RETRIES` windows, fail.
    ///
    /// `PKT-F1`: silence in `AWAITING_PROOF` has TWO causes, and earlier both
    /// were cured by a single failure after 96 s. The first [`MAX_PROOF_KNOCKS`] windows
    /// now yield [`TxTick::KnockProof`] — a cheap check of the hypothesis "the data
    /// arrived, only the proof was lost". The failure moment is NOT shifted: the knock
    /// travels inside the same `tick_retries` windows, so the only delta of the
    /// mechanism is the knocks themselves (a pure control arm).
    pub fn tick(&mut self, now: f64) -> TxTick {
        if self.status == STATUS_COMPLETE || self.status == STATUS_FAILED {
            return TxTick::Idle;
        }
        let Some(deadline) = self.tick_deadline else {
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            self.tick_marker = self.progress_marker;
            return TxTick::Idle;
        };
        if now < deadline {
            return TxTick::Idle;
        }
        if self.progress_marker > self.tick_marker {
            // The peer sent a REQ since the last deadline — the transfer is active.
            self.tick_marker = self.progress_marker;
            self.tick_retries = 0;
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            return TxTick::Idle;
        }
        // SIM-FIND-13-S3: not a single REQ for the whole time (`status` stayed
        // `ADVERTISED`) ⇒ the announcement itself never reached the receiver. There is
        // nobody to re-request it: the receiver is born from the advertisement, and until then
        // the Resource's ARQ does not exist. We repeat the ADV, as `Resource.py` does.
        if self.status == STATUS_ADVERTISED {
            self.adv_retries += 1;
            if self.adv_retries > MAX_ADV_RETRIES {
                self.status = STATUS_FAILED;
                return TxTick::Failed;
            }
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            self.tick_marker = self.progress_marker;
            return TxTick::Readvertise;
        }
        self.tick_retries += 1;
        if self.tick_retries > MAX_RETRIES {
            self.status = STATUS_FAILED;
            return TxTick::Failed;
        }
        // `RES-SENDER-WINDOWS-CONSTANT-TOO`: the window of each next unanswered
        // attempt is longer than the previous one by `PER_RETRY_DELAY` — the same increment as
        // on the receiver (`receiver.rs`, `RES-RETRY-NO-BACKOFF`). In RNS, on this
        // side, the back-off is paid as one sum within the wait horizon
        // (`Resource.py:631-632`: `max_wait = rtt*timeout_factor*max_retries +
        // sender_grace_time + max_extra_wait`); we wait in windows, so the same
        // sum is spread over them as terms — the total matches
        // `MAX_EXTRA_WAIT`, from which `MAX_PART_RTX_TIMEOUT` is already derived,
        // so the whole cycle still fits before the Link's death.
        // The `STATUS_ADVERTISED` branch above does NOT get the back-off on purpose: in RNS the
        // repeat window of the announcement is constant (`Resource.py:576`,
        // `adv_sent + timeout + PROCESSING_GRACE`).
        self.tick_deadline =
            Some(now + self.part_rtx_timeout + retry_extra_wait(self.tick_retries));
        self.tick_marker = self.progress_marker;
        // PKT-F1: the parts were handed out entirely, and there is no confirmation. We knock
        // with the last part — a receiver in TIME_WAIT re-sends the proof; a dead one stays silent.
        if self.status == STATUS_AWAITING_PROOF && self.proof_knocks < self.proof_knock_cap {
            if let Some(last) = self.parts.last() {
                self.proof_knocks += 1;
                return TxTick::KnockProof(last.data.clone());
            }
        }
        TxTick::Idle
    }

    /// Send progress `[0.0,1.0]` (`get_segment_progress` initiator).
    pub fn progress(&self) -> f64 {
        if self.parts.is_empty() {
            return 1.0;
        }
        (self.sent_parts as f64 / self.parts.len() as f64).min(1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receiver::{AssembleOutcome, PartOutcome, ResourceReceiver};
    use min_packet::resource::unpack_resource_req;

    fn identity(b: &[u8]) -> Vec<u8> {
        b.to_vec()
    }

    /// Sans-io sender↔R2-receiver end-to-end round-trip (the pattern of
    /// Buffer 60 KB). Driver loop: receiver REQ → sender parts/HMU → …
    /// → receiver parts/HMU → … → assemble → proof → sender COMPLETE.
    fn roundtrip(payload: &[u8], compressed: bool, stream: &[u8]) {
        let sdu = crate::consts::SDU; // the working sdu of a Min↔Min Link
        let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
        // collision guard: pick resource_random (driver retry, as
        // python regenerate `:457-460`) — deterministically.
        let mut sender = None;
        let mut adv = None;
        for seed in 0u8..16 {
            let rr = [seed, 0x5A, 0xC3, 0x0F];
            match ResourceSender::new(
                payload, stream, compressed, &prefix_r, &rr, sdu, None, identity,
            ) {
                Ok((s, a)) => {
                    sender = Some(s);
                    adv = Some(a);
                    break;
                }
                Err(SenderError::MapHashCollision) => continue,
                Err(e) => panic!("sender::new: {e:?}"),
            }
        }
        let mut sender = sender.expect("no collision-free resource_random in 16 tries");
        let adv = adv.unwrap();

        // Faithful wire path: the advertisement travels as `pack(0)` (only the
        // segment-0 hashmap = the first HASHMAP_MAX_LEN hashes) → `unpack`
        // → `accept`. This tests the R1 codec end-to-end AND starts the
        // real HMU-continuation handshake (the receiver does NOT have the whole
        // map at once). Passing the in-memory `adv` (m=full) would be
        // unrealistic and would mask the HMU path.
        let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
        let mut rx = ResourceReceiver::accept(&wire, sdu).expect("accept");

        let mut assembled = None;
        for _round in 0..2_000_000 {
            let Some(req_bytes) = rx.take_request() else {
                break;
            };
            let req = unpack_resource_req(&req_bytes).expect("decode REQ");
            let act = sender.on_request(&req);
            if let Some(hmu) = &act.hmu {
                // driver: unpack the HMU → receiver.on_hashmap_update
                let (_h, seg, hm) = min_packet::resource::unpack_resource_hmu(hmu).expect("hmu");
                rx.on_hashmap_update(seg, &hm);
            }
            let mut ready = false;
            for p in &act.parts {
                if rx.on_part(p) == PartOutcome::ReadyToAssemble {
                    ready = true;
                }
            }
            if ready {
                match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                    AssembleOutcome::Complete(a) => {
                        assembled = Some(a);
                        break;
                    }
                    AssembleOutcome::Corrupt => panic!("corrupt round-trip"),
                }
            }
        }
        let a = assembled.expect("transfer did not converge (loop exhausted)");
        assert_eq!(a.data, payload, "round-trip payload byte-exact");
        // proof → sender COMPLETE
        assert!(sender.on_proof(&a.proof_payload), "proof must validate");
        assert!(sender.is_complete());
        assert_eq!(sender.progress(), 1.0);
    }

    #[test]
    fn roundtrip_small_single_adv() {
        let payload: Vec<u8> = (0..500u32).map(|x| (x % 251) as u8).collect();
        roundtrip(&payload, false, &payload);
    }

    #[test]
    fn roundtrip_1mb_hmu_continuation() {
        // 1 MB → ~2433 parts ≫ HASHMAP_MAX_LEN(74) ⇒ dozens of HMU
        // continuations (advisor: "internal round-trip 1 MB,
        // pattern Buffer 60 KB"). A LCG "random" payload (incompressible,
        // one logical section, ≤ MAX_EFFICIENT_SIZE).
        let mut payload = vec![0u8; 1_000_000];
        let mut s: u32 = 0x12345678;
        for b in payload.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (s >> 24) as u8;
        }
        roundtrip(&payload, false, &payload);
    }

    /// RESOURCE-RETRY: the peer is silent (no REQ at all / the proof was lost) →
    /// `tick` exhausts `MAX_RETRIES` and marks the send as failed
    /// (`TxTick::Failed` + `is_failed`). Removes the eternal hang
    /// `AWAITING_PROOF`.
    #[test]
    fn sender_tick_fails_when_peer_silent() {
        let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
        let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
        let mut sender = None;
        for seed in 0u8..16 {
            let rr = [seed, 0x5A, 0xC3, 0x0F];
            if let Ok((s, _a)) = ResourceSender::new(
                &payload,
                &payload,
                false,
                &prefix_r,
                &rr,
                crate::consts::SDU,
                None,
                identity,
            ) {
                sender = Some(s);
                break;
            }
        }
        let mut sender = sender.expect("collision-free sender");
        let mut now = 0.0;
        let mut failed = false;
        for _ in 0..(crate::consts::MAX_RETRIES as usize + 3) {
            if sender.tick(now) == TxTick::Failed {
                failed = true;
                break;
            }
            now += crate::consts::PART_RTX_TIMEOUT + 0.5;
        }
        assert!(failed, "sender must fail when the peer is silent");
        assert!(sender.is_failed());
        // Idempotency: any further tick stays Idle (no repeated Failed).
        assert_eq!(sender.tick(now + 100.0), TxTick::Idle);
    }

    /// AUDIT-4: `FAILED` is terminal. A late REQ does not revive the
    /// transfer (the driver already reported `Failed` upward), and a late
    /// proof does not turn it into `COMPLETE`.
    #[test]
    fn a_failed_sender_stays_failed() {
        let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
        let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
        let mut sender = (0u8..16)
            .find_map(|seed| {
                ResourceSender::new(
                    &payload,
                    &payload,
                    false,
                    &prefix_r,
                    &[seed, 0x5A, 0xC3, 0x0F],
                    crate::consts::SDU,
                    None,
                    identity,
                )
                .ok()
                .map(|(s, _a)| s)
            })
            .expect("collision-free sender");
        let mut now = 0.0;
        while sender.tick(now) != TxTick::Failed {
            now += crate::consts::PART_RTX_TIMEOUT + 0.5;
        }
        let req = min_packet::resource::ResourceReq {
            wants_more_hashmap: false,
            last_map_hash: None,
            hash: sender.hash.clone(),
            requested_hashes: sender.parts[0].map_hash.to_vec(),
        };
        let actions = sender.on_request(&req);
        assert!(actions.parts.is_empty(), "a failed transfer serves nothing");
        assert!(sender.is_failed());
        let mut proof = vec![0u8; 32];
        proof.extend_from_slice(&sender.expected_proof);
        assert!(!sender.on_proof(&proof));
        assert!(sender.is_failed());
        assert!(!sender.is_complete());
    }

    /// Multi-part scene: a sender + a receiver that accepted the advertisement.
    /// The payload is definitely larger than the window, so after the first REQ there remain
    /// parts not yet handed out (the transfer does NOT go to `AWAITING_PROOF`).
    fn multipart_scene() -> (ResourceSender, ResourceReceiver) {
        use min_packet::resource::ResourceAdvertisement;
        // >= COLLISION_GUARD_SIZE parts: the scene must reach the guard band,
        // otherwise there is nothing to tell the window ceiling apart by.
        let mut payload = vec![0u8; 130_000];
        let mut st: u32 = 0x0C0FFEE1;
        for b in payload.iter_mut() {
            st = st.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (st >> 24) as u8;
        }
        let mut built = None;
        for seed in 0u8..16 {
            if let Ok(pair) = ResourceSender::new(
                &payload,
                &payload,
                false,
                &[0xA1, 0xA2, 0xA3, 0xA4],
                &[seed, 0x5A, 0xC3, 0x0F],
                crate::consts::SDU,
                None,
                identity,
            ) {
                built = Some(pair);
                break;
            }
        }
        let (sender, adv) = built.expect("collision-free sender");
        let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
        let rx = ResourceReceiver::accept(&wire, crate::consts::SDU).expect("accept");
        (sender, rx)
    }

    /// `RES-REQ-REPLAY-AMPLIFIES-EGRESS`, first half: **repeating the same
    /// REQ no longer moves the failure clock.**
    ///
    /// Earlier, `progress_marker` grew on every REQ, `tick` saw the growth and zeroed
    /// `tick_retries` ⇒ repeating a REQ cancelled the `MAX_RETRIES` safeguard, and the
    /// sender lived (and answered with parts) for an unbounded time.
    ///
    /// The control arm below is a receiver that MOVES: it must survive the same horizon,
    /// otherwise the test would guard "any activity", not "absence of progress".
    #[test]
    fn a_replayed_request_no_longer_disarms_the_retry_fuse() {
        let (mut sender, mut rx) = multipart_scene();
        let req_bytes = rx.take_request().expect("first REQ");
        let req = unpack_resource_req(&req_bytes).expect("decode REQ");

        // The first REQ is real progress: the parts go out for the first time.
        let first = sender.on_request(&req);
        assert!(!first.parts.is_empty(), "first REQ must return the parts");
        assert!(!first.awaiting_proof, "resource not delivered in full");

        // After that, the BYTE-FOR-BYTE same REQ in every silence window.
        let mut now = 0.0f64;
        let mut replays = 0usize;
        let mut replay_egress = 0usize;
        let mut failed = false;
        for _ in 0..(MAX_RETRIES as usize + 4) {
            let act = sender.on_request(&req);
            replays += 1;
            replay_egress += act.parts.iter().map(|p| p.len()).sum::<usize>();
            if sender.tick(now) == TxTick::Failed {
                failed = true;
                break;
            }
            // The silence window grows (`RES-SENDER-WINDOWS-CONSTANT-TOO`), so
            // the step is taken by the LONGEST window of the cycle, not by the base one:
            // with the base one, the tick would stop reaching the deadline from the third attempt
            // and the arm would turn red on its own grid, not on the safeguard.
            now += PART_RTX_TIMEOUT + retry_extra_wait(MAX_RETRIES) + 0.5;
        }
        assert!(
            failed,
            "a repeated REQ must leave the fuse armed (replays {replays}, up to {now} s)"
        );
        assert!(
            replays >= MAX_RETRIES as usize,
            "execution note: path traversed {replays} times, not skipped"
        );
        // The amplification remains (ARQ is like that by nature), but it is BOUNDED
        // by the failure horizon, not unbounded.
        assert!(
            replay_egress > 0,
            "a repeat is still served: this is the normal loss recovery"
        );

        // ── Control arm: a receiver that moves lives on. ──
        let (mut sender, mut rx) = multipart_scene();
        let mut now = 0.0f64;
        let mut rounds = 0usize;
        for _ in 0..(MAX_RETRIES as usize + 4) {
            let Some(bytes) = rx.take_request() else {
                break;
            };
            let req = unpack_resource_req(&bytes).expect("decode REQ");
            let act = sender.on_request(&req);
            for p in &act.parts {
                rx.on_part(p);
            }
            if let Some(hmu) = act.hmu {
                let (_h, seg, map) =
                    min_packet::resource::unpack_resource_hmu(&hmu).expect("decode HMU");
                rx.on_hashmap_update(seg, &map);
            }
            rounds += 1;
            assert_ne!(
                sender.tick(now),
                TxTick::Failed,
                "a live transfer must not fall over at {now} s (round {rounds})"
            );
            now += PART_RTX_TIMEOUT + 0.5;
            if act.awaiting_proof {
                break;
            }
        }
        assert!(
            rounds >= 2,
            "execution note: control arm went through {rounds} rounds"
        );
    }

    /// `RES-REQ-REPLAY-AMPLIFIES-EGRESS`, second half: **the response to one
    /// REQ is bounded by the receiver's window, not by the guard band.**
    ///
    /// Backlog measurement: 929 B REQ → 92 736 B of response = 224 parts, the whole
    /// `COLLISION_GUARD_SIZE` band. An honest receiver never asks for that much —
    /// its window is clamped to `WINDOW_MAX` = 75.
    #[test]
    fn one_request_cannot_pull_more_than_the_window() {
        let (mut sender, _rx) = multipart_scene();

        // A hostile REQ: the whole guard band at once. The hashes come from the sender's own
        // map — otherwise the request would match nothing and the scene
        // would distinguish nothing.
        let greedy: Vec<u8> = sender.hashmap[..COLLISION_GUARD_SIZE * MAPHASH_LEN].to_vec();
        let asked = greedy.len() / MAPHASH_LEN;
        assert_eq!(
            asked, COLLISION_GUARD_SIZE,
            "scene: we request the whole band"
        );

        let act = sender.on_request(&ResourceReq {
            wants_more_hashmap: false,
            last_map_hash: None,
            hash: sender.hash.clone(),
            requested_hashes: greedy,
        });
        assert!(
            act.parts.len() <= WINDOW_MAX,
            "answer of {} parts to request {asked}: window {WINDOW_MAX} did not hold",
            act.parts.len()
        );
        assert_eq!(
            act.parts.len(),
            WINDOW_MAX,
            "and it must be exactly the window: less would mean the scene did not reach the ceiling"
        );
        // Discriminator: before the fix the same request pulled the whole band. The check
        // is compile-time — the quantities are constant, and an arm without the inequality
        // would guard nothing.
        const _: () = assert!(COLLISION_GUARD_SIZE > WINDOW_MAX);
    }

    /// A sender that has handed out ALL parts (`AWAITING_PROOF`), with a knock cap
    /// `cap`. One part (payload < SDU) — a `map_hash` collision is impossible,
    /// so `resource_random` is fixed.
    fn sender_awaiting_proof(cap: u32) -> ResourceSender {
        use min_packet::resource::ResourceAdvertisement;
        let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
        let (mut sender, adv) = ResourceSender::new(
            &payload,
            &payload,
            false,
            &[0xA1, 0xA2, 0xA3, 0xA4],
            &[0x11, 0x5A, 0xC3, 0x0F],
            crate::consts::SDU,
            None,
            identity,
        )
        .expect("sender::new");
        sender.set_proof_knock_cap(cap);
        let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
        let mut rx = ResourceReceiver::accept(&wire, crate::consts::SDU).expect("accept");
        let req = unpack_resource_req(&rx.take_request().expect("first REQ")).expect("decode REQ");
        let act = sender.on_request(&req);
        assert!(act.awaiting_proof, "one part ⇒ AWAITING_PROOF immediately");
        sender
    }

    /// `PKT-F1`: the cost of a lost `RESOURCE_PRF` — and the fact that knocking does not change it.
    ///
    /// The pin is on a NUMBER, not on "long": with a driver whose period is
    /// `Resource.WATCHDOG_MAX_SLEEP` (1 s), a sender that has handed out all parts
    /// declares failure at **174 s**. All that time the receiver ALREADY holds
    /// the data.
    ///
    /// ⚠️ The number is recounted, not adjusted: before `RES-SENDER-WINDOWS-
    /// CONSTANT-TOO` the silence windows were constant and gave
    /// `(MAX_RETRIES+1) * PART_RTX_TIMEOUT` = 102 s; now each next one is
    /// longer by `PER_RETRY_DELAY`, and the continuous ideal is `102 + MAX_EXTRA_WAIT`
    /// = 170 s. The measured 174 s is the ideal plus rounding to the driver's
    /// grid: the deadlines of odd attempts fall on half a second, while the tick
    /// runs once a second. Therefore the pin is double: a literal tripwire and the frame
    /// `[ideal, ideal + MAX_RETRIES * WATCHDOG_MAX_SLEEP)`, which explains the
    /// difference. The earlier estimate said "≈96 s" = `MAX_RETRIES * PART_RTX_TIMEOUT`, without
    /// the first window.
    ///
    /// The second half of the test is the counterfactual invariant: knocks ride INSIDE the same
    /// silence windows, so the failure moment must coincide with the `cap = 0` arm.
    /// If they diverge, the "enabled vs disabled" measurement would be measuring two
    /// changes at once.
    #[test]
    fn knocks_ride_inside_the_same_silence_windows() {
        /// The failure second and the number of knocks on the way, with a tick once a second.
        fn death_at(cap: u32) -> (f64, usize) {
            let mut sender = sender_awaiting_proof(cap);
            let mut knocks = 0usize;
            let mut now = 0.0f64;
            for _ in 0..1000 {
                match sender.tick(now) {
                    TxTick::Failed => return (now, knocks),
                    TxTick::KnockProof(part) => {
                        assert!(!part.is_empty(), "a knock is a part, not a dummy");
                        knocks += 1;
                    }
                    TxTick::Readvertise => panic!("in AWAITING_PROOF a repeated ADV is pointless"),
                    TxTick::Idle => {}
                }
                now += crate::consts::WATCHDOG_MAX_SLEEP;
            }
            panic!("the sender did not fail within 1000 ticks");
        }

        let (off_at, off_knocks) = death_at(0);
        let (on_at, on_knocks) = death_at(crate::consts::MAX_PROOF_KNOCKS);

        assert_eq!(
            off_knocks, 0,
            "cap=0 — the mechanism is absent entirely (counterfactual)"
        );
        assert_eq!(
            on_knocks,
            crate::consts::MAX_PROOF_KNOCKS as usize,
            "knocks exactly at the ceiling"
        );
        assert_eq!(
            on_at, off_at,
            "a knock must not shift the moment of refusal — otherwise the measurement measures two edits"
        );
        let ideal = crate::consts::PART_RTX_TIMEOUT * (MAX_RETRIES + 1) as f64
            + crate::consts::MAX_EXTRA_WAIT;
        assert_eq!(
            ideal, 170.0,
            "continuous ideal: silence windows plus their rollback"
        );
        assert_eq!(
            off_at, 174.0,
            "the cost of a one-off proof on the driver grid"
        );
        assert!(
            ideal <= off_at
                && off_at < ideal + MAX_RETRIES as f64 * crate::consts::WATCHDOG_MAX_SLEEP,
            "{off_at} must be the ideal {ideal} plus rounding to the grid, no more"
        );
    }

    /// `PKT-F1`: the knock is the LAST part, and it is the same from knock to
    /// knock. The receiver side rests on exactly this: it keeps the `map_hash`
    /// of exactly one part, not the whole map.
    #[test]
    fn knock_is_always_the_last_part() {
        let mut sender = sender_awaiting_proof(crate::consts::MAX_PROOF_KNOCKS);
        let expected = sender.parts.last().expect("part is present").data.clone();
        let mut now = 0.0f64;
        let mut seen = 0usize;
        while seen < crate::consts::MAX_PROOF_KNOCKS as usize {
            if let TxTick::KnockProof(part) = sender.tick(now) {
                assert_eq!(part, expected, "knocking with the last part");
                seen += 1;
            }
            now += crate::consts::WATCHDOG_MAX_SLEEP;
            assert!(now < 1000.0, "knocks did not arrive");
        }
    }

    /// `RES-SENDER-WINDOWS-CONSTANT-TOO`: the SENDER's silence windows grow —
    /// like the receiver's (`RES-RETRY-NO-BACKOFF`, `receiver.rs:883`).
    ///
    /// The measurement is on the MECHANISM (the length of each window), not on the total
    /// failure moment: the total also depends on the driver's grid, and a red arm
    /// on it would not tell "the windows do not grow" from "the tick is coarser than the window".
    /// The `PKT-F1` knocks here are just an observable mark of the window start: they
    /// ride INSIDE the silence windows and have no timers of their own.
    ///
    /// BEFORE the fix all three windows were `PART_RTX_TIMEOUT` = 6.0 s;
    /// AFTER — 6.5 / 7.0 / 7.5 s.
    #[test]
    fn sender_silence_windows_back_off_like_the_receiver() {
        /// Driver step. It divides both [`crate::consts::PART_RTX_TIMEOUT`] (6.0) and
        /// [`crate::consts::PER_RETRY_DELAY`] (0.5) ⇒ the tick lands exactly on
        /// the deadline, and the measurement does not depend on the grid.
        const STEP: f64 = 0.5;

        let mut sender = sender_awaiting_proof(crate::consts::MAX_PROOF_KNOCKS);
        let mut knock_at: Vec<f64> = Vec::new();
        let mut now = 0.0f64;
        let mut ticks = 0usize;
        while knock_at.len() < crate::consts::MAX_PROOF_KNOCKS as usize {
            if let TxTick::KnockProof(_) = sender.tick(now) {
                knock_at.push(now);
            }
            now += STEP;
            ticks += 1;
            assert!(
                ticks < 1000,
                "the sender did not knock out within 1000 ticks"
            );
        }
        assert_eq!(
            knock_at.len(),
            crate::consts::MAX_PROOF_KNOCKS as usize,
            "execution note: marks removed {} over {ticks} ticks",
            knock_at.len()
        );

        let windows: Vec<f64> = knock_at.windows(2).map(|w| w[1] - w[0]).collect();
        let expected: Vec<f64> = (1..crate::consts::MAX_PROOF_KNOCKS)
            .map(|r| crate::consts::PART_RTX_TIMEOUT + crate::consts::retry_extra_wait(r))
            .collect();
        assert_eq!(
            windows, expected,
            "each next window is longer than the previous one by PER_RETRY_DELAY"
        );
        // Control: constant windows would give exactly [6.0, 6.0, 6.0] — the arm
        // must tell them apart, otherwise it would be green before the fix too.
        assert_ne!(
            windows,
            vec![crate::consts::PART_RTX_TIMEOUT; windows.len()],
            "discriminator alive: windows are not constant"
        );
    }
}
