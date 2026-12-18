// SPDX-License-Identifier: Apache-2.0
//! Pinned anchors and state-machine constants of `Resource`.
//!
//! All values are derived from `python-rns/RNS/Resource.py` (1.2.5)
//! **as constants, NOT at runtime** — the lesson of `MAX_DATA_LEN` (Buffer S4b):
//! the slicing of parts and the hashmap depend on `sdu`; a runtime derivation would
//! make the golden vectors non-deterministic. The derivation is written here once and
//! reviewed once (anti-drift).
//!
//! Wire-codec constants (`MAPHASH_LEN`, `RANDOM_HASH_SIZE`,
//! `ADV_OVERHEAD`, `HASHMAP_MAX_LEN`, `COLLISION_GUARD_SIZE`,
//! flag bits) live in the layer below — `min_packet::resource` (mirrors
//! `channel`↔`min-channel`); here there is only the state machine.
//!
//! `RES-DEAD-CONSTS-UNMARKED`. Some anchors are transcribed IN FULL, and some of this whole
//! has no consumers. Without a marker such a constant reads as
//! "unfinished, someone lost the mechanism" — and gets reopened by every
//! new review pass. That is why each such constant carries a one-line
//! `⚠️ DEAD CONST` marker, and the list of marked names is guarded by
//! `every_transcribed_dead_const_carries_its_marker` together with their count.
//!
//! Measured 2026-09-01, `grep -rn '\bNAME\b' --include='*.rs' crates/` minus its
//! own file: 49 `pub const`/`pub fn` were reviewed, and 13 of them had zero consumers
//! across the whole tree (plus `STATUS_NONE`, whose only consumer is the equally dead
//! `STATUS_REJECTED`).

// ───────────────────────── SDU derivation ──────────────────────────
// python-rns constants (fixed by greps 2026-05-18):
//   Reticulum.MTU              = 500
//   Reticulum.TRUNCATED_HASHLENGTH = 128  → //8 = 16 bytes
//   Reticulum.HEADER_MINSIZE   = 2+1+16*1 = 19
//   Reticulum.HEADER_MAXSIZE   = 2+1+16*2 = 35
//   Reticulum.IFAC_MIN_SIZE    = 1
//   Reticulum.MDU              = 500-35-1 = 464
//   Identity.HASHLENGTH        = 256      → //8 = 32 bytes (SHA-256)
//   Identity.TOKEN_OVERHEAD    = 48  (iv16 + hmac32)
//   Identity.AES128_BLOCKSIZE  = 16
//   Packet.MDU                 = Reticulum.MDU = 464  (= Resource.SDU default)
//   Link.MDU = floor((500-1-19-48)/16)*16 - 1
//            = floor(432/16)*16 - 1 = 27*16 - 1 = 431
//            (checked against Buffer S4b: "Link.MDU 431")
//
// `Resource.SDU = RNS.Packet.MDU = 464` — the class default.
// Instance: `self.sdu = link.mtu-HEADER_MAXSIZE-IFAC_MIN_SIZE` if
// `link.mtu`, otherwise `link.mdu or Resource.SDU`. For a Min↔Min Link
// `link.mtu=None`, `link.mdu=431` ⇒ **sdu = 431**.

/// The class default `Resource.SDU = RNS.Packet.MDU` (when there is no Link).
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const SDU_DEFAULT: usize = 464;

/// The divisor from which [`MAX_PARTS`] is computed.
///
/// `RES-INCOMING-UNCAPPED`: earlier the doc comment here promised "Enforced
/// before buffer allocation to bound `total_parts`" — and that was not true.
/// `ResourceReceiver::accept` checks only `sdu == 0`; `SDU_MIN`
/// lives only as the divisor in [`MAX_PARTS`], and there is no enforcement
/// anywhere.
///
/// It is neither necessary to introduce it nor is it a deferral: `sdu` comes from
/// the caller (Link MDU), not from the advertisement, so an adversary does not
/// control it, and the sans-io API is legitimately used with a small `sdu`
/// (a unit test with `sdu = 4`). There is nothing to guard here — what must be guarded is `adv.t`,
/// see [`MAX_TRANSFER_SIZE`].
pub const SDU_MIN: usize = 64;

/// Hard cap on `total_parts` derived from advertisement fields.
/// `MAX_TRANSFER_SIZE / SDU_MIN` = upper bound when both caps are applied.
/// Allocating beyond this before any byte arrives enables OOM on constrained
/// devices (Android); advertisements exceeding this cap are rejected.
///
/// `RES-INCOMING-UNCAPPED`: this is a **secondary** guard, and it was deliberately
/// left wide. The primary one is [`MAX_TRANSFER_SIZE`] on `adv.t`, and it is tight:
/// with the working [`SDU`] = 438 the honest maximum is 2395 parts, while here it is
/// 16 385. The 6.8× difference is not a defect but a separation of roles: `sdu` does
/// NOT come from the advertisement but from the caller (Link MDU), so an adversary does not
/// control it. `MAX_PARTS` guards not against an adversary but against incorrect use of the
/// sans-io API — a call with a tiny `sdu`, under which a bounded `t` would still give an
/// enormous slicing.
pub const MAX_PARTS: usize = MAX_TRANSFER_SIZE / SDU_MIN;

/// `RES-INCOMING-UNCAPPED`: the `adv.t` ceiling — the declared size of ONE
/// incoming Resource.
///
/// Setting it equal to [`MAX_EFFICIENT_SIZE`] is a mistake, and an expensive one: the sender's
/// segmentation looks at `original.len()` (`sender.rs`), while the advertisement
/// carries `t = stream.len()`, that is, the ALREADY encrypted stream. The quantities differ,
/// and our own honest maximum would be rejected exactly at the boundary
/// — with the symptom "large attachments do not arrive" and without any reason
/// to suspect the cap.
///
/// Therefore the ceiling = the payload plus everything the stream accumulates on top of
/// it: [`STREAM_OVERHEAD_MAX`].
pub const MAX_TRANSFER_SIZE: usize = MAX_EFFICIENT_SIZE + STREAM_OVERHEAD_MAX;

/// The most a Resource stream adds on top of its payload: the 4-byte
/// `prefix_random`. The stream cipher (`min_crypto::xor_resource_stream`)
/// adds nothing.
///
/// This is NOT the proof: `the_largest_honest_transfer_is_still_accepted`
/// builds a sender exactly at the boundary with the real stream cipher and
/// requires the receiver to accept it. If the stream ever grows, that unit
/// goes red, not the project.
pub const STREAM_OVERHEAD_MAX: usize = min_packet::resource::RANDOM_HASH_SIZE;

/// The working `sdu` for a Min↔Min Link. The anchor of part slicing:
/// `data[i*SDU..(i+1)*SDU]`, `total_parts = ceil(size/SDU)`.
///
/// `PKT-F12b`: **431 is an RNS number, not ours**, and keeping it was
/// a direct mistake. The derivation above assumes a 16-byte address and
/// AES-CBC block alignment; we have a 24-byte address and XChaCha20-Poly1305 without
/// alignment, so our own budget is `min_packet::mtu::LINK_MDU`
/// = 414. A (HEADER_1) part of 431 still fit, with 8 bytes to spare, but the
/// **relayed one gave 516 > MTU 500**: a transit node appends
/// `transport_id`, and on the very first relay the part went beyond the frame.
///
/// What is NOT derived from this number, contrary to the backlog entry:
/// `min_packet::resource::HASHMAP_MAX_LEN` (74) and `min_channel` `MAX_DATA_LEN`
/// (423) are literals pinned against python-rns. There was nothing to decouple:
/// the derivation from 431 lived only in their doc comments; those were corrected so that
/// the next reader does not "fix" the discrepancy back.
pub const SDU: usize = min_packet::mtu::LINK_MDU;

// ───────────────────── Window (Resource.py:57-99) ─────────────────
/// `WINDOW` — the starting window size.
pub const WINDOW: usize = 4;
/// `WINDOW_MIN` — the absolute minimum of the window.
pub const WINDOW_MIN: usize = 2;
/// `WINDOW_MAX_SLOW` — the maximum for slow links. TASK-796: 20, not RNS's
/// 10, so a clean round's doubling (TASK-793) goes past 10 below the fast
/// rate: on the speed bench (`transfer_speed_sim`, plan
/// `transfer-speed-2026-12.md` §1) mixed 8 MiB −4 %, Wi-Fi 8 MiB −1 %, no
/// cell slower.
pub const WINDOW_MAX_SLOW: usize = 20;
/// `WINDOW_MAX_VERY_SLOW` — the maximum for very slow links.
pub const WINDOW_MAX_VERY_SLOW: usize = 4;
/// `WINDOW_MAX_FAST` — the maximum for fast links.
pub const WINDOW_MAX_FAST: usize = 75;
/// `WINDOW_MAX = WINDOW_MAX_FAST` — the global maximum (for maps/guards).
pub const WINDOW_MAX: usize = WINDOW_MAX_FAST;
/// `FAST_RATE_THRESHOLD` — fast rounds in a row before the fast tier. RNS
/// derives it as `WINDOW_MAX_SLOW - WINDOW - 2` = `10-4-2 = 4`; TASK-796
/// takes 2: on the speed bench (`transfer_speed_sim`, plan
/// `transfer-speed-2026-12.md` §1) 1 MiB on a wire is ~9 % faster and no
/// cell is slower.
pub const FAST_RATE_THRESHOLD: usize = 2;
/// `VERY_SLOW_RATE_THRESHOLD`.
pub const VERY_SLOW_RATE_THRESHOLD: usize = 2;
/// `WINDOW_FLEXIBILITY` — the minimum window flexibility.
pub const WINDOW_FLEXIBILITY: usize = 4;
/// TASK-437: how many of a round's parts must be in after a hole before the
/// round's last part asks for it again without waiting for the part timeout.
/// Not in RNS. Two, so a single part overtaking the ones before it (a short
/// last part on a wire that times a packet by its size) is not read as loss.
pub const EARLY_REQUEST_PASSED_PARTS: usize = 2;

/// `RATE_FAST = (50*1000)/8` bytes/s (50 Kbps).
pub const RATE_FAST: f64 = (50.0 * 1000.0) / 8.0;
/// `RATE_VERY_SLOW = (2*1000)/8` bytes/s (2 Kbps).
pub const RATE_VERY_SLOW: f64 = (2.0 * 1000.0) / 8.0;

// ──────────────── Sizes/timeouts (Resource.py:116-137) ──────────
/// `MAX_EFFICIENT_SIZE = 1*1024*1024 - 1` — the segmentation threshold
/// (cap 0xFFFFFF per segment in the advertisement).
pub const MAX_EFFICIENT_SIZE: usize = 1024 * 1024 - 1;
/// `METADATA_MAX_SIZE = 16*1024*1024 - 1`.
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const METADATA_MAX_SIZE: usize = 16 * 1024 * 1024 - 1;
/// `AUTO_COMPRESS_MAX_SIZE = 64*1024*1024`.
///
/// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: this is the **sender's**
/// gate (compress or not, [`crate::compress::auto_compress`]), and it cannot be the
/// decompression ceiling — for the receiving side it is 64 times wider than
/// the sender's own invariant [`MAX_EFFICIENT_SIZE`]. The receive
/// ceiling is computed by [`decompress_ceiling`].
pub const AUTO_COMPRESS_MAX_SIZE: usize = 64 * 1024 * 1024;

/// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: how many bytes the decompressed
/// stream legitimately accumulates ON TOP OF the declared `adv.d`.
///
/// `d` is the data size plus metadata (`Resource.py:283`
/// `total_size = data_size + metadata_size`), but NOT the 3-byte metadata
/// length prefix, which the receiver strips in `assemble` before parsing.
/// Three bytes is the entire difference, and it is named here instead of hidden in `+ 3`.
pub const DECOMPRESS_CEILING_SLACK: usize = 3;

/// The decompression ceiling of one incoming segment, `RES-DECOMPRESS-CEILING-
/// IGNORES-DECLARED-SIZE`.
///
/// It is computed from the **declared** size (`adv.d`), not from the sender-side
/// constant: an honest stream expands to exactly `d` bytes (plus
/// [`DECOMPRESS_CEILING_SLACK`]), and anything beyond that is a bomb. The second arm is the
/// clamp to [`MAX_EFFICIENT_SIZE`]: `d` also comes from the adversary, and without the
/// clamp, "a ceiling from the declared size" would again become unbounded.
///
/// Measurement before the fix (backlog entry): declared 8 213 B, RSS +74 MB, ≈9 200×.
pub fn decompress_ceiling(declared_data_size: usize) -> usize {
    declared_data_size
        .min(MAX_EFFICIENT_SIZE)
        .saturating_add(DECOMPRESS_CEILING_SLACK)
}

/// Largest zstd window (log2) the receiver accepts from a frame header
/// (TASK-325 F2). zstd reserves the window from the header before it decodes
/// a byte, and its default ceiling is 2^27 = 128 MiB. The sender writes a
/// single-segment frame whose window is the content size
/// ([`crate::compress::auto_compress`]), and an accepted segment is at most
/// [`decompress_ceiling`] bytes, so the smallest power of two above that
/// admits every honest frame.
pub const RESOURCE_WINDOW_LOG_MAX: u32 = 21;

const _: () =
    assert!(1usize << RESOURCE_WINDOW_LOG_MAX >= MAX_EFFICIENT_SIZE + DECOMPRESS_CEILING_SLACK);
const _: () = assert!(
    1usize << (RESOURCE_WINDOW_LOG_MAX - 1) < MAX_EFFICIENT_SIZE + DECOMPRESS_CEILING_SLACK
);

/// `RESPONSE_MAX_GRACE_TIME`, s. TASK-437 waited it out before a file
/// pull's request was asked again; TASK-822 asks after one part timeout
/// (`min_node::file_pull::reask_after`).
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const RESPONSE_MAX_GRACE_TIME: f64 = 10.0;

/// `PART_TIMEOUT_FACTOR`.
pub const PART_TIMEOUT_FACTOR: f64 = 4.0;
/// `PART_TIMEOUT_FACTOR_AFTER_RTT`.
pub const PART_TIMEOUT_FACTOR_AFTER_RTT: f64 = 2.0;
/// `PROOF_TIMEOUT_FACTOR`.
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const PROOF_TIMEOUT_FACTOR: f64 = 3.0;
/// `HMU_WAIT_FACTOR` — TASK-440: the receiver's part deadline while it waits
/// for a hashmap continuation (`Resource.py:600`).
pub const HMU_WAIT_FACTOR: f64 = 3.5;
/// `MAX_RETRIES`.
pub const MAX_RETRIES: u32 = 16;
/// `MAX_ADV_RETRIES`.
pub const MAX_ADV_RETRIES: u32 = 4;

/// `RESOURCE-RESERVE-UNBOUNDED`: how many times the sender serves ONE part
/// again after its first send, i.e. at most `1 + MAX_PART_RESENDS` serves of a
/// part over the life of a `ResourceSender`. A REQ asking past the cap gets
/// nothing for that part; the rest of the REQ is served as before.
///
/// Derived, not chosen. An honest receiver asks again for a missing part only
/// from its `tick`, once per silence window, and gives up after
/// [`MAX_RETRIES`] silent windows in a row. Within one streak it therefore asks
/// for a part at most `1 + MAX_RETRIES` times, and a part lost on every one of
/// those serves has already spent a whole receiver fuse. A lower cap would cut
/// inside that streak (a part delivered on the last retry would be refused); a
/// higher one only buys a replaying peer more egress.
///
/// Why a count and not the time fuse: the sender's [`MAX_RETRIES`] counts
/// silence WINDOWS, so a Link key holder replaying one REQ inside a window was
/// served on every replay — measured before the cap: 1 080 full serves of a
/// 17-part REQ, 7.6 MB for 7 KB asked, before the fuse fired. The count bounds
/// part egress to `1 + MAX_PART_RESENDS` times the resource, whatever the time.
pub const MAX_PART_RESENDS: u32 = MAX_RETRIES;

/// `RESOURCE-HMU-RESERVE-UNBOUNDED`: how many times the sender serves the HMU
/// of ONE hashmap segment again after its first serve, i.e. at most
/// `1 + MAX_HMU_RESENDS` HMUs of a segment over the life of a
/// `ResourceSender`. A REQ asking past the cap gets no HMU; its parts are
/// served as before.
///
/// Derived like [`MAX_PART_RESENDS`], from the honest receiver: it asks for
/// the continuation of a segment once from `request_next`, which then blocks
/// every further REQ on `waiting_for_hmu`, and again only from its `tick`,
/// once per silence window, giving up after [`MAX_RETRIES`] silent windows in
/// a row — at most `1 + MAX_RETRIES` asks within one streak. python-rns asks
/// the same way (`Resource.py:936`, `:625`); its sender has no count at all.
///
/// Why a count and not the time fuse: the fuse counts silence WINDOWS, so
/// the replay rate alone set the HMU count within its horizon. Measured
/// before the cap (`tests/hmu_resend_cap.rs`, tree `f4e0349c`): 60 REQs per
/// window alternating two `last_map_hash` values drew 6 000 HMUs, 1 998 000 B.
pub const MAX_HMU_RESENDS: u32 = MAX_RETRIES;

/// `PKT-F1`: how many times the sender in `AWAITING_PROOF` "knocks" by repeating
/// the last part, if the proof has not arrived.
///
/// The same as the number of advertisement retries (`MAX_ADV_RETRIES`), and for the same
/// reason: this is the cost of ONE lost control packet, not data ARQ.
/// More than that is no longer a repair of a one-off proof but paid noise in a scene
/// limited by the air (lesson `SIM-FIND-13-S3`).
pub const MAX_PROOF_KNOCKS: u32 = MAX_ADV_RETRIES;

/// `PKT-F1`: how long the receiver lives AFTER assembly, to answer the sender's
/// "knock" with a repeated proof (TIME_WAIT), s.
///
/// Derived from the knock rather than chosen: the last knock arrives in the
/// `MAX_PROOF_KNOCKS`-th window of silence, that is, no later than
/// `MAX_PROOF_KNOCKS * PART_RTX_TIMEOUT`; plus one window of slack for the coarseness
/// of the driver tick (`PKT-F7`: the tick period rounds the deadline UP).
pub const PROOF_ECHO_TIME_WAIT: f64 = PART_RTX_TIMEOUT * (MAX_PROOF_KNOCKS as f64 + 1.0);
/// `SENDER_GRACE_TIME`, s.
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const SENDER_GRACE_TIME: f64 = 10.0;
/// `PROCESSING_GRACE`, s.
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const PROCESSING_GRACE: f64 = 1.0;
/// `RETRY_GRACE_TIME`, s — TASK-440: the grace of the receiver's part
/// deadline (`Resource.py:604`). TASK-794, a deviation from RNS's 0.25 s:
/// a round whose tail is lost waits out the whole grace before the tail is
/// asked again, and on BLE that wait was a third of a transfer
/// (`plans/transfer-speed-2026-12.md` §3, §4.5: 0.1 s is 5–17 % faster on
/// BLE and the mixed path, at about 10 % more retransmits).
pub const RETRY_GRACE_TIME: f64 = 0.1;
/// `PER_RETRY_DELAY`, s — the step of the linear back-off of the retry window
/// (`RES-RETRY-NO-BACKOFF`). See [`retry_extra_wait`].
pub const PER_RETRY_DELAY: f64 = 0.5;
/// `WATCHDOG_MAX_SLEEP`, s.
pub const WATCHDOG_MAX_SLEEP: f64 = 1.0;

/// The RTT substitute for the sans-io `tick(now)` (bounded port).
///
/// python-rns derives the part/proof timeouts from the measured `link.rtt`
/// (`Resource.py:583`). Here this fixed RTT is the default until the driver
/// passes the measured link RTT (`ResourceSender::set_part_rtx_timeout`,
/// [`MIN_PART_RTX_TIMEOUT`]). We take a conservative fixed RTT and apply EXACTLY the same
/// python factors
/// (`PART_TIMEOUT_FACTOR`/`PROOF_TIMEOUT_FACTOR`), so that the retry windows are
/// derived from the reference, not invented. 1.5 s — above the typical
/// mesh RTT (LoRa/BLE), below the Link STALE (720 s) ⇒ the `MAX_RETRIES` cycle
/// (≈`PART_TIMEOUT_FACTOR*ASSUMED_RTT*MAX_RETRIES` = 96 s) fits
/// before teardown.
pub const ASSUMED_RTT: f64 = 1.5;

/// The timeout for waiting for parts before a re-request (receiver), and for the peer's silence
/// before failure (sender): `PART_TIMEOUT_FACTOR * ASSUMED_RTT` = 6.0 s.
pub const PART_RTX_TIMEOUT: f64 = PART_TIMEOUT_FACTOR * ASSUMED_RTT;

/// RNS-C2-S3b: the lower bound of the part timeout when the RTT is known. On a fast
/// link `PART_TIMEOUT_FACTOR_AFTER_RTT * rtt` can give too aggressive
/// a re-request (flood) — clamped from below. 1 s >> typical mesh RTT, << default 6 s.
pub const MIN_PART_RTX_TIMEOUT: f64 = 1.0;

/// The horizon past which the Link dies by itself: `Link.py::STALE_FACTOR *
/// KEEPALIVE_MAX` = `2 * 360` = 720 s of silence.
///
/// Transcribed from the same reference as everything else in this file
/// (the node layer has its own transcription — `min-node/src/link/state.rs`
/// `STALE_TIME`; the sans-io core cannot depend on the node crate, and a second
/// owner for the number is not created: the owner is python-rns).
pub const LINK_STALE_HORIZON: f64 = 720.0;

/// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: the upper clamp of the part-rtx
/// timeout.
///
/// Derived rather than chosen: the whole `MAX_RETRIES` cycle must fit before the Link's
/// death, otherwise the receiver waits for a retransmission over a channel that is already gone.
/// `720 / (16+1)` ≈ 42.35 s — an order of magnitude above any imaginable mesh RTT, and
/// at the same time a finite number.
///
/// Why at all: `rtt` arrives FROM THE PEER (`LRRTT`, `handlers.rs`), the gate there is
/// "any finite non-negative `f64`", and [`MIN_PART_RTX_TIMEOUT`] clamped
/// only from below. The peer could set an arbitrarily large timeout ⇒ a wedge of
/// the Resource transfer over this Link.
pub const MAX_PART_RTX_TIMEOUT: f64 =
    (LINK_STALE_HORIZON - MAX_EXTRA_WAIT) / (MAX_RETRIES as f64 + 1.0);

/// `RES-RETRY-NO-BACKOFF`: the total back-off over the whole `MAX_RETRIES` cycle.
///
/// Verbatim `Resource.py:631`: `sum([(r+1) * PER_RETRY_DELAY for r in
/// range(MAX_RETRIES)])` = `PER_RETRY_DELAY * n(n+1)/2` = 68 s. In RNS this
/// term is part of `max_wait` (`:632`) — that is, the back-off there is paid from the budget
/// EXPLICITLY, and does not silently eat the Link's horizon. [`MAX_PART_RTX_TIMEOUT`]
/// is derived with this sum subtracted for exactly this reason.
pub const MAX_EXTRA_WAIT: f64 =
    PER_RETRY_DELAY * (MAX_RETRIES as f64) * (MAX_RETRIES as f64 + 1.0) / 2.0;

/// `RES-RETRY-NO-BACKOFF`: the addition to the retry window after `retries` consecutive
/// unanswered windows — `Resource.py:596-597` (`extra_wait = retries_used *
/// PER_RETRY_DELAY`).
///
/// **Why the term is portable on its own.** The backlog entry deferred the back-off
/// on the grounds that "in RNS it is part of the sleep formula for EIFR/expected-ToF/
/// HMU-wait, which we did not port". The reference itself removes that argument:
/// `extra_wait` is computed as a SEPARATE line from a single `retries_used`
/// (`:596-597`) and is only ADDED to the base at `:604`/`:606`. Min's base is its
/// own — `part_rtx_timeout`, derived from the measured RTT
/// ([`part_rtx_timeout_for_rtt`]) — and the back-off adds to any base.
/// The second half of the port (accounting for [`MAX_EXTRA_WAIT`] in the budget) is done
/// where RNS does its own: in the window cap.
///
/// Why at all: without the back-off, a silent peer receives `MAX_RETRIES`
/// re-requests at an even pace. On a link that is down, these are `MAX_RETRIES`
/// pointless RESOURCE_REQs in a row at a constant rate — exactly
/// what the back-off protects against in ARQ.
pub fn retry_extra_wait(retries: u32) -> f64 {
    PER_RETRY_DELAY * f64::from(retries.min(MAX_RETRIES))
}

/// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: clamp the part-rtx timeout in
/// `[MIN_PART_RTX_TIMEOUT, MAX_PART_RTX_TIMEOUT]`.
///
/// The only door to `part_rtx_timeout` of both state machines: both
/// `ResourceSender::set_part_rtx_timeout` and `ResourceReceiver::
/// set_part_rtx_timeout` were a **bare assignment**, so the clamp
/// living only in [`part_rtx_timeout_for_rtt`] could be bypassed by one call
/// to the setter.
///
/// A non-number and infinity are sent to the conservative default: `f64::
/// clamp` lets NaN through unchanged, rather than to the boundary.
pub fn clamp_part_rtx_timeout(timeout: f64) -> f64 {
    if timeout.is_finite() {
        timeout.clamp(MIN_PART_RTX_TIMEOUT, MAX_PART_RTX_TIMEOUT)
    } else {
        PART_RTX_TIMEOUT
    }
}

/// RNS-C2-S3b: derive the part-rtx timeout from the measured link RTT (`Link.py`
/// `Resource.py:583` derivation). If the RTT is known → `PART_TIMEOUT_FACTOR_AFTER_RTT
/// * rtt` (RNS lowers the factor 4→2 after measurement), clamped by
/// [`clamp_part_rtx_timeout`]; unknown/invalid → the conservative
/// [`PART_RTX_TIMEOUT`] (= the prior behaviour, zero regression).
pub fn part_rtx_timeout_for_rtt(rtt: Option<f64>) -> f64 {
    match rtt {
        Some(r) if r.is_finite() && r > 0.0 => {
            clamp_part_rtx_timeout(PART_TIMEOUT_FACTOR_AFTER_RTT * r)
        }
        _ => PART_RTX_TIMEOUT,
    }
}

// ─────────────── HMU sentinel (Resource.py:139-140) ───────────────
// Canonically lives in `min_packet::resource` (the wire byte
// `request_data[0]` in RESOURCE_REQ) — the layer split; here it is a
// re-export for the SM code (a single source, DRY).
pub use min_packet::{HASHMAP_IS_EXHAUSTED, HASHMAP_IS_NOT_EXHAUSTED};

// ─────────────── Status codes (Resource.py:142-152) ────────────────
// Transcribed as `u8` (NOT an enum): `REJECTED == NONE == 0x00`
// (an alias), and the order matters for `status < ASSEMBLING` / `< COMPLETE`
// in the watchdog/cancel — the numeric monotonicity is preserved verbatim.
/// `NONE`.
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const STATUS_NONE: u8 = 0x00;
/// `QUEUED`.
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const STATUS_QUEUED: u8 = 0x01;
/// `ADVERTISED`.
pub const STATUS_ADVERTISED: u8 = 0x02;
/// `TRANSFERRING`.
pub const STATUS_TRANSFERRING: u8 = 0x03;
/// `AWAITING_PROOF`.
pub const STATUS_AWAITING_PROOF: u8 = 0x04;
/// `ASSEMBLING`.
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const STATUS_ASSEMBLING: u8 = 0x05;
/// `COMPLETE`.
pub const STATUS_COMPLETE: u8 = 0x06;
/// `FAILED`.
pub const STATUS_FAILED: u8 = 0x07;
/// `CORRUPT`.
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const STATUS_CORRUPT: u8 = 0x08;
/// `REJECTED` — an alias of `NONE` (`Resource.py:152`).
/// ⚠️ DEAD CONST (`RES-DEAD-CONSTS-UNMARKED`): zero consumers in the tree.
/// Transcribed for the completeness of the `Resource.py` anchor, not a loss.
pub const STATUS_REJECTED: u8 = STATUS_NONE;

#[cfg(test)]
mod tests {
    use min_packet::mtu;

    /// The marker of a dead constant (`RES-DEAD-CONSTS-UNMARKED`). Kept on one line
    /// so that it can be recounted with grep from outside the test.
    const DEAD_MARKER: &str = "DEAD CONST";

    /// The transcribed constants WITHOUT consumers — a map, not an opinion.
    /// A consumer appears ⇒ remove the marker and the name from here; a new
    /// dead one appears ⇒ add it. The test below catches a mismatch.
    const DEAD_TRANSCRIBED: &[&str] = &[
        "SDU_DEFAULT",
        "METADATA_MAX_SIZE",
        "PROOF_TIMEOUT_FACTOR",
        "RESPONSE_MAX_GRACE_TIME",
        "SENDER_GRACE_TIME",
        "PROCESSING_GRACE",
        "STATUS_NONE",
        "STATUS_QUEUED",
        "STATUS_ASSEMBLING",
        "STATUS_CORRUPT",
        "STATUS_REJECTED",
    ];

    /// `RES-DEAD-CONSTS-UNMARKED`: every dead constant carries a marker,
    /// and there are exactly as many markers in the file as names in the list.
    ///
    /// The second condition is not decoration: without it a marker could be placed without
    /// the name being added (or vice versa), and the list would stop being a map while reporting
    /// green. The count is checked against an independent tally — the markers in the
    /// file text, not against the same list.
    #[test]
    fn every_transcribed_dead_const_carries_its_marker() {
        let src = include_str!("consts.rs");
        let lines: Vec<&str> = src.lines().collect();

        let mut checked = 0usize;
        for name in DEAD_TRANSCRIBED {
            let needle = format!("pub const {name}: ");
            let at = lines
                .iter()
                .position(|l| l.starts_with(&needle))
                .unwrap_or_else(|| {
                    panic!("constant {name} not found: the list diverged from the file")
                });
            // Walk up its doc block.
            let mut i = at;
            let mut marked = false;
            while i > 0 {
                i -= 1;
                if !lines[i].trim_start().starts_with("///") {
                    break;
                }
                if lines[i].contains(DEAD_MARKER) {
                    marked = true;
                    break;
                }
            }
            assert!(marked, "{name} has no dead-constant marker");
            checked += 1;
        }
        assert_eq!(
            checked,
            DEAD_TRANSCRIBED.len(),
            "execution note: names checked"
        );

        let markers = lines
            .iter()
            .filter(|l| l.trim_start().starts_with("///") && l.contains(DEAD_MARKER))
            .count();
        assert_eq!(
            markers,
            DEAD_TRANSCRIBED.len(),
            "markers in file {markers}, names in list {}: the map diverged from the tree",
            DEAD_TRANSCRIBED.len()
        );
    }

    /// `PKT-F12b` — **CLOSED**. The derivation of [`super::SDU`] above is RNS's:
    /// a 16-byte address (`HEADER_MINSIZE = 19`), `TOKEN_OVERHEAD = 48`
    /// (AES-CBC iv+hmac) and alignment to the AES-128 block. None of the three applies to us:
    /// the address is 24 bytes, XChaCha20-Poly1305 without alignment.
    ///
    /// The test guards not a value but a **property**: a part must survive a relay.
    /// Pinning `SDU == 414` would mean pinning today's arithmetic; what is pinned
    /// is the purpose for which the number was chosen.
    #[test]
    fn a_part_survives_being_relayed() {
        // The slicing anchor = OUR Link budget, not RNS's.
        assert_eq!(super::SDU, mtu::LINK_MDU);

        // Our own (HEADER_1) part fits.
        let own = mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD + super::SDU;
        assert!(own <= mtu::MTU - mtu::IFAC_MIN_SIZE);

        // And — this is why the number was chosen — it survives a transit node.
        // Under RNS a relay appended `transport_id` and `SDU = 431` came out at
        // 516 > 500 on the very first hop. Ours appends nothing (TASK-625), so
        // the part keeps its length (TASK-636: `RELAY_GROWTH` = 0).
        let relayed = own + mtu::RELAY_GROWTH;
        assert!(
            relayed <= mtu::RELAYED_WIRE_MAX,
            "relayed part {relayed} B does not fit the relay ceiling {}",
            mtu::RELAYED_WIRE_MAX
        );

        // Control arm: one byte more per part does NOT pass on this same
        // scene — otherwise "fits" would be true for any value and would mean
        // nothing.
        let one_more = own + 1 + mtu::RELAY_GROWTH;
        assert!(
            one_more > mtu::RELAYED_WIRE_MAX,
            "scene must distinguish {} and {}: otherwise the test guards nothing",
            super::SDU,
            super::SDU + 1
        );

        // The budget is chosen tightly, with no unspent margin.
        assert_eq!(
            mtu::LINK_MDU + mtu::HEADER_MAXSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD,
            mtu::MTU - mtu::IFAC_MIN_SIZE
        );
    }

    /// `RES-DEAD-CONSTS-UNMARKED`, second half: the map of dead constants
    /// is **recounted against the tree**, not corrected by ±1.
    ///
    /// The test above checks the list against itself: a marker is present ⇔ the name is listed.
    /// Both halves are set by the same person in one edit, so a mismatch of the list WITH THE TREE
    /// is invisible to it by construction — and it did not see it:
    /// `PER_RETRY_DELAY` lay in the dead map, already having received a consumer
    /// (`RES-RETRY-NO-BACKOFF`). Barrier 4 in general form: a number (here — a
    /// set) is re-taken by a named discriminator.
    ///
    /// The discriminator is executable code of the WHOLE crate tree, not only
    /// its own: a consumer of a `min-resource` constant also lives in `min-node`.
    /// A constant counts as alive if it has a hit in code outside its own definition, **or** its
    /// definition is used by another live constant (`SDU_MIN` lives only through `MAX_PARTS`,
    /// `PART_TIMEOUT_
    /// FACTOR` — only through `PART_RTX_TIMEOUT`; without the transitive step, the map would
    /// get three false names).
    #[test]
    fn the_dead_const_map_is_recomputed_from_the_tree() {
        use std::collections::{HashMap, HashSet};
        use std::path::{Path, PathBuf};

        /// The floor on the number of files viewed. A zero from a broken walk is
        /// a plausible zero, and it would coincide with "all constants are dead".
        const FILES_FLOOR: usize = 100;

        /// Identifiers of one line of code: comments and string literals are discarded
        /// (in this same file the names lie in a list of strings, and without this
        /// the list would revive itself).
        fn identifiers(line: &str) -> Vec<String> {
            if line.trim_start().starts_with("//") {
                return Vec::new();
            }
            let (mut out, mut cur, mut in_str) = (Vec::new(), String::new(), false);
            for ch in line.chars() {
                if ch == '"' {
                    in_str = !in_str;
                    continue;
                }
                if in_str {
                    continue;
                }
                if ch.is_alphanumeric() || ch == '_' {
                    cur.push(ch);
                } else if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            if !cur.is_empty() {
                out.push(cur);
            }
            out
        }

        /// `pub const NAME` / `pub fn name` at the start of a line → the name.
        fn pub_item(line: &str) -> Option<String> {
            let rest = line
                .strip_prefix("pub const ")
                .or_else(|| line.strip_prefix("pub fn "))?;
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        }

        fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    collect_rs(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }

        let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate must have a parent")
            .to_path_buf();
        assert!(
            crates_dir.join("min-resource/src/consts.rs").is_file(),
            "the instrument found no crate tree in {crates_dir:?} — that is a refusal, not an empty result"
        );
        let mut files = Vec::new();
        collect_rs(&crates_dir, &mut files);
        assert!(
            files.len() >= FILES_FLOOR,
            "execution note: .rs files inspected {}",
            files.len()
        );

        // The universe of names — only the LIVE part of the file (up to `#[cfg(test)]`).
        let src = include_str!("consts.rs");
        let prod_end = src.find("#[cfg(test)]").expect("test block must exist");
        let prod: Vec<&str> = src[..prod_end].lines().collect();
        let universe: HashSet<String> = prod.iter().filter_map(|l| pub_item(l)).collect();
        assert!(
            universe.len() > 40,
            "execution note: public names parsed {}",
            universe.len()
        );

        // 1. Hits in the code of the whole tree, except its own file.
        let own = crates_dir.join("min-resource/src/consts.rs");
        let mut alive: HashSet<String> = HashSet::new();
        let mut scanned_lines = 0usize;
        for f in &files {
            if *f == own {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(f) else {
                panic!("the instrument could not read {f:?}");
            };
            for line in text.lines() {
                scanned_lines += 1;
                for id in identifiers(line) {
                    if universe.contains(&id) {
                        alive.insert(id);
                    }
                }
            }
        }
        assert!(
            scanned_lines > 10_000 && !alive.is_empty(),
            "execution note: lines {scanned_lines}, live found {}",
            alive.len()
        );

        // 2. Transitive revival inside its own file: a line
        //    belongs to the nearest preceding `pub` item.
        let mut owner_of: Vec<Option<&String>> = Vec::with_capacity(prod.len());
        let mut current: Option<&String> = None;
        let owners: HashMap<String, String> =
            universe.iter().map(|n| (n.clone(), n.clone())).collect();
        for line in &prod {
            if let Some(n) = pub_item(line) {
                current = owners.get(&n);
            }
            owner_of.push(current);
        }
        loop {
            let mut changed = false;
            for (i, line) in prod.iter().enumerate() {
                let Some(owner) = owner_of[i] else { continue };
                if !alive.contains(owner) {
                    continue;
                }
                for id in identifiers(line) {
                    if &id != owner && universe.contains(&id) && alive.insert(id) {
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // 3. Cross-check: the measured set against the map.
        let mut measured: Vec<&str> = universe
            .iter()
            .filter(|n| !alive.contains(*n))
            .map(|s| s.as_str())
            .collect();
        measured.sort_unstable();
        let mut listed: Vec<&str> = DEAD_TRANSCRIBED.to_vec();
        listed.sort_unstable();
        assert_eq!(
            measured,
            listed,
            "the dead-constant map must be RECOUNTED: dead in tree {}, in list {}",
            measured.len(),
            listed.len()
        );
    }
}
