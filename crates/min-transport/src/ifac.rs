// SPDX-License-Identifier: Apache-2.0
//! IFAC — Interface Authentication Codes (Reticulum step 4).
//!
//! A pure byte-exact port of the reference implementation python-rns 1.2.5:
//! - KDF chain — `RNS/Reticulum.py:898-915` (+ `IFAC_SALT` :149).
//! - TX wrap   — `RNS/Transport.py:1042-1069`.
//! - RX unwrap — `RNS/Transport.py:1390-1420`.
//!
//! Self-contained: the module does not touch packet-parse / HDLC / node-loop. Cross-
//! tested byte-exact against `tests/interop/ifac_vectors.json` (golden taken from
//! a REAL python-rns; the project's wire red-line — self-consistent tests are not enough).
//!
//! Deviation from the reference (hardening, wire-identical, stack unchanged): the comparison
//! of the IFAC token is constant-time (`subtle::ConstantTimeEq`) instead of a plain `==`
//! in RNS. The accept/reject decision and the wire format are byte-for-byte the same; removed
//! the timing side channel on MAC verification. See `docs/how-min-works.md` §8.

use min_crypto::hkdf_kdf;
use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use min_identity::full_hash;
use min_identity::PrivateIdentity;
use subtle::ConstantTimeEq;

/// Salt of the IFAC KDF. A protocol constant of Reticulum (`Reticulum.py:149`,
/// `IFAC_SALT = bytes.fromhex("adf54d88...e55cff8")`).
pub const IFAC_SALT: [u8; 32] = [
    0xad, 0xf5, 0x4d, 0x88, 0x2c, 0x9a, 0x9b, 0x80, 0x77, 0x1e, 0xb4, 0x99, 0x5d, 0x70, 0x2d, 0x4a,
    0x3e, 0x73, 0x33, 0x91, 0xb2, 0xa0, 0xf5, 0x3f, 0x41, 0x6d, 0x9f, 0x90, 0x7e, 0x55, 0xcf, 0xf8,
];

/// The bit by which an IFAC-segment frame is recognised on the wire.
///
/// `wrap_outbound_with` forces it in the high byte of EVERY outgoing
/// frame, AFTER masking (`(byte ^ mask[i]) | 0x80`), so it
/// is set unconditionally and does not depend on the segment key. A legitimate `flags` byte
/// never carries it: `PacketFlags::pack` puts `header_type` (0 or 1)
/// shifted by 6, so the high bit is zero for all 128 legitimate combinations.
///
/// There are no exceptions any more. `PREAUTH_FRAG_MARKER` was the only one, while
/// it equalled `0xFF`: the bit was set in it by construction, and the gate in
/// [`crate::tcp_client::try_parse_packet`] was necessarily placed AFTER the marker
/// branch — that is, a foreign frame whose masked byte matched `0xFF`
/// slipped past the gate. After `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` the marker is
/// `0x0A`, carries no wrap bit, and the order is reversed: **the gate first**.
pub const IFAC_WRAPPED_BIT: u8 = 0x80;

/// The ceiling on frame size that IFAC can process at all, in bytes.
///
/// Both sides of the wrapper request an HKDF stream of **the length of the frame itself**
/// (`hkdf_kdf::derive(..., raw.len() + ifac_size)` on TX,
/// `..., wrapped.len()` on RX). HKDF-SHA256 per RFC 5869 §2.3 returns at most
/// `255 * HashLen` per single `expand`, that is `255 * 32 = 8160` bytes; beyond
/// that, `hkdf` 0.12 returns `Err(InvalidLength)`, and `hkdf_kdf::derive`
/// turns the error into `.expect` ⇒ panic.
///
/// `IFAC-OVERSIZE-FRAME-PANICS-HKDF`: before this constant there were exactly two guards before
/// `derive`, and both were **only from below** (`len > 2 + ifac_size` and
/// the high bit of byte 0). A single 8161 B datagram on the receive path is
/// a remote panic BEFORE authentication. The threshold was measured: 8160 — a clean `None`,
/// 8161 — a panic.
///
/// ⚠️ The consequence was rewritten 2026-09-01 together with the flip of `[profile.release]` to
/// `panic = "unwind"`: the process no longer dies, but here the panic goes into
/// a background task of the receive path, and the UniFFI barrier sits on the call across
/// the boundary, not on `spawn`. So the task dies silently, and the node looks
/// alive — it is tracked internally as `PANIC-IN-BACKGROUND-TASK-IS-SILENT`.
/// For a remote trigger BEFORE authentication this is not a mitigation but a change of the kind
/// of failure: it was "crashed visibly", it became "went silent unnoticed".
pub const IFAC_MAX_FRAME_LEN: usize = 255 * 32;

/// Minimum size of the IFAC token in bytes — RNS `IFAC_MIN_SIZE`
/// (`Reticulum.py:148`).
pub const IFAC_MIN_SIZE_BYTES: usize = 1;

/// Maximum size of the IFAC token in bytes — the length of the Ed25519 signature, from
/// whose tail the token is cut out (`signature[64 - ifac_size..]`).
///
/// `IFAC-SIZE-CONFIG-UNDERFLOW`: there was no upper bound at all. The size
/// comes from `config.toml` in BITS and is divided by 8 without a ceiling
/// (`min-node/src/config.rs`, `InterfaceConfig::ifac_size_bytes`:
/// `Some(bits) if bits >= IFAC_MIN_BITS => (bits / 8)`), so
/// `ifac_size = 1000` gave 125 bytes and `64 - 125` went into underflow.
/// Measured on the tree: debug — `debug_assert` "ifac_size out of range", release
/// — `range start index 18446744073709551555 out of range for slice of
/// length 64`, that is a panic on the FIRST packet in either direction. The value is not from the
/// wire but from the config ⇒ this is missing validation, not an attack.
/// (The release profile since 2026-09-01 is `panic = "unwind"`; here this changes the kind
/// of failure, not the fact: the interface goes silent instead of the process dying.)
pub const IFAC_MAX_SIZE_BYTES: usize = 64;

/// Clamp the size of the IFAC token into the permitted range.
///
/// The sole owner of the rule: both [`IfacContext`] and the free
/// `wrap_outbound` / `unwrap_inbound` call it on entry, so the boundary
/// holds not at one entry but at all of them. Inside the range the value is not
/// touched — the bytes on the wire for legitimate configs are the same.
///
/// Clamping, not refusal: the outbound wrapper signatures do not carry a "not allowed"
/// (`wrap_outbound` returns a `Vec`), and a wrapper refusal on TX would mean a silent
/// send of the frame WITHOUT IFAC — that is, fail-open where the config asked for
/// segmentation. Refusing the config is the config loader's job, and it lives in
/// `min-node` (`Config::validate_ifac`).
pub fn clamp_ifac_size(size_bytes: usize) -> usize {
    size_bytes.clamp(IFAC_MIN_SIZE_BYTES, IFAC_MAX_SIZE_BYTES)
}

/// How many foreign-IFAC-segment frames the gate has dropped over the life of the process.
static FOREIGN_SEGMENT_FRAMES: AtomicU64 = AtomicU64::new(0);
/// How many TIMES this was said aloud (exactly one; silent after that).
static FOREIGN_SEGMENT_SPOKEN: AtomicU64 = AtomicU64::new(0);

/// Whether the frame carries [`IFAC_WRAPPED_BIT`].
///
/// The predicate deliberately does NOT know about `PREAUTH_FRAG_MARKER` — and now it has
/// nothing to know: the marker carries no bit, so there is nothing to exclude. The name
/// is neutral: a call to "is the bit there" must not read as "a foreign frame".
pub fn has_ifac_wrapped_bit(raw: &[u8]) -> bool {
    raw.first().is_some_and(|b| b & IFAC_WRAPPED_BIT != 0)
}

/// Account for a dropped foreign-segment frame and decide whether to speak aloud.
///
/// `Some(text)` — say it (the first case in the process), `None` — stay silent.
/// The decision lives here and nowhere else — for the same reason as in
/// `auto_iface::data::DataDropCounts`: "said it on the first" and
/// "stayed silent on the second" differ only in that the decision can be called
/// directly and the `Some`s counted.
///
/// The counter is per process, not per interface, deliberately: the gate sits in
/// `try_parse_packet`, which the ONLY place where
/// `IncomingPacket` is constructed at all passes through — and there is no interface state there.
pub fn note_foreign_segment_frame() -> Option<&'static str> {
    if FOREIGN_SEGMENT_FRAMES.fetch_add(1, Ordering::Relaxed) != 0 {
        return None;
    }
    FOREIGN_SEGMENT_SPOKEN.fetch_add(1, Ordering::Relaxed);
    Some(
        "transport: frame carries the IFAC wrapper bit, but reached parsing \
         unwrapped — it belongs to a FOREIGN IFAC segment. The frame is dropped \
         as a whole. Previously such a frame went to parsing with a masked byte \
         flags, about every fourteenth one parsed as a garbage packet, and \
         with transport.mode=on the node relayed it further into its network. If \
         the neighbour must be heard — configure the same IFAC segment that \
         it has, or remove the segment from both",
    )
}

/// How many foreign-segment frames the gate has dropped (over the life of the process).
pub fn foreign_segment_frames_dropped() -> u64 {
    FOREIGN_SEGMENT_FRAMES.load(Ordering::Relaxed)
}

/// How many times the drop was reported aloud. A pair with
/// [`foreign_segment_frames_dropped`]: a divergence between them is exactly
/// "warned once, but N happened".
pub fn foreign_segment_frames_spoken() -> u64 {
    FOREIGN_SEGMENT_SPOKEN.load(Ordering::Relaxed)
}

/// Derive the 64-byte IFAC key from the network name and/or the segment passphrase.
///
/// `ifac_origin = full_hash(network_name)? || full_hash(passphrase)?`,
/// then `HKDF(ikm=full_hash(ifac_origin), salt=IFAC_SALT, info=∅, len=64)`.
/// Both parameters are optional (as in RNS: at least one is given).
pub fn derive_ifac_key(network_name: Option<&str>, passphrase: Option<&str>) -> [u8; 64] {
    let mut ifac_origin: Vec<u8> = Vec::new();
    if let Some(name) = network_name {
        ifac_origin.extend_from_slice(&full_hash(name.as_bytes()));
    }
    if let Some(pass) = passphrase {
        ifac_origin.extend_from_slice(&full_hash(pass.as_bytes()));
    }
    let ifac_origin_hash = full_hash(&ifac_origin);
    let key = hkdf_kdf::derive(&ifac_origin_hash, Some(&IFAC_SALT), &[], 64);
    let mut out = [0u8; 64];
    out.copy_from_slice(&key);
    out
}

/// Wrap an outgoing frame with IFAC authentication (`Transport.py:1042-1069`).
///
/// `raw` — the serialised packet (≥2 bytes of header). Returns a frame
/// of length `raw.len() + ifac_size`: the token is embedded in the clear (positions
/// `2..2+ifac_size`), and the header and payload are XOR-masked with the HKDF stream.
/// `None` — the packet cannot be wrapped: shorter than its header, or the
/// frame would exceed [`IFAC_MAX_FRAME_LEN`].
pub fn wrap_outbound(raw: &[u8], ifac_key: &[u8; 64], ifac_size: usize) -> Option<Vec<u8>> {
    wrap_outbound_with(
        raw,
        &PrivateIdentity::from_private_bytes(ifac_key),
        ifac_key,
        ifac_size,
    )
}

/// The same, but with an already expanded identity — the hot path through [`IfacContext`].
///
/// Expanding the Ed25519 key from 64 bytes was done FOR EVERY packet in both
/// directions, although the `IfacContext` doc explicitly promises "derived ONCE at
/// interface setup (not per packet)". The bytes on the wire are the same — `sign`
/// is deterministic.
fn wrap_outbound_with(
    raw: &[u8],
    ident: &PrivateIdentity,
    ifac_key: &[u8; 64],
    ifac_size: usize,
) -> Option<Vec<u8>> {
    // `IFAC-SIZE-CONFIG-UNDERFLOW`: previously there was a `debug_assert` here, that is,
    // in release there was no bound at all.
    let ifac_size = clamp_ifac_size(ifac_size);
    // TASK-307: both bounds are unconditional, as on RX. They used to be a
    // `debug_assert`, the caller's precondition, and in release a packet of
    // 8145 B at `ifac_size` 16 panicked in `hkdf_kdf::derive`; whether any
    // send path reaches that length was never shown (TCP has no MTU).
    if raw.len() < 2 || raw.len() + ifac_size > IFAC_MAX_FRAME_LEN {
        return None;
    }

    let signature = ident.sign(raw);
    let ifac = &signature[64 - ifac_size..];
    let mask = hkdf_kdf::derive(ifac, Some(ifac_key), &[], raw.len() + ifac_size);

    let mut new_raw = Vec::with_capacity(raw.len() + ifac_size);
    new_raw.push(raw[0] | 0x80);
    new_raw.push(raw[1]);
    new_raw.extend_from_slice(ifac);
    new_raw.extend_from_slice(&raw[2..]);

    let mut masked = Vec::with_capacity(new_raw.len());
    for (i, &byte) in new_raw.iter().enumerate() {
        if i == 0 {
            masked.push((byte ^ mask[i]) | 0x80);
        } else if i == 1 || i > ifac_size + 1 {
            masked.push(byte ^ mask[i]);
        } else {
            masked.push(byte);
        }
    }
    Some(masked)
}

/// Strip the IFAC wrapper and verify the token (`Transport.py:1390-1420`).
///
/// `None` — the frame does not belong to this IFAC segment: no high-bit flag,
/// too short, or the token does not match (forged / foreign network). Reticulum
/// silently drops the packet in these cases — a single outcome with no reason given.
pub fn unwrap_inbound(wrapped: &[u8], ifac_key: &[u8; 64], ifac_size: usize) -> Option<Vec<u8>> {
    unwrap_inbound_with(
        wrapped,
        &PrivateIdentity::from_private_bytes(ifac_key),
        ifac_key,
        ifac_size,
    )
}

/// The same, but with an already expanded identity — the hot path through [`IfacContext`].
fn unwrap_inbound_with(
    wrapped: &[u8],
    ident: &PrivateIdentity,
    ifac_key: &[u8; 64],
    ifac_size: usize,
) -> Option<Vec<u8>> {
    // `IFAC-SIZE-CONFIG-UNDERFLOW`: the same bound as on TX — otherwise it would
    // hold only at one entry.
    let ifac_size = clamp_ifac_size(ifac_size);
    if wrapped.len() <= 2 + ifac_size {
        return None;
    }
    // The only guard from above. The length is chosen here by the sender, and
    // `hkdf_kdf::derive` below requests a stream of exactly that length and panics
    // at `> IFAC_MAX_FRAME_LEN` (`IFAC-OVERSIZE-FRAME-PANICS-HKDF`).
    if wrapped.len() > IFAC_MAX_FRAME_LEN {
        return None;
    }
    if wrapped[0] & 0x80 != 0x80 {
        return None;
    }

    let ifac = &wrapped[2..2 + ifac_size];
    let mask = hkdf_kdf::derive(ifac, Some(ifac_key), &[], wrapped.len());

    let mut unmasked = Vec::with_capacity(wrapped.len());
    for (i, &byte) in wrapped.iter().enumerate() {
        if i <= 1 || i > ifac_size + 1 {
            unmasked.push(byte ^ mask[i]);
        } else {
            unmasked.push(byte);
        }
    }

    let mut new_raw = Vec::with_capacity(wrapped.len() - ifac_size);
    new_raw.push(unmasked[0] & 0x7F);
    new_raw.push(unmasked[1]);
    new_raw.extend_from_slice(&unmasked[2 + ifac_size..]);

    let expected = ident.sign(&new_raw);
    let expected_ifac = &expected[64 - ifac_size..];

    if bool::from(ifac.ct_eq(expected_ifac)) {
        Some(new_raw)
    } else {
        None
    }
}

/// The IFAC context of an interface: the derived 64-byte key + the token size
/// in BYTES. Derived ONCE at interface setup (not per packet).
///
/// Without `Debug` deliberately — the key is secret (the `PrivateIdentity` pattern),
/// so that it does not leak into logs (goal item 7).
#[derive(Clone)]
pub struct IfacContext {
    key: [u8; 64],
    size: usize,
    /// The Ed25519 identity, expanded once. An `Arc`, not a field: the
    /// `PrivateIdentity` is deliberately not `Clone` (protection against a silent copy of
    /// the key material), while `IfacContext` is cloned — the `Arc` shares,
    /// rather than copies, which is what this invariant means.
    ident: Arc<PrivateIdentity>,
}

impl IfacContext {
    /// Build from the network name and/or the IFAC segment passphrase. `size_bytes`
    /// is resolved by the caller from `InterfaceConfig::ifac_size_bytes()`.
    pub fn new(network_name: Option<&str>, passphrase: Option<&str>, size_bytes: usize) -> Self {
        let key = derive_ifac_key(network_name, passphrase);
        let size = clamp_ifac_size(size_bytes);
        if size != size_bytes {
            tracing::warn!(
                requested = size_bytes,
                used = size,
                min = IFAC_MIN_SIZE_BYTES,
                max = IFAC_MAX_SIZE_BYTES,
                "IFAC: token size out of range, clamped to the ceiling \
                 (check `ifac_size` in config.toml — it is in BITS)"
            );
        }
        Self {
            ident: Arc::new(PrivateIdentity::from_private_bytes(&key)),
            key,
            size,
        }
    }
}

/// TX plumbing (DRY client+server): `Some` — wrap with IFAC; `None` — bytes
/// as-is (backward compatibility, wire-identical to the current behaviour).
/// Returns `None` when the context cannot wrap the packet ([`wrap_outbound`]):
/// the caller drops it instead of sending it bare.
pub fn apply_outbound<'a>(ctx: Option<&IfacContext>, raw: &'a [u8]) -> Option<Cow<'a, [u8]>> {
    match ctx {
        Some(c) => wrap_outbound_with(raw, &c.ident, &c.key, c.size).map(Cow::Owned),
        // `Cow`, not `to_vec()`: with IFAC disabled (the default configuration),
        // a full copy of the packet was made on EVERY send, and
        // `hdlc_encode` then copied it a second time.
        None => Some(Cow::Borrowed(raw)),
    }
}

/// RX plumbing (DRY client+server): `Some` — strip the wrapper (`None` ⇒
/// drop the packet: foreign segment / forged / non-IFAC); `None` ctx — the frame
/// as-is (garbage filtering happens later, in the panic-safe `try_parse_packet`).
pub fn apply_inbound(ctx: Option<&IfacContext>, frame: Vec<u8>) -> Option<Vec<u8>> {
    match ctx {
        Some(c) => unwrap_inbound_with(&frame, &c.ident, &c.key, c.size),
        None => Some(frame),
    }
}

// ───────────────────────────────────────────────────────────────────────────
// `IFAC-AMPLIFIER`: per-interface budget on unverified-frame `apply_inbound`
// admission, checked BEFORE the HKDF+Ed25519 cost, not instead of the
// existing cheap guards.
// ───────────────────────────────────────────────────────────────────────────

/// How many frames that FAILED the IFAC check one IFAC-configured interface may
/// run through the expensive path ([`apply_inbound`] with `Some(ctx)`) per
/// [`IFAC_VERIFY_BUDGET_WINDOW`]. Once it is spent the interface verifies
/// nothing more until the window ends: a frame's fate is known only after the
/// work, so the budget cannot pick the honest ones out of a flood.
///
/// **Sized from a measurement, not a guess** (`crates/min-transport/tests/
/// ifac_cost_probe.rs`, `--release`, current `IFAC_MAX_FRAME_LEN` ceiling):
/// worst-case verify cost is ~57.1 µs/frame at the 8160 B ceiling (median of
/// 20 000 calls), giving an uncapped attacker up to ~17 500 forced
/// verifies/s/core — ~1 050 000 in one `IFAC_VERIFY_BUDGET_WINDOW`. At 1000
/// this budget bounds that to **≤ 57 ms of CPU per window** (≈0.1% of one
/// core), a >1000× cut, regardless of how fast the attacker floods.
///
/// `AUTO-IFAC-BUDGET-CAPS-HONEST-THROUGHPUT`: frames that pass are not charged
/// here. They used to be, and this cap — about 16.7 frames/s — was the whole
/// interface's honest throughput: a Resource of more than 1000 parts sent
/// faster than in a minute lost its tail, and the interface went deaf to
/// everything for the rest of the window. Passed frames have their own
/// budget, [`IFAC_PASSED_BUDGET_CAPACITY`].
pub const IFAC_VERIFY_BUDGET_CAPACITY: u32 = 1000;

/// How many frames that PASSED the IFAC check one interface verifies per
/// [`IFAC_VERIFY_BUDGET_WINDOW`]: 1000 frames/s.
///
/// Only a holder of the segment key makes such a frame, so this does not bound
/// a stranger's flood ([`IFAC_VERIFY_BUDGET_CAPACITY`] does); it bounds a
/// replay of captured honest frames, which pass the check again at the full
/// cost. At the costs of `ifac_cost_probe.rs` a window of replays is ≤ 0.8 s
/// of CPU for 500 B frames (13.2 µs) and ≤ 3.4 s at the 8160 B ceiling, 1.3%
/// and 5.7% of one core. Honest traffic gets 1000 frames/s, about 400 KB/s in
/// Resource parts — above what the 16.7 frames/s before it allowed by sixty
/// times.
pub const IFAC_PASSED_BUDGET_CAPACITY: u32 = 60_000;

/// Window for [`IFAC_VERIFY_BUDGET_CAPACITY`] — same fixed-window shape and
/// duration as `min_node::announce_rate::AnnounceVerifyBudget`, the accepted
/// precedent for a node/interface-wide budget in front of an expensive
/// pre-authentication verify.
pub const IFAC_VERIFY_BUDGET_WINDOW: Duration = Duration::from_secs(60);

/// Fixed-window counters gating admission into the expensive IFAC-verify path:
/// one for frames that failed the check, one for frames that passed it.
///
/// Same shape as `min_node::announce_rate::AnnounceVerifyBudget` (duplicated
/// rather than shared: `min-transport` does not and should not depend on
/// `min-node` — the dependency runs the other way). Owned by the caller (one
/// instance per interface, e.g. `auto_iface::data::recv_loop`'s local state);
/// not exported as shared/`Arc` state because nothing outside that loop reads
/// it.
pub struct IfacVerifyBudget {
    failed_capacity: u32,
    passed_capacity: u32,
    window: Duration,
    failed: u32,
    passed: u32,
    window_start: Option<Instant>,
}

impl IfacVerifyBudget {
    /// A budget admitting verifies while fewer than `failed_capacity` frames
    /// failed and fewer than `passed_capacity` passed in the current `window`;
    /// the first window starts at the first [`Self::try_admit`].
    pub fn new(failed_capacity: u32, passed_capacity: u32, window: Duration) -> Self {
        Self {
            failed_capacity,
            passed_capacity,
            window,
            failed: 0,
            passed: 0,
            window_start: None,
        }
    }

    /// `true` if the current window still has room for one more verify of
    /// either outcome. Charges nothing: the outcome is told by
    /// [`Self::settle`] after the work. Call ONLY when about to run the
    /// expensive path (`ctx.is_some()`).
    pub fn try_admit(&mut self, now: Instant) -> bool {
        match self.window_start {
            Some(start) if now.saturating_duration_since(start) <= self.window => {}
            _ => {
                self.window_start = Some(now);
                self.failed = 0;
                self.passed = 0;
            }
        }
        self.failed < self.failed_capacity && self.passed < self.passed_capacity
    }

    /// Charge the verify admitted by [`Self::try_admit`] to its outcome.
    pub fn settle(&mut self, verified: bool) {
        if verified {
            self.passed = self.passed.saturating_add(1);
        } else {
            self.failed = self.failed.saturating_add(1);
        }
    }
}

impl Default for IfacVerifyBudget {
    /// Production default: [`IFAC_VERIFY_BUDGET_CAPACITY`] failed and
    /// [`IFAC_PASSED_BUDGET_CAPACITY`] passed per [`IFAC_VERIFY_BUDGET_WINDOW`].
    fn default() -> Self {
        Self::new(
            IFAC_VERIFY_BUDGET_CAPACITY,
            IFAC_PASSED_BUDGET_CAPACITY,
            IFAC_VERIFY_BUDGET_WINDOW,
        )
    }
}

#[cfg(test)]
mod tx_bound_tests {
    use super::*;

    /// TASK-307: a packet the HKDF stream cannot cover is refused, not
    /// wrapped. It used to be a `debug_assert`, and in release 8145 B at
    /// `ifac_size` 16 panicked in `hkdf_kdf::derive`.
    #[test]
    fn a_packet_past_the_frame_ceiling_is_refused_without_a_panic() {
        let ctx = IfacContext::new(Some("net"), Some("pass"), 16);
        let fits = vec![0x11u8; IFAC_MAX_FRAME_LEN - 16];
        let over = vec![0x11u8; IFAC_MAX_FRAME_LEN - 16 + 1];
        assert_eq!(
            apply_outbound(Some(&ctx), &fits).map(|f| f.len()),
            Some(IFAC_MAX_FRAME_LEN)
        );
        assert!(apply_outbound(Some(&ctx), &over).is_none());
        assert!(apply_outbound(Some(&ctx), &[0x11]).is_none());
        assert!(apply_outbound(None, &over).is_some(), "no IFAC, no ceiling");
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    /// Admit and settle one verify; `false` when it was not admitted.
    fn verify(b: &mut IfacVerifyBudget, now: Instant, verified: bool) -> bool {
        let admitted = b.try_admit(now);
        if admitted {
            b.settle(verified);
        }
        admitted
    }

    #[test]
    fn failed_verifies_are_capped_then_nothing_is_admitted() {
        let mut b = IfacVerifyBudget::new(2, 100, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(verify(&mut b, t0, false));
        assert!(verify(&mut b, t0, false));
        assert!(!b.try_admit(t0), "a third verify after two failures");
    }

    /// `AUTO-IFAC-BUDGET-CAPS-HONEST-THROUGHPUT`: frames that pass do not
    /// spend the budget of the failed ones.
    #[test]
    fn passed_verifies_do_not_spend_the_failed_budget() {
        let mut b = IfacVerifyBudget::new(2, 100, Duration::from_secs(60));
        let t0 = Instant::now();
        for i in 0..50 {
            assert!(verify(&mut b, t0, true), "honest frame {i}");
        }
        assert!(verify(&mut b, t0, false));
        assert!(verify(&mut b, t0, false));
        assert!(!b.try_admit(t0));
    }

    #[test]
    fn passed_verifies_have_their_own_cap() {
        let mut b = IfacVerifyBudget::new(2, 3, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(verify(&mut b, t0, true));
        }
        assert!(!b.try_admit(t0), "a replay beyond the passed cap");
    }

    #[test]
    fn resets_after_the_window() {
        let mut b = IfacVerifyBudget::new(1, 1, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(verify(&mut b, t0, false));
        assert!(!b.try_admit(t0));
        assert!(
            b.try_admit(t0 + Duration::from_secs(61)),
            "window expired — the counters must reset"
        );
    }

    #[test]
    fn production_default_matches_the_measured_constants() {
        let mut b = IfacVerifyBudget::default();
        let t0 = Instant::now();
        for i in 0..IFAC_PASSED_BUDGET_CAPACITY - 1 {
            assert!(verify(&mut b, t0, true), "passed {i} must be admitted");
        }
        for i in 0..IFAC_VERIFY_BUDGET_CAPACITY {
            assert!(verify(&mut b, t0, false), "failed {i} must be admitted");
        }
        assert!(
            !b.try_admit(t0),
            "admission beyond IFAC_VERIFY_BUDGET_CAPACITY failures must be refused"
        );
    }
}
