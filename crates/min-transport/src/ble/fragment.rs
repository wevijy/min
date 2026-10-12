// SPDX-License-Identifier: Apache-2.0
//! BLE fragmentation — a clean-room port of `ble-reticulum` `BLEFragmentation`
//! (MIT) to Rust. Step 6 S1.
//!
//! BLE GATT MTU (20–512) < `RNS_MTU=500` ⇒ a Reticulum packet is cut into
//! fragments with a 5-byte header and reassembled. Wire format
//! byte-exact against the golden from the REAL source (see
//! `tests/interop/gen_ble_fragment_vectors.py` + `ble_fragment_compat.rs`)
//! — BLE-interop red-line.
//!
//! Header (source `struct.pack("!BHH", type, seq, total)`):
//! `[type:u8][seq:u16 BE][total:u16 BE][payload]`, `HEADER_SIZE=5`.
//! `payload_size = mtu − 5`; `num_fragments = ceil(len / payload_size)`;
//! single-fragment ⇒ `START` (the `i==0` branch wins); `seq` 0-based;
//! `total = num_fragments`.

use min_identity::ADDRESS_LEN;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use thiserror::Error;

/// Fragment header size: `type(1) + seq(2 BE) + total(2 BE)`.
pub const HEADER_SIZE: usize = 5;
/// First (or only) fragment.
pub const TYPE_START: u8 = 0x01;
/// Intermediate fragment.
pub const TYPE_CONTINUE: u8 = 0x02;
/// Last fragment.
pub const TYPE_END: u8 = 0x03;
/// `total` is a u16 field ⇒ a ceiling on the number of fragments (source:
/// `if num_fragments > 65535`). Unreachable for Reticulum packets
/// (≤500B, minimum payload at MTU=23 → ≤28 fragments).
pub const MAX_FRAGMENTS: usize = 65535;

/// Ceiling on simultaneous partial reassembly buffers (shared by all peers of
/// one converter task). Without it an authenticated peer, staying
/// connected, pins up to ~65534 incomplete buffers by sending START-only
/// fragments with unique `total` (C3, resource DoS).
///
/// `BLE-PARTIAL-BUFFERS-SHARE`: a full share for every peer the transport
/// admits, [`crate::ble::MAX_BLE_PEERS`] × [`MAX_PARTIAL_BUFFERS_PER_PEER`]
/// (256, the same as `preauth_frag::DEFAULT_MAX_BUFFERS`). It was 64, eight
/// shares: eight free identities holding theirs stopped reassembly for every
/// other peer until the TTL. The cost is the worst-case memory, 256 ×
/// [`MAX_REASSEMBLY_BYTES`] = 16 MiB against 4 — and to reach it 32 peers
/// must each push 512 KiB of fragments over BLE within
/// [`PARTIAL_BUFFER_TTL`]; holding a share costs one START fragment, filling
/// it costs the bytes. The other way, a share of 64 / 32 = 2, keeps the
/// memory but makes two packets of different length sent back to back hit
/// the share (the key includes `total`).
pub const MAX_PARTIAL_BUFFERS: usize = crate::ble::MAX_BLE_PEERS * MAX_PARTIAL_BUFFERS_PER_PEER;

/// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`: the ceiling of partial buffers of ONE
/// peer. [`MAX_PARTIAL_BUFFERS`] counts the whole map (`buffers.len()`),
/// so one peer, by collecting 64 incomplete buffers, refused reception from
/// **all the others**: the guard against resource DoS itself became a tool
/// of eviction. The global ceiling protects node memory; this one, a neighbour's share.
///
/// 8, not 1: the doc block of [`MAX_PARTIAL_BUFFERS`] names legit in-flight ≈1 per
/// peer, but `total` is part of the buffer key, and packets of different sizes, sent
/// back to back, legitimately produce several keys. [`MAX_PARTIAL_BUFFERS`] is
/// sized so that every admitted peer keeps this whole share.
pub const MAX_PARTIAL_BUFFERS_PER_PEER: usize = 8;

/// Ceiling on the assembled size of ONE buffer. `total` (u16) allows up to 65535
/// fragments; with a large GATT-MTU (up to 512) one buffer would otherwise bloat to
/// ~65535×507 ≈ 33 MB, and with [`MAX_PARTIAL_BUFFERS`]=64 — up to ~2 GB (memory DoS
/// from an authenticated peer with START-only fragments). Aligned with
/// `auto_iface::RECV_BUF` (64 KiB) = the ceiling of a packet accepted by the node: any
/// legit Min packet is certainly smaller (a business card after `ANNOUNCE-A5` — 187 B;
/// the earlier estimate "PQ-hybrid announce ~5.4 KB" became obsolete with the monolithic
/// announce). A mirror of
/// `preauth_frag::MAX_REASSEMBLY_BYTES` (there 8 KiB — handshake fragments only;
/// here the data plane carries full packets, hence higher).
pub const MAX_REASSEMBLY_BYTES: usize = 64 * 1024;

/// TTL of an incomplete buffer from the CREATION of the record. On expiry `sweep`
/// evicts it without waiting for `PeerDisconnected` (C3 — slow drip does not
/// extend the memory lease). ~30s covers a slow BLE-GATT reassembly RTT with a margin
/// (checked against `multi::TUNNEL_TTL`).
pub const PARTIAL_BUFFER_TTL: Duration = Duration::from_secs(30);

/// `BLE-REASM-CHIMERA-ON-LOSS`: the permissible gap between ADJACENT fragments of
/// one packet. Beyond it the buffer is considered abandoned, and the arriving fragment
/// starts a new packet.
///
/// Why separate from [`PARTIAL_BUFFER_TTL`] (30 s): that one is about the age of the buffer and
/// memory, this one is about splicing. Fragments of one packet go to the radio
/// back to back in one send call, so a one-second gap between them means
/// not "slow" but "the previous packet will no longer arrive".
///
/// **2 seconds — with a margin for the BLE worst case**, not "by eye": the minimum
/// GATT-MTU 23 gives a payload of 18 B, i.e. a 500-byte packet is cut into 28
/// fragments; at a connection interval of 30 ms and one notification per interval
/// this is ≈840 ms for the whole packet. The rule does not cover everything: two packets
/// sent back to back WITHIN this window, if the last fragment of the first is lost, still
/// get spliced — there is no packet identifier on the wire, and locally this case is
/// indistinguishable by anything (the remainder is pinned by the test
/// `back_to_back_packets_within_the_window_still_merge_known_residue`).
pub const INTER_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(2);

/// Sender identifier for reassembly. Step 6: a 16-byte
/// identity hash of the peer (D2 — the peer is keyed by identity, NOT by MAC).
pub type SenderId = [u8; ADDRESS_LEN];

/// The packet cutter for BLE fragments. Stateless (per-MTU).
#[derive(Debug, Clone, Copy)]
pub struct BleFragmenter {
    payload_size: usize,
}

impl BleFragmenter {
    /// `mtu` — the negotiated GATT-MTU (minimum 23 per the BLE spec ⇒
    /// `payload_size ≥ 18 > 0`).
    ///
    /// # Panics
    /// If `mtu <= HEADER_SIZE` (the payload does not fit — a config bug,
    /// not a runtime input).
    pub fn new(mtu: u16) -> Self {
        let mtu = mtu as usize;
        assert!(
            mtu > HEADER_SIZE,
            "BLE MTU {mtu} <= HEADER_SIZE {HEADER_SIZE} (payload_size <= 0)"
        );
        Self {
            payload_size: mtu - HEADER_SIZE,
        }
    }

    /// Payload per fragment = `mtu − HEADER_SIZE`.
    pub fn payload_size(&self) -> usize {
        self.payload_size
    }

    /// Cuts `packet` into fragments (header + slice).
    ///
    /// An empty `packet` ⇒ 0 fragments (faithful mirror of the source:
    /// `ceil(0/p)=0`). Reticulum wire packets are never empty (≥ header)
    /// — this is a boundary, not a wire case.
    ///
    /// # Panics
    /// If more than [`MAX_FRAGMENTS`] is required (`total` does not fit into u16;
    /// mirrors the source's error path; unreachable for Reticulum MTUs).
    pub fn fragment_packet(&self, packet: &[u8]) -> Vec<Vec<u8>> {
        let packet_size = packet.len();
        // ceil division: (size + p - 1) / p; for size==0 ⇒ 0.
        let num_fragments = packet_size.div_ceil(self.payload_size);
        assert!(
            num_fragments <= MAX_FRAGMENTS,
            "packet {packet_size}B needs {num_fragments} fragments (max {MAX_FRAGMENTS})"
        );
        let total = num_fragments as u16;
        let total_be = total.to_be_bytes();

        let mut fragments = Vec::with_capacity(num_fragments);
        for i in 0..num_fragments {
            let frag_type = if i == 0 {
                TYPE_START
            } else if i == num_fragments - 1 {
                TYPE_END
            } else {
                TYPE_CONTINUE
            };
            let start_idx = i * self.payload_size;
            let end_idx = (start_idx + self.payload_size).min(packet_size);
            let data = &packet[start_idx..end_idx];

            let seq_be = (i as u16).to_be_bytes();
            let mut frag = Vec::with_capacity(HEADER_SIZE + data.len());
            frag.push(frag_type);
            frag.extend_from_slice(&seq_be);
            frag.extend_from_slice(&total_be);
            frag.extend_from_slice(data);
            fragments.push(frag);
        }
        fragments
    }
}

/// Errors of fragment parsing and reassembly.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FragError {
    /// A fragment shorter than the 5-byte header.
    #[error("fragment {0}B < HEADER_SIZE")]
    HeaderTooShort(usize),
    /// `total == 0` — an invalid header.
    #[error("total == 0")]
    ZeroTotal,
    /// `seq >= total` — seq outside the packet range.
    #[error("seq {seq} >= total {total}")]
    SeqOutOfRange {
        /// Sequence number from the fragment header.
        seq: u16,
        /// Fragment count from the fragment header.
        total: u16,
    },
    /// The same `seq` arrived with DIFFERENT data — the buffer is reset (source:
    /// duplicate-with-different-data ⇒ discard + raise).
    #[error("duplicate seq {0} with conflicting data — buffer reset")]
    DuplicateConflict(u16),
    /// The [`MAX_PARTIAL_BUFFERS`] ceiling is reached — a new `total` key
    /// is rejected (C3 resource-DoS guard).
    #[error("partial-buffer cap {0} reached")]
    CapacityExhausted(usize),
    /// Assembling the buffer would exceed [`MAX_REASSEMBLY_BYTES`] — the fragment is
    /// rejected, the buffer is reset (memory-DoS guard).
    #[error("reassembly {have}+{add}B > cap {cap}B")]
    ReassemblyTooLarge {
        /// Payload bytes already accepted into the buffer.
        have: usize,
        /// Payload bytes of the rejected fragment.
        add: usize,
        /// The byte cap, [`MAX_REASSEMBLY_BYTES`].
        cap: usize,
    },
}

#[derive(Debug)]
struct Buffer {
    /// The moment the record was CREATED in the map — the TTL base for `sweep` (C3).
    ///
    /// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`: not "the first fragment of the
    /// current packet". The reset by [`INTER_FRAGMENT_TIMEOUT`] below deliberately
    /// **keeps** this field: otherwise the attacker zeroes the TTL base itself — sending
    /// fragments more often than once per [`INTER_FRAGMENT_TIMEOUT`], it passes through
    /// the reset every time, and `sweep` never evicts the record.
    started: Instant,
    /// `BLE-REASM-CHIMERA-ON-LOSS`: the moment of the LAST accepted fragment —
    /// the base of [`INTER_FRAGMENT_TIMEOUT`]. Separate from `started`: that one is about the
    /// age of the whole buffer, this one is about the gap between adjacent fragments.
    last_seen: Instant,
    fragments: BTreeMap<u16, Vec<u8>>,
    /// Sum of the lengths of the payloads already accepted — for [`MAX_REASSEMBLY_BYTES`]
    /// (a growing counter, so as not to recompute from `fragments` on every input).
    bytes: usize,
}

/// Packet assembler from BLE fragments.
///
/// The buffer is keyed by `(sender_id, total)`. The source keys by
/// `(sender_id, seq // total, total)`, but for a correct input
/// `seq < total` ⇒ `seq // total == 0` always — equivalent to
/// `(sender_id, total)`. The source's restriction (one in-flight packet
/// per `(sender, total)`) is kept deliberately (faithful boundary).
///
/// Structural bounds (C3): a [`MAX_PARTIAL_BUFFERS`] ceiling on the number of
/// simultaneous partial buffers + [`PARTIAL_BUFFER_TTL`] with eviction via
/// [`BleReassembler::sweep`] — incomplete buffers are not pinned until
/// `PeerDisconnected` (see `clear_peer`).
#[derive(Debug, Default)]
pub struct BleReassembler {
    buffers: HashMap<(SenderId, u16), Buffer>,
}

impl BleReassembler {
    /// An assembler with no partial buffers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept one fragment. `Ok(Some(packet))` — the packet is fully assembled;
    /// `Ok(None)` — we are waiting for more (or a duplicate with the same data —
    /// ignored, as in the source).
    ///
    /// The clock (`Instant::now()`) for the TTL is taken automatically; tests that
    /// need an injectable clock call [`Self::receive_fragment_at`].
    pub fn receive_fragment(
        &mut self,
        fragment: &[u8],
        sender_id: SenderId,
    ) -> Result<Option<Vec<u8>>, FragError> {
        self.receive_fragment_at(fragment, sender_id, Instant::now())
    }

    /// Like [`Self::receive_fragment`], but with an injectable clock `now`
    /// (a deterministic TTL/cap test). Production calls the wrapper.
    pub fn receive_fragment_at(
        &mut self,
        fragment: &[u8],
        sender_id: SenderId,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, FragError> {
        if fragment.len() < HEADER_SIZE {
            return Err(FragError::HeaderTooShort(fragment.len()));
        }
        let _frag_type = fragment[0];
        let seq = u16::from_be_bytes([fragment[1], fragment[2]]);
        let total = u16::from_be_bytes([fragment[3], fragment[4]]);
        let data = &fragment[HEADER_SIZE..];

        if total == 0 {
            return Err(FragError::ZeroTotal);
        }
        if seq >= total {
            return Err(FragError::SeqOutOfRange { seq, total });
        }

        let key = (sender_id, total);

        // C3: ceiling on simultaneous partial buffers. A new `total` key
        // beyond the cap is rejected; existing buffers are completed as
        // before (analogue of `preauth_frag` CapacityExhausted).
        if !self.buffers.contains_key(&key) {
            if self.buffers.len() >= MAX_PARTIAL_BUFFERS {
                tracing::debug!(
                    cap = MAX_PARTIAL_BUFFERS,
                    "ble: partial-buffer cap reached, fragment dropped"
                );
                return Err(FragError::CapacityExhausted(MAX_PARTIAL_BUFFERS));
            }
            // `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`: the share of one peer.
            // Without it the ceiling was checked against the whole map, and one peer
            // evicted the others while staying within its rights.
            if self.buffer_count_for_peer(sender_id) >= MAX_PARTIAL_BUFFERS_PER_PEER {
                tracing::debug!(
                    cap = MAX_PARTIAL_BUFFERS_PER_PEER,
                    "ble: per-peer partial-buffer cap reached, fragment dropped"
                );
                return Err(FragError::CapacityExhausted(MAX_PARTIAL_BUFFERS_PER_PEER));
            }
        }

        let buf = self.buffers.entry(key).or_insert_with(|| Buffer {
            started: now,
            last_seen: now,
            fragments: BTreeMap::new(),
            bytes: 0,
        });

        // `BLE-REASM-CHIMERA-ON-LOSS`, the second discriminator — TIME. Fragments of one
        // packet go to the radio back to back, in one send call; a gap of
        // seconds means the previous packet will no longer arrive, and what came is the
        // start of the next one. Without this rule a foreign LAST fragment
        // lands exactly in the hole of its own lost last one, and locally
        // these two cases are indistinguishable by anything but the pause.
        if now.saturating_duration_since(buf.last_seen) > INTER_FRAGMENT_TIMEOUT
            && !buf.fragments.is_empty()
        {
            tracing::debug!(
                gap_ms = now.saturating_duration_since(buf.last_seen).as_millis(),
                total,
                "ble: gap between fragments — previous buffer reset"
            );
            *buf = Buffer {
                // `started` survives the reset — see the field's doc block.
                started: buf.started,
                last_seen: now,
                fragments: BTreeMap::new(),
                bytes: 0,
            };
        }

        match buf.fragments.get(&seq) {
            Some(existing) if existing.as_slice() == data => {
                // a duplicate with the same data — ignore it.
                return Ok(None);
            }
            Some(_) => {
                // a duplicate with other data — buffer reset + error.
                self.buffers.remove(&key);
                return Err(FragError::DuplicateConflict(seq));
            }
            None => {
                // memory-DoS guard: a new fragment must not bloat the buffer
                // beyond MAX_REASSEMBLY_BYTES (total=65535 × large MTU).
                if buf.bytes + data.len() > MAX_REASSEMBLY_BYTES {
                    let have = buf.bytes;
                    self.buffers.remove(&key);
                    return Err(FragError::ReassemblyTooLarge {
                        have,
                        add: data.len(),
                        cap: MAX_REASSEMBLY_BYTES,
                    });
                }
                buf.bytes += data.len();
                buf.last_seen = now;
                buf.fragments.insert(seq, data.to_vec());
            }
        }

        // The second conjunct `(0..total).all(contains_key)` was removed as tautologically
        // true: `seq >= total` is rejected above, the buffer key contains
        // `total`, map keys are unique ⇒ `len == total` already implies completeness.
        // It was an O(n log n) scan for every assembled packet.
        if buf.fragments.len() == total as usize {
            // _reassemble: ordered concat 0..total.
            let mut packet = Vec::with_capacity(buf.bytes);
            for i in 0..total {
                packet.extend_from_slice(&buf.fragments[&i]);
            }
            self.buffers.remove(&key);
            return Ok(Some(packet));
        }
        Ok(None)
    }

    /// Remove all partial buffers for `peer`. Called from the
    /// converter task on `PeerDisconnected`, so that partial fragments of
    /// long-disconnected peers do not accumulate in the HashMap
    /// (SEC-2, fix BleReassembler leak).
    pub fn clear_peer(&mut self, peer: SenderId) {
        self.buffers.retain(|(p, _), _| *p != peer);
    }

    /// Evict incomplete buffers older than [`PARTIAL_BUFFER_TTL`] (by the
    /// creation time of the record — `Buffer::started`, which the reset by
    /// [`INTER_FRAGMENT_TIMEOUT`] deliberately does not touch). Called from the converter task
    /// (`transport_handle`), so that slow-drip partials do not pin memory until
    /// `PeerDisconnected` (C3 resource DoS). A successful assembly removes the buffer
    /// earlier, so only the really incomplete ones remain here.
    pub fn sweep(&mut self, now: Instant) {
        let before = self.buffers.len();
        self.buffers
            .retain(|_, buf| now.saturating_duration_since(buf.started) <= PARTIAL_BUFFER_TTL);
        let evicted = before - self.buffers.len();
        if evicted > 0 {
            tracing::debug!(evicted, "ble: swept expired partial-buffers");
        }
    }

    /// How many partial buffers for `peer` are currently in memory. Read by the
    /// [`MAX_PARTIAL_BUFFERS_PER_PEER`] guard and tests; a scan of the map is
    /// cheap — it is bounded by [`MAX_PARTIAL_BUFFERS`].
    pub(crate) fn buffer_count_for_peer(&self, peer: SenderId) -> usize {
        self.buffers.keys().filter(|(p, _)| *p == peer).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-2: `clear_peer` removes the partial buffers of the specified
    /// peer only and does not touch others'.
    #[test]
    fn clear_peer_removes_only_target_peer_buffers() {
        let peer_a: SenderId = [0xAA; ADDRESS_LEN];
        let peer_b: SenderId = [0xBB; ADDRESS_LEN];
        let mut reasm = BleReassembler::new();

        // Fill a partial for A: START fragment of packet 0..3 (total=3, seq=0).
        // The payload can be anything — the packet will not complete without seq=1,2.
        let frag_a_start = build_fragment(TYPE_START, 0, 3, &[0xA0, 0xA1]);
        assert_eq!(reasm.receive_fragment(&frag_a_start, peer_a), Ok(None));

        // Another partial for A with a different total — creates a second buffer key.
        let frag_a_other = build_fragment(TYPE_START, 0, 5, &[0xA2]);
        assert_eq!(reasm.receive_fragment(&frag_a_other, peer_a), Ok(None));

        // Partial for B: START total=2.
        let frag_b_start = build_fragment(TYPE_START, 0, 2, &[0xB0]);
        assert_eq!(reasm.receive_fragment(&frag_b_start, peer_b), Ok(None));

        assert_eq!(reasm.buffer_count_for_peer(peer_a), 2);
        assert_eq!(reasm.buffer_count_for_peer(peer_b), 1);

        // Clean up A.
        reasm.clear_peer(peer_a);

        // A is empty, B is untouched.
        assert_eq!(reasm.buffer_count_for_peer(peer_a), 0);
        assert_eq!(reasm.buffer_count_for_peer(peer_b), 1);

        // B can still assemble a packet: catch up with seq=1 (TYPE_END).
        let frag_b_end = build_fragment(TYPE_END, 1, 2, &[0xB1]);
        assert_eq!(
            reasm.receive_fragment(&frag_b_end, peer_b),
            Ok(Some(vec![0xB0, 0xB1]))
        );
        assert_eq!(reasm.buffer_count_for_peer(peer_b), 0);
    }

    /// `BLE-REASM-CHIMERA-ON-LOSS`: two packets of ONE size from one peer
    /// have no right to complement each other if the radio lost different
    /// fragments from each.
    ///
    /// The scene is deterministic and constructed, not accidental: the buffer is keyed by
    /// `(sender_id, total)`, there is no separate packet identifier on the wire,
    /// so a missing fragment of packet A can arrive from packet B.
    /// The reassembler catches a conflict on the same `seq` even today — but
    /// NON-overlapping sets (A kept 0 and 1, B only 2) were assembled
    /// into a chimera that went further up the stack as a genuine packet.
    #[test]
    fn interleaved_packets_of_equal_total_do_not_form_a_chimera() {
        let peer: SenderId = [0xCC; ADDRESS_LEN];
        let mut reasm = BleReassembler::new();
        let t0 = Instant::now();

        // Packet A (total=3): 0 and 1 arrived, fragment 2 was eaten by the radio.
        assert_eq!(
            reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 3, &[0xA0]), peer, t0),
            Ok(None)
        );
        assert_eq!(
            reasm.receive_fragment_at(
                &build_fragment(TYPE_CONTINUE, 1, 3, &[0xA1]),
                peer,
                t0 + Duration::from_millis(30)
            ),
            Ok(None)
        );

        // Packet B (total=3) — the NEXT send, after a pause: its 0 and 1 were eaten by the
        // radio, only the last one arrived. Previously it would land in A's hole.
        // The pause is counted from the LAST accepted fragment (t0+30 ms),
        // not from the start of the buffer — otherwise the window closes 30 ms earlier.
        let out = reasm.receive_fragment_at(
            &build_fragment(TYPE_END, 2, 3, &[0xB2]),
            peer,
            t0 + Duration::from_millis(30) + INTER_FRAGMENT_TIMEOUT + Duration::from_millis(1),
        );
        assert!(
            !matches!(out, Ok(Some(_))),
            "packet assembled from fragments of TWO different ones: {out:?}"
        );

        // The first packet's remnant did not survive the pause: the buffer restarted and holds
        // exactly one fragment of the NEW packet, not a mix of the two.
        assert_eq!(reasm.buffer_count_for_peer(peer), 1);
    }

    /// `BLE-REASM-CHIMERA-ON-LOSS`, a hole IN THE MIDDLE: a foreign fragment has no
    /// right to fill it — the discriminator is the same, the pause.
    ///
    /// The order CANNOT be the discriminator: out-of-order assembly is documented by the
    /// reference (`ble_fragment_compat::reassemble_out_of_order_and_types`) and
    /// is part of the BLE-interop red line — requiring order breaks it.
    #[test]
    fn middle_gap_is_not_filled_by_a_foreign_fragment_after_a_pause() {
        let peer: SenderId = [0xDD; ADDRESS_LEN];
        let mut reasm = BleReassembler::new();
        let t0 = Instant::now();

        assert_eq!(
            reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 3, &[0xA0]), peer, t0),
            Ok(None)
        );
        assert_eq!(
            reasm.receive_fragment_at(
                &build_fragment(TYPE_END, 2, 3, &[0xA2]),
                peer,
                t0 + Duration::from_millis(30)
            ),
            Ok(None),
            "out-of-order within one packet must reassemble — this is a red line"
        );
        // The radio ate seq=1 of its own packet; after the pause a FOREIGN seq=1 arrives.
        let out = reasm.receive_fragment_at(
            &build_fragment(TYPE_CONTINUE, 1, 3, &[0xB1]),
            peer,
            t0 + Duration::from_millis(30) + INTER_FRAGMENT_TIMEOUT + Duration::from_millis(1),
        );
        assert_eq!(out, Ok(None), "reassembly across a pause: {out:?}");
        assert_eq!(reasm.buffer_count_for_peer(peer), 1, "a new buffer started");
    }

    /// What the rule does NOT close is fixed by a test, not by default: two
    /// packets back to back within [`INTER_FRAGMENT_TIMEOUT`] still get spliced
    /// if the last fragment of the first is lost. There is no packet identifier on the
    /// wire; locally this case is indistinguishable from a continuation — closing it
    /// requires a field in the header, i.e. a decision on the BLE wire.
    #[test]
    fn back_to_back_packets_within_the_window_still_merge_known_residue() {
        let peer: SenderId = [0xEE; ADDRESS_LEN];
        let mut reasm = BleReassembler::new();
        let t0 = Instant::now();

        assert_eq!(
            reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 2, &[0xA0]), peer, t0),
            Ok(None)
        );
        // The last fragment of A is lost; fragment B arrives right after.
        let out = reasm.receive_fragment_at(
            &build_fragment(TYPE_END, 1, 2, &[0xB1]),
            peer,
            t0 + Duration::from_millis(10),
        );
        assert_eq!(
            out,
            Ok(Some(vec![0xA0, 0xB1])),
            "the remainder is acknowledged: reassembly is still possible within the window"
        );
    }

    /// `clear_peer` on an empty/unknown peer — no-op.
    #[test]
    fn clear_peer_unknown_is_noop() {
        let mut reasm = BleReassembler::new();
        reasm.clear_peer([0x42; ADDRESS_LEN]);
        assert_eq!(reasm.buffer_count_for_peer([0x42; ADDRESS_LEN]), 0);
    }

    /// C3: cap on partial buffers — a new `total` key beyond
    /// [`MAX_PARTIAL_BUFFERS`] is rejected; an existing key is completed.
    ///
    /// The map is filled by DIFFERENT peers: with
    /// [`MAX_PARTIAL_BUFFERS_PER_PEER`] one peer cannot exhaust the global ceiling,
    /// and this is exactly what the fix for
    /// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`.
    #[test]
    fn cap_rejects_new_total_keys_over_limit() {
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        // Fill the global cap with unique total keys (START seq=0 —
        // never completed without the rest of the seqs), per-peer share.
        let peers_needed = MAX_PARTIAL_BUFFERS.div_ceil(MAX_PARTIAL_BUFFERS_PER_PEER);
        let mut opened = 0usize;
        for p in 0..peers_needed {
            let peer: SenderId = [0xC0 + p as u8; ADDRESS_LEN];
            for k in 0..MAX_PARTIAL_BUFFERS_PER_PEER {
                if opened == MAX_PARTIAL_BUFFERS {
                    break;
                }
                let total = 2 + k as u16;
                let f = build_fragment(TYPE_START, 0, total, &[0x00]);
                assert_eq!(reasm.receive_fragment_at(&f, peer, t0), Ok(None));
                opened += 1;
            }
        }
        assert_eq!(opened, MAX_PARTIAL_BUFFERS);

        // A new peer with a new total beyond the global cap — rejected.
        let newcomer: SenderId = [0xFE; ADDRESS_LEN];
        let over = build_fragment(TYPE_START, 0, 0xFFFF, &[0x00]);
        assert_eq!(
            reasm.receive_fragment_at(&over, newcomer, t0),
            Err(FragError::CapacityExhausted(MAX_PARTIAL_BUFFERS))
        );
        assert_eq!(reasm.buffer_count_for_peer(newcomer), 0);

        // The existing key (total=2 of the first peer) still accepts
        // fragments and completes — the cap does not block already open buffers.
        let first: SenderId = [0xC0; ADDRESS_LEN];
        let end = build_fragment(TYPE_END, 1, 2, &[0x11]);
        assert_eq!(
            reasm.receive_fragment_at(&end, first, t0),
            Ok(Some(vec![0x00, 0x11]))
        );
    }

    /// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`, first half: the ceiling
    /// was computed over the WHOLE map, so one peer, having collected 64 incomplete
    /// buffers, refused reception to a genuine neighbour. The scene is precisely about
    /// eviction: first the greedy peer hits ITS OWN ceiling, then the neighbour
    /// arrives at the free space.
    ///
    /// Execution evidence: the buffer counters are taken for both peers, and the greedy one
    /// is stopped exactly at [`MAX_PARTIAL_BUFFERS_PER_PEER`], not at
    /// [`MAX_PARTIAL_BUFFERS`].
    #[test]
    fn one_peer_cannot_spend_the_whole_map_and_evict_a_real_neighbour() {
        let greedy: SenderId = [0x11; ADDRESS_LEN];
        let neighbour: SenderId = [0x22; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        // The greedy peer tries to open as many buffers as the whole
        // map holds. Exactly MAX_PARTIAL_BUFFERS_PER_PEER must be accepted.
        let mut accepted = 0usize;
        let mut refused = 0usize;
        for total in 2..(2 + MAX_PARTIAL_BUFFERS as u16) {
            let f = build_fragment(TYPE_START, 0, total, &[0x00]);
            match reasm.receive_fragment_at(&f, greedy, t0) {
                Ok(None) => accepted += 1,
                Err(FragError::CapacityExhausted(cap)) => {
                    assert_eq!(cap, MAX_PARTIAL_BUFFERS_PER_PEER);
                    refused += 1;
                }
                other => panic!("unexpected outcome at total={total}: {other:?}"),
            }
        }
        assert_eq!(accepted, MAX_PARTIAL_BUFFERS_PER_PEER);
        assert_eq!(refused, MAX_PARTIAL_BUFFERS - MAX_PARTIAL_BUFFERS_PER_PEER);
        assert_eq!(
            reasm.buffer_count_for_peer(greedy),
            MAX_PARTIAL_BUFFERS_PER_PEER
        );

        // The genuine neighbour comes after — and there is room for it.
        let start = build_fragment(TYPE_START, 0, 2, &[0xB0]);
        let end = build_fragment(TYPE_END, 1, 2, &[0xB1]);
        assert_eq!(reasm.receive_fragment_at(&start, neighbour, t0), Ok(None));
        assert_eq!(reasm.buffer_count_for_peer(neighbour), 1);
        assert_eq!(
            reasm.receive_fragment_at(&end, neighbour, t0),
            Ok(Some(vec![0xB0, 0xB1]))
        );
    }

    /// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`, second half: the TTL base
    /// was reset by the attacker itself. The reset by [`INTER_FRAGMENT_TIMEOUT`] replaced
    /// the buffer as a whole, along with `started`, so a peer dropping a fragment a bit more
    /// often than once per 2 s held the slot indefinitely — `sweep` did not evict it
    /// ever.
    ///
    /// Execution evidence for "the path was traversed": each drip carries seq=0 with
    /// DIFFERENT data. Had the reset not fired, the second such fragment would return
    /// [`FragError::DuplicateConflict`]; `Ok(None)` at each step is the
    /// proof that the reset branch was executed (12 times).
    #[test]
    fn a_dripping_peer_cannot_reset_the_ttl_of_its_own_buffer() {
        let peer: SenderId = [0x33; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        let step = INTER_FRAGMENT_TIMEOUT + Duration::from_millis(100);
        let drips = (PARTIAL_BUFFER_TTL.as_millis() / step.as_millis()) as u32 + 1;
        let mut now = t0;
        let mut resets = 0u32;
        for i in 0..drips {
            let f = build_fragment(TYPE_START, 0, 3, &[i as u8]);
            assert_eq!(
                reasm.receive_fragment_at(&f, peer, now),
                Ok(None),
                "drip {i}: the reset branch did not execute (otherwise it would be DuplicateConflict)"
            );
            if i > 0 {
                resets += 1;
            }
            now += step;
        }
        assert!(resets >= 1, "the scene did not run a single reset");
        assert_eq!(reasm.buffer_count_for_peer(peer), 1);
        // The age of the RECORD exceeds the TTL, although the last fragment has just arrived.
        assert!(now.saturating_duration_since(t0) > PARTIAL_BUFFER_TTL);

        reasm.sweep(now);
        assert_eq!(
            reasm.buffer_count_for_peer(peer),
            0,
            "the buffer survived the TTL: the attacker holds the reset base"
        );
    }

    /// C3: `sweep` evicts a stale incomplete buffer but does not touch
    /// a fresh one (TTL by the creation time of the record).
    #[test]
    fn sweep_evicts_stale_keeps_fresh() {
        let peer: SenderId = [0xDD; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        // An old partial at t0.
        let stale = build_fragment(TYPE_START, 0, 3, &[0xA0]);
        assert_eq!(reasm.receive_fragment_at(&stale, peer, t0), Ok(None));

        // A fresh partial (another total key) after the TTL.
        let t_fresh = t0 + PARTIAL_BUFFER_TTL;
        let fresh = build_fragment(TYPE_START, 0, 4, &[0xB0]);
        assert_eq!(reasm.receive_fragment_at(&fresh, peer, t_fresh), Ok(None));
        assert_eq!(reasm.buffer_count_for_peer(peer), 2);

        // Sweep after TTL+1s from t0: the old one (age > TTL) is evicted,
        // the fresh one (age = 1s) survives.
        reasm.sweep(t_fresh + Duration::from_secs(1));
        assert_eq!(reasm.buffer_count_for_peer(peer), 1);
    }

    /// C3: a successful assembly within the limits is not broken (regression guard).
    #[test]
    fn assembly_within_limits_unbroken() {
        let peer: SenderId = [0xEE; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        let start = build_fragment(TYPE_START, 0, 2, &[0x01, 0x02]);
        let end = build_fragment(TYPE_END, 1, 2, &[0x03]);
        assert_eq!(reasm.receive_fragment_at(&start, peer, t0), Ok(None));
        assert_eq!(
            reasm.receive_fragment_at(&end, peer, t0),
            Ok(Some(vec![0x01, 0x02, 0x03]))
        );
        assert_eq!(reasm.buffer_count_for_peer(peer), 0);
    }

    /// memory-DoS guard: a buffer whose assembly exceeds MAX_REASSEMBLY_BYTES
    /// is rejected on the overflowing fragment and reset.
    #[test]
    fn reassembly_over_cap_rejected_and_buffer_dropped() {
        let peer: SenderId = [0xDD; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        // Two fragments of 40 KB (total=2): the second will exceed 64 KB.
        let big = vec![0xAB; 40 * 1024];
        let f0 = build_fragment(TYPE_START, 0, 2, &big);
        let f1 = build_fragment(TYPE_END, 1, 2, &big);

        assert_eq!(reasm.receive_fragment_at(&f0, peer, t0), Ok(None));
        assert_eq!(reasm.buffer_count_for_peer(peer), 1);
        assert_eq!(
            reasm.receive_fragment_at(&f1, peer, t0),
            Err(FragError::ReassemblyTooLarge {
                have: 40 * 1024,
                add: 40 * 1024,
                cap: MAX_REASSEMBLY_BYTES,
            })
        );
        // The buffer is reset (it was not left pinned in memory).
        assert_eq!(reasm.buffer_count_for_peer(peer), 0);
    }

    fn build_fragment(frag_type: u8, seq: u16, total: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_SIZE + data.len());
        out.push(frag_type);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    /// `BLE-PARTIAL-BUFFERS-SHARE`: eight identities that each hold their full
    /// share do not stop reassembly for a ninth peer. Before the cure the
    /// global ceiling (64) was exactly eight shares, so the ninth got
    /// `CapacityExhausted` until the TTL freed a buffer.
    #[test]
    fn eight_peers_holding_their_shares_do_not_stop_a_ninth() {
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();
        for p in 0..8u8 {
            let peer: SenderId = [0x40 + p; ADDRESS_LEN];
            for k in 0..MAX_PARTIAL_BUFFERS_PER_PEER {
                let f = build_fragment(TYPE_START, 0, 2 + k as u16, &[0x00]);
                assert_eq!(reasm.receive_fragment_at(&f, peer, t0), Ok(None));
            }
            assert_eq!(
                reasm.buffer_count_for_peer(peer),
                MAX_PARTIAL_BUFFERS_PER_PEER
            );
        }
        let ninth: SenderId = [0x99; ADDRESS_LEN];
        let start = build_fragment(TYPE_START, 0, 2, &[0xC0]);
        let end = build_fragment(TYPE_END, 1, 2, &[0xC1]);
        assert_eq!(reasm.receive_fragment_at(&start, ninth, t0), Ok(None));
        assert_eq!(
            reasm.receive_fragment_at(&end, ninth, t0),
            Ok(Some(vec![0xC0, 0xC1]))
        );
    }
}
