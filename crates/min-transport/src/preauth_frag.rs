// SPDX-License-Identifier: Apache-2.0
//! Generic pre-auth fragmenter — a transport-agnostic codec for
//! fragmenting the PQ Link handshake (S6-A, slice A1).
//!
//! Why separate from [`crate::ble::fragment`]: the BLE fragmenter is byte-exact
//! golden-locked against `ble-reticulum` (BLE-interop red-line) and keys
//! the buffer by `(sender_id, total)` with a FULL RESET of the buffer on conflict — this is
//! a 1-packet teardown of a foreign in-flight handshake from an unauthenticated
//! source. The pre-Link PQ handshake (ML-KEM-1024 EK/CT 1568B ≫ MTU)
//! is authenticated ONLY after assembly + verification of the LinkProof signature ⇒
//! reassembly runs BEFORE auth and must be DoS-resilient by construction.
//!
//! Differences from the BLE fragmenter (advisor checkpoint S6-A, R1/R4):
//! - **Buffer key = `hs_id` (16B)**, not `(sender, total)` ⇒ no
//!   cross-handshake poisoning (a fragment of handshake X cannot poison Y).
//! - **drop-not-wipe** on a duplicate-seq conflict: we reject ONE fragment
//!   ([`FragError::DuplicateConflict`]), the buffer is NOT wiped. The real
//!   integrity gate is the Ed25519 verification of the assembled bundle (A3/A4), so
//!   a bad fragment merely prevents a valid bundle from being assembled, rather than breaking
//!   the victim's assembly.
//! - **Structural bounds** (pre-auth memory): clamp `total` ≤
//!   [`MAX_FRAGMENTS`], a cap on the assembled size [`MAX_REASSEMBLY_BYTES`],
//!   a global cap on the number of concurrent buffers
//!   ([`ReassemblerLimits::max_buffers`]).
//!
//! Per-source cap + TTL + stateless cookie + handshake dedup = slice A2
//! (it needs source attribution and clocks — a layer ON TOP of this primitive).
//!
//! Wire header: `[hs_id:16][seq:u16 BE][total:u16 BE][payload]`,
//! [`HEADER_SIZE`] = 20. `seq` is 0-based; `total` is the number of fragments.

use std::collections::BTreeMap;
use std::collections::HashMap;

use thiserror::Error;

/// Length of the handshake identifier (the reassembly key).
pub const HS_ID_LEN: usize = 16;
/// Handshake identifier: random 16B, chosen by the initiator,
/// echoed by the responder; shared by all LR/LP fragments of one exchange.
pub type HandshakeId = [u8; HS_ID_LEN];

/// Header size: `hs_id(16) + seq(2 BE) + total(2 BE)`.
pub const HEADER_SIZE: usize = HS_ID_LEN + 2 + 2;

/// Cap on the number of fragments (pre-auth clamp). Legitimate maximum:
/// PQ bundle ~1640B at BLE MTU 185 → payload 165B/fragment → ≤10 fragments;
/// 64 leaves headroom for future larger bundles (PQ signatures S8) and at the same time
/// cuts off the attacker-controlled `total=65535` memory knob.
pub const MAX_FRAGMENTS: u16 = 64;

/// Cap on the assembled packet (pre-auth memory bound per buffer). PQ bundle
/// = 1601/1618B; 8 KiB leaves headroom and at the same time does not let one buffer balloon.
pub const MAX_REASSEMBLY_BYTES: usize = 8 * 1024;

/// Cap on the number of concurrent reassembly buffers (global, structural).
/// Per-source attribution = A2; here it is a coarse shared cap against an explosion of
/// hs_id keys.
pub const DEFAULT_MAX_BUFFERS: usize = 256;

/// Offset of the high byte of `seq` within the fragment.
const SEQ_HIGH_OFFSET: usize = HS_ID_LEN;
/// Offset of the high byte of `total` within the fragment.
const TOTAL_HIGH_OFFSET: usize = HS_ID_LEN + 2;

/// Structural marker of a pre-auth fragment: both high bytes of `seq`/`total`
/// are zero.
///
/// This is NOT a heuristic but a consequence of the receiver's clamps: `total > MAX_FRAGMENTS`
/// is rejected ([`FragError::TooManyFragments`]), and so is `seq >= total`
/// ([`FragError::SeqOutOfRange`]), and `MAX_FRAGMENTS` = 64 ⇒ both values
/// always fit in the low byte. A fragment with a set high byte never reaches the buffer
/// for any input, so the check discards nothing
/// legitimate.
///
/// Why it is exposed: since the marker byte stopped being a structurally
/// impossible `flags` byte (see `PREAUTH_FRAG_MARKER`), the discriminator became
/// double — the marker AND this check. It lives here, next to the format, not with the
/// caller: a predictor torn away from what it predicts drifts out of step with
/// it at the first edit of the header.
pub fn header_high_bytes_are_free(fragment: &[u8]) -> bool {
    fragment.len() >= HEADER_SIZE
        && fragment[SEQ_HIGH_OFFSET] == 0
        && fragment[TOTAL_HIGH_OFFSET] == 0
}

/// Read `hs_id` from the fragment header without a full reception. `None`
/// if the fragment is shorter than the header. Used by the guard layer (A2) for
/// per-source/dedup accounting before delegation to [`PreauthReassembler`].
pub fn peek_hs_id(fragment: &[u8]) -> Option<HandshakeId> {
    if fragment.len() < HEADER_SIZE {
        return None;
    }
    let mut hs_id: HandshakeId = [0u8; HS_ID_LEN];
    hs_id.copy_from_slice(&fragment[..HS_ID_LEN]);
    Some(hs_id)
}

/// Splitter of a packet into generic fragments. Stateless (per payload size).
#[derive(Debug, Clone, Copy)]
pub struct PreauthFragmenter {
    payload_size: usize,
}

impl PreauthFragmenter {
    /// `mtu` — cap on the size of one fragment on the wire (including the header).
    ///
    /// # Panics
    /// If `mtu <= HEADER_SIZE` (the payload does not fit — a config bug).
    pub fn new(mtu: usize) -> Self {
        assert!(
            mtu > HEADER_SIZE,
            "MTU {mtu} <= HEADER_SIZE {HEADER_SIZE} (payload_size <= 0)"
        );
        Self {
            payload_size: mtu - HEADER_SIZE,
        }
    }

    /// Payload per fragment = `mtu − HEADER_SIZE`.
    pub fn payload_size(&self) -> usize {
        self.payload_size
    }

    /// Splits `payload` into fragments under `hs_id`.
    ///
    /// An empty `payload` ⇒ 0 fragments (a boundary, not a wire case — a PQ bundle
    /// is never empty).
    ///
    /// # Panics
    /// If > [`MAX_FRAGMENTS`] is required (the caller must cut the payload
    /// to fit under the cap — this is not a runtime input from outside).
    pub fn fragment(&self, hs_id: HandshakeId, payload: &[u8]) -> Vec<Vec<u8>> {
        let num_fragments = payload.len().div_ceil(self.payload_size);
        assert!(
            num_fragments <= MAX_FRAGMENTS as usize,
            "payload {}B needs {num_fragments} fragments (max {MAX_FRAGMENTS})",
            payload.len()
        );
        let total = num_fragments as u16;
        let total_be = total.to_be_bytes();

        let mut fragments = Vec::with_capacity(num_fragments);
        for i in 0..num_fragments {
            let start_idx = i * self.payload_size;
            let end_idx = (start_idx + self.payload_size).min(payload.len());
            let data = &payload[start_idx..end_idx];

            let mut frag = Vec::with_capacity(HEADER_SIZE + data.len());
            frag.extend_from_slice(&hs_id);
            frag.extend_from_slice(&(i as u16).to_be_bytes());
            frag.extend_from_slice(&total_be);
            frag.extend_from_slice(data);
            fragments.push(frag);
        }
        fragments
    }
}

/// Errors of parsing/reassembling a pre-auth fragment. All of them are non-destructive for
/// the buffer (other than the buffer being absent altogether): each rejects ONE fragment.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FragError {
    /// Fragment shorter than the 20-byte header.
    #[error("fragment {0}B < HEADER_SIZE")]
    HeaderTooShort(usize),
    /// `total == 0` — an invalid header.
    #[error("total == 0")]
    ZeroTotal,
    /// `seq >= total` — seq out of range.
    #[error("seq {seq} >= total {total}")]
    SeqOutOfRange {
        /// Sequence number from the fragment header.
        seq: u16,
        /// Fragment count from the fragment header.
        total: u16,
    },
    /// `total` exceeds [`MAX_FRAGMENTS`] (pre-auth clamp).
    #[error("total {total} > MAX_FRAGMENTS {max}")]
    TooManyFragments {
        /// Fragment count from the fragment header.
        total: u16,
        /// The clamp, [`MAX_FRAGMENTS`].
        max: u16,
    },
    /// The same `seq` arrived with DIFFERENT data. The fragment is rejected, the buffer
    /// is KEPT (drop-not-wipe): integrity is decided by the Ed25519 verification of the bundle.
    #[error("duplicate seq {seq} with conflicting data — fragment rejected")]
    DuplicateConflict {
        /// Handshake whose buffer kept its data.
        hs_id: HandshakeId,
        /// Sequence number of the rejected fragment.
        seq: u16,
    },
    /// Assembly would exceed [`MAX_REASSEMBLY_BYTES`]. The fragment is rejected.
    #[error("buffer overflowed (> {0}B)")]
    BufferOverflow(usize),
    /// The cap on concurrent buffers has been reached — the new hs_id is rejected.
    #[error("buffer ceiling exhausted ({0})")]
    CapacityExhausted(usize),
}

#[derive(Debug)]
struct Buffer {
    total: u16,
    /// Sum of the lengths of the payloads already accepted (for [`MAX_REASSEMBLY_BYTES`]).
    bytes: usize,
    fragments: BTreeMap<u16, Vec<u8>>,
}

/// Reassembler bounds config.
#[derive(Debug, Clone, Copy)]
pub struct ReassemblerLimits {
    /// Global cap on the number of concurrent hs_id buffers.
    pub max_buffers: usize,
    /// Cap on the assembled size per buffer.
    pub max_reassembly_bytes: usize,
}

impl Default for ReassemblerLimits {
    fn default() -> Self {
        Self {
            max_buffers: DEFAULT_MAX_BUFFERS,
            max_reassembly_bytes: MAX_REASSEMBLY_BYTES,
        }
    }
}

/// Packet assembler from generic pre-auth fragments. The buffer is keyed by
/// `hs_id` ⇒ no cross-handshake poisoning.
#[derive(Debug)]
pub struct PreauthReassembler {
    buffers: HashMap<HandshakeId, Buffer>,
    limits: ReassemblerLimits,
}

impl Default for PreauthReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl PreauthReassembler {
    /// An assembler with the default [`ReassemblerLimits`].
    pub fn new() -> Self {
        Self::with_limits(ReassemblerLimits::default())
    }

    /// An assembler bounded by `limits`.
    pub fn with_limits(limits: ReassemblerLimits) -> Self {
        Self {
            buffers: HashMap::new(),
            limits,
        }
    }

    /// Number of live buffers (the A2 cap/TTL will read this).
    pub fn buffer_count(&self) -> usize {
        self.buffers.len()
    }

    /// Remove the buffer by hs_id (called by A2 on TTL / on Link teardown).
    pub fn drop_handshake(&mut self, hs_id: &HandshakeId) {
        self.buffers.remove(hs_id);
    }

    /// Accept one fragment. `Ok(Some(packet))` — assembled whole (the buffer
    /// is removed); `Ok(None)` — still waiting (or a benign duplicate with the same
    /// data). `Err` — the fragment is rejected, the buffer (if any) is kept.
    pub fn receive_fragment(&mut self, fragment: &[u8]) -> Result<Option<Vec<u8>>, FragError> {
        if fragment.len() < HEADER_SIZE {
            return Err(FragError::HeaderTooShort(fragment.len()));
        }
        let mut hs_id: HandshakeId = [0u8; HS_ID_LEN];
        hs_id.copy_from_slice(&fragment[..HS_ID_LEN]);
        let seq = u16::from_be_bytes([fragment[HS_ID_LEN], fragment[HS_ID_LEN + 1]]);
        let total = u16::from_be_bytes([fragment[HS_ID_LEN + 2], fragment[HS_ID_LEN + 3]]);
        let data = &fragment[HEADER_SIZE..];

        if total == 0 {
            return Err(FragError::ZeroTotal);
        }
        if total > MAX_FRAGMENTS {
            return Err(FragError::TooManyFragments {
                total,
                max: MAX_FRAGMENTS,
            });
        }
        if seq >= total {
            return Err(FragError::SeqOutOfRange { seq, total });
        }

        // A new hs_id under the cap?
        if !self.buffers.contains_key(&hs_id) && self.buffers.len() >= self.limits.max_buffers {
            return Err(FragError::CapacityExhausted(self.limits.max_buffers));
        }

        let buf = self.buffers.entry(hs_id).or_insert_with(|| Buffer {
            total,
            bytes: 0,
            fragments: BTreeMap::new(),
        });

        // total mismatch for an existing hs_id: we do NOT trust an overwrite
        // (pre-auth) — we reject the fragment and keep the buffer with the first total.
        if buf.total != total {
            return Err(FragError::DuplicateConflict { hs_id, seq });
        }

        match buf.fragments.get(&seq) {
            Some(existing) if existing.as_slice() == data => {
                return Ok(None); // benign duplicate
            }
            Some(_) => {
                // conflict: drop-not-wipe — we reject the fragment, the buffer stays intact.
                return Err(FragError::DuplicateConflict { hs_id, seq });
            }
            None => {
                if buf.bytes + data.len() > self.limits.max_reassembly_bytes {
                    return Err(FragError::BufferOverflow(self.limits.max_reassembly_bytes));
                }
                buf.bytes += data.len();
                buf.fragments.insert(seq, data.to_vec());
            }
        }

        if buf.fragments.len() == total as usize {
            let mut packet = Vec::with_capacity(buf.bytes);
            for i in 0..total {
                packet.extend_from_slice(&buf.fragments[&i]);
            }
            self.buffers.remove(&hs_id);
            return Ok(Some(packet));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HS_A: HandshakeId = [0xAA; HS_ID_LEN];
    const HS_B: HandshakeId = [0xBB; HS_ID_LEN];

    /// Round trip: fragmentation + assembly restores the payload byte-exact.
    #[test]
    fn fragment_reassemble_roundtrip() {
        let payload: Vec<u8> = (0..1601u32).map(|i| (i % 251) as u8).collect();
        let fr = PreauthFragmenter::new(185); // BLE MTU
        let frags = fr.fragment(HS_A, &payload);
        // 1601 / (185-20)=165 → ceil = 10 fragments.
        assert_eq!(frags.len(), 10);

        let mut reasm = PreauthReassembler::new();
        let mut out = None;
        for f in &frags {
            out = reasm.receive_fragment(f).unwrap();
        }
        assert_eq!(out.as_deref(), Some(payload.as_slice()));
        assert_eq!(reasm.buffer_count(), 0);
    }

    /// Out-of-order delivery assembles correctly.
    #[test]
    fn out_of_order_reassembly() {
        let payload: Vec<u8> = (0..500u32).map(|i| i as u8).collect();
        let fr = PreauthFragmenter::new(100);
        let mut frags = fr.fragment(HS_A, &payload);
        frags.reverse();

        let mut reasm = PreauthReassembler::new();
        let mut out = None;
        for f in &frags {
            out = reasm.receive_fragment(f).unwrap();
        }
        assert_eq!(out.as_deref(), Some(payload.as_slice()));
    }

    /// Two different hs_ids do not interfere with each other (no cross poisoning).
    #[test]
    fn distinct_handshakes_isolated() {
        let fr = PreauthFragmenter::new(60);
        let pa: Vec<u8> = vec![1; 200];
        let pb: Vec<u8> = vec![2; 200];
        let fa = fr.fragment(HS_A, &pa);
        let fb = fr.fragment(HS_B, &pb);

        let mut reasm = PreauthReassembler::new();
        // interleave
        let max = fa.len().max(fb.len());
        let mut done_a = None;
        let mut done_b = None;
        for i in 0..max {
            if i < fa.len() {
                if let Some(p) = reasm.receive_fragment(&fa[i]).unwrap() {
                    done_a = Some(p);
                }
            }
            if i < fb.len() {
                if let Some(p) = reasm.receive_fragment(&fb[i]).unwrap() {
                    done_b = Some(p);
                }
            }
        }
        assert_eq!(done_a, Some(pa));
        assert_eq!(done_b, Some(pb));
    }

    /// drop-not-wipe: a conflicting duplicate is rejected, the buffer is ALIVE and
    /// then assembled from the correct fragments.
    #[test]
    fn duplicate_conflict_drops_fragment_keeps_buffer() {
        let fr = PreauthFragmenter::new(40);
        let payload: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
        let frags = fr.fragment(HS_A, &payload); // 100/20=5 fragments
        assert!(frags.len() >= 3);

        let mut reasm = PreauthReassembler::new();
        // accept fragment 0
        assert_eq!(reasm.receive_fragment(&frags[0]).unwrap(), None);

        // inject seq=0 with other data — DuplicateConflict, the buffer stays intact.
        let mut poison = frags[0].clone();
        let last = poison.len() - 1;
        poison[last] ^= 0xFF;
        assert_eq!(
            reasm.receive_fragment(&poison),
            Err(FragError::DuplicateConflict {
                hs_id: HS_A,
                seq: 0
            })
        );
        assert_eq!(reasm.buffer_count(), 1); // NOT wiped

        // complete it with valid fragments — it assembles.
        let mut out = None;
        for f in &frags[1..] {
            out = reasm.receive_fragment(f).unwrap();
        }
        assert_eq!(out.as_deref(), Some(payload.as_slice()));
    }

    /// A benign duplicate (the same data) is ignored without an error.
    #[test]
    fn benign_duplicate_ignored() {
        let fr = PreauthFragmenter::new(40);
        let payload = vec![7u8; 60];
        let frags = fr.fragment(HS_A, &payload);
        let mut reasm = PreauthReassembler::new();
        assert_eq!(reasm.receive_fragment(&frags[0]).unwrap(), None);
        assert_eq!(reasm.receive_fragment(&frags[0]).unwrap(), None); // repeat
        assert_eq!(reasm.buffer_count(), 1);
    }

    #[test]
    fn header_too_short() {
        let mut reasm = PreauthReassembler::new();
        assert_eq!(
            reasm.receive_fragment(&[0u8; HEADER_SIZE - 1]),
            Err(FragError::HeaderTooShort(HEADER_SIZE - 1))
        );
    }

    #[test]
    fn zero_total_and_seq_out_of_range() {
        let mut frag = vec![0u8; HEADER_SIZE + 1];
        // hs_id=0..16, seq=0, total=0 (already zeros)
        let mut reasm = PreauthReassembler::new();
        assert_eq!(reasm.receive_fragment(&frag), Err(FragError::ZeroTotal));
        // seq>=total path: total=1, seq=1
        frag[HS_ID_LEN + 3] = 1; // total=1
        frag[HS_ID_LEN + 1] = 1; // seq=1
        assert_eq!(
            reasm.receive_fragment(&frag),
            Err(FragError::SeqOutOfRange { seq: 1, total: 1 })
        );
    }

    #[test]
    fn too_many_fragments_clamp() {
        let mut frag = vec![0u8; HEADER_SIZE + 1];
        let total = MAX_FRAGMENTS + 1;
        frag[HS_ID_LEN + 2..HS_ID_LEN + 4].copy_from_slice(&total.to_be_bytes());
        let mut reasm = PreauthReassembler::new();
        assert_eq!(
            reasm.receive_fragment(&frag),
            Err(FragError::TooManyFragments {
                total,
                max: MAX_FRAGMENTS
            })
        );
    }

    /// A total mismatch for the same hs_id is rejected (pre-auth: we do not trust
    /// an overwrite), the first buffer is kept.
    #[test]
    fn total_mismatch_rejected() {
        let fr = PreauthFragmenter::new(40);
        let frags = fr.fragment(HS_A, &[1u8; 60]); // total=3
        let mut reasm = PreauthReassembler::new();
        reasm.receive_fragment(&frags[0]).unwrap();

        // the same hs_id, a different total
        let mut other = vec![0u8; HEADER_SIZE + 1];
        other[..HS_ID_LEN].copy_from_slice(&HS_A);
        other[HS_ID_LEN + 3] = 9; // total=9, seq=0
        assert_eq!(
            reasm.receive_fragment(&other),
            Err(FragError::DuplicateConflict {
                hs_id: HS_A,
                seq: 0
            })
        );
        assert_eq!(reasm.buffer_count(), 1);
    }

    /// Global buffer cap: a new hs_id beyond the limit is rejected,
    /// existing ones continue to be accepted.
    #[test]
    fn capacity_exhausted_for_new_handshakes() {
        let fr = PreauthFragmenter::new(40);
        let limits = ReassemblerLimits {
            max_buffers: 2,
            ..Default::default()
        };
        let mut reasm = PreauthReassembler::with_limits(limits);

        let f0 = fr.fragment([0x01; 16], &[1u8; 60]);
        let f1 = fr.fragment([0x02; 16], &[1u8; 60]);
        let f2 = fr.fragment([0x03; 16], &[1u8; 60]);
        reasm.receive_fragment(&f0[0]).unwrap();
        reasm.receive_fragment(&f1[0]).unwrap();
        assert_eq!(reasm.buffer_count(), 2);

        // the third hs_id — rejected
        assert_eq!(
            reasm.receive_fragment(&f2[0]),
            Err(FragError::CapacityExhausted(2))
        );
        // but the existing hs_id is still accepted
        assert_eq!(reasm.receive_fragment(&f0[1]).unwrap(), None);
    }

    /// max_reassembly_bytes: overflowing the buffer rejects the fragment.
    #[test]
    fn buffer_overflow_rejected() {
        let fr = PreauthFragmenter::new(HEADER_SIZE + 100); // payload 100B/fragment
        let limits = ReassemblerLimits {
            max_reassembly_bytes: 150,
            ..Default::default()
        };
        let mut reasm = PreauthReassembler::with_limits(limits);
        let frags = fr.fragment(HS_A, &vec![9u8; 300]); // 3 fragments x 100B
        assert_eq!(reasm.receive_fragment(&frags[0]).unwrap(), None); // 100B
                                                                      // the second would bring it to 200 > 150 → overflow
        assert_eq!(
            reasm.receive_fragment(&frags[1]),
            Err(FragError::BufferOverflow(150))
        );
    }

    /// drop_handshake removes the buffer.
    #[test]
    fn drop_handshake_clears_buffer() {
        let fr = PreauthFragmenter::new(40);
        let frags = fr.fragment(HS_A, &[1u8; 60]);
        let mut reasm = PreauthReassembler::new();
        reasm.receive_fragment(&frags[0]).unwrap();
        assert_eq!(reasm.buffer_count(), 1);
        reasm.drop_handshake(&HS_A);
        assert_eq!(reasm.buffer_count(), 0);
    }
}
