// SPDX-License-Identifier: Apache-2.0
//! Packet size budget: the MTU and the MDU derived from it.
//!
//! Port of the arithmetic we did not have (`PKT-F12`). In RNS it lives in two
//! places: `Reticulum.MDU/HEADER_MAXSIZE/IFAC_MIN_SIZE` (how much fits —
//! computed in advance) and `Packet.pack()` (`Packet.py:235`, `raise IOError` when
//! `len(raw) > MTU` — every outgoing packet goes through this place). We had
//! neither: the only ceiling in the whole project was the literal `440` on one send path.
//!
//! # Why the numbers are NOT equal to the RNS ones
//!
//! RNS counts with a 16-byte address (`TRUNCATED_HASHLENGTH = 128`) and with the
//! AES-CBC token. We have a 24-byte address ([`min_identity::ADDRESS_LEN`]),
//! the `link_id` stayed 16 bytes ([`crate::link::LINK_ID_LEN`]), and on the wire
//! XChaCha20-Poly1305 (WIRE-CRYPTO-2). Therefore all constants here are derived from
//! our widths, not transcribed: changing [`min_identity::ADDRESS_LEN`]
//! recomputes them itself, and the test `budget_numbers_of_today` forces the author
//! of such a change to check the new numbers by eye.
//!
//! # What "fits" means
//!
//! The outgoing packet of an originator is a HEADER_1. A transit node rewrites it into
//! HEADER_2. In RNS it also appends its own `transport_id`, so the originator's budget
//! is not `MTU` but [`ORIGINATOR_WIRE_MAX`]: the packet must fit AFTER the relay. This
//! is exactly what RNS's `MDU = MTU - HEADER_MAXSIZE - IFAC_MIN_SIZE` encodes.
//!
//! TASK-625: our relay appends nothing — only the header bit changes. So
//! [`RELAY_GROWTH`] is zero (TASK-636), [`ORIGINATOR_WIRE_MAX`] equals
//! [`RELAYED_WIRE_MAX`], and the budgets below count no reserve for it.
//!
//! # What these constants do NOT promise
//!
//! That all our traffic fits into them is not promised, and this is measured, not
//! assumed (`sender::tests`, `ratchet_session::tests`):
//!
//! - opportunistic SINGLE-LXMF: overhead `100` B (header 27 + envelope 73),
//!   an empty LXMF body — 127 B ⇒ 287 bytes of text fit (`sender::tests`);
//! - the secure path (MLS-over-Link): overhead **206** B fixed
//!   (header 19 + Link seal 42 + MLS ≈ 145) ⇒ about 165 bytes remain for the text.
//!
//! Therefore `ensure_*` here is arithmetic and its check, NOT permission to send.
//! Who exactly drops the send, and who only records the excess in the log,
//! is decided by the caller: see `min_node::sender`.

use min_identity::ADDRESS_LEN;
use thiserror::Error;

use crate::link::{LINK_ID_LEN, RNS_MTU};

/// `Reticulum.MTU` — the ceiling of one packet on the wire.
pub const MTU: usize = RNS_MTU as usize;

/// `Reticulum.IFAC_MIN_SIZE` — the minimum reserve for the IFAC wrapper
/// (`ifac::apply_outbound` on TCP paths). It is always reserved: an interface
/// may be brought up with IFAC after the packet has already been built.
pub const IFAC_MIN_SIZE: usize = 1;

/// The header bytes before the address field: `flags(1) + hops(1)`.
/// The single declaration — `data`/`link`/`path` take it from here.
pub const PRE_TARGET_LEN: usize = 2;
/// The `context` byte after the address field.
pub const CONTEXT_LEN: usize = 1;

/// The reserve an originator leaves for a transit node's HEADER_1 → HEADER_2
/// rewrite. RNS appends its `transport_id` there; our relay appends nothing,
/// only the header bit changes (TASK-625), so the reserve is zero (TASK-636).
/// Kept as a name so a relay that ever grows the frame again has one place
/// to say so, and every budget below follows.
pub const RELAY_GROWTH: usize = 0;

/// HEADER_1 to a SINGLE addressee: `flags + hops + destination_hash + context`.
pub const HEADER_MINSIZE_SINGLE: usize = PRE_TARGET_LEN + ADDRESS_LEN + CONTEXT_LEN;
/// HEADER_2 to a SINGLE addressee (after relay).
pub const HEADER_MAXSIZE_SINGLE: usize = HEADER_MINSIZE_SINGLE + RELAY_GROWTH;
/// HEADER_1 to a LINK addressee: the address field is `link_id`, already 16 bytes.
pub const HEADER_MINSIZE_LINK: usize = PRE_TARGET_LEN + LINK_ID_LEN + CONTEXT_LEN;
/// HEADER_2 to a LINK addressee (after relay).
pub const HEADER_MAXSIZE_LINK: usize = HEADER_MINSIZE_LINK + RELAY_GROWTH;

/// The minimum AEAD envelope on the wire: `suite_tag(1) + nonce(24) + tag(16)`.
/// A mirror of `min_crypto::aead::AEAD_MIN_WIRE_LEN` — a literal, because
/// `min-crypto` here is only a dev-dep (the same trick as `data::MIN_TOKEN_LEN`).
/// Equality is checked not by eye but by the test `aead_overhead_matches_min_crypto`.
pub const AEAD_WIRE_OVERHEAD: usize = 1 + 24 + 16;

/// Masked pair hint of the v3 envelope (`min_crypto::pair_envelope`).
pub const PAIR_HINT_LEN: usize = 8;

/// An open pair ack, `pair_id(8) || tag(16)` (`min_crypto::pair_envelope::
/// PAIR_ACK_LEN`, TASK-170 §3.3) — the parse floor of its context. Checked
/// against min-crypto by `pair_ack_len_matches_min_crypto`.
pub const PAIR_ACK_LEN: usize = 8 + 16;

/// The shortest nearby message, `kind(1) || nonce(16)` (TASK-593,
/// `min_node::nearby`) — the parse floor of `CONTEXT_NEARBY`. Checked
/// against the node's layout by `nearby_min_len_matches_the_hello`.
pub const NEARBY_MIN_LEN: usize = 1 + 16;

/// The envelope overhead for a SINGLE addressee — the single-packet envelope v3 under a
/// pair (`min_crypto::pair_envelope::seal`, TASK-170 §4):
/// `ephemeral_x25519_pub(32) || pair_hint(8) || suite_tag(1) || nonce(24) ||
/// tag(16)`. The classical envelope, 8 B shorter, left the wire at step 6d.
pub const SINGLE_ENVELOPE_OVERHEAD: usize = 32 + PAIR_HINT_LEN + AEAD_WIRE_OVERHEAD;

/// The envelope overhead on top of a Link (`min_crypto::seal_link`):
/// `flags(1) || suite_tag(1) || nonce(24) || tag(16)`.
pub const LINK_ENVELOPE_OVERHEAD: usize = 1 + AEAD_WIRE_OVERHEAD;

/// `Reticulum.MDU` — how much remains for the payload of a SINGLE packet that
/// must survive a relay.
pub const MDU: usize = MTU - HEADER_MAXSIZE_SINGLE - IFAC_MIN_SIZE;

/// `Packet.ENCRYPTED_MDU` — how much remains for the plaintext under the envelope
/// to a SINGLE addressee (the LXMF body of an opportunistic send).
pub const ENCRYPTED_MDU: usize = MDU - SINGLE_ENVELOPE_OVERHEAD;

/// `Link.MDU` — how much remains for the plaintext in a packet addressed to
/// `link_id` that survives a relay. The anchor of the Resource part slicing would be this
/// number if it were computed from our widths (now `min_resource::consts::SDU`
/// = 431 is derived from the RNS 16-byte width + AES-CBC — see the report `PKT-F12`).
pub const LINK_MDU: usize = link_mdu_for(MTU);

/// TASK-354: [`LINK_MDU`] for a Link negotiated at `mtu`: the plaintext a
/// Link packet of that MTU carries. The Resource part of such a Link
/// (`min_resource` `sdu`) is this number.
pub const fn link_mdu_for(mtu: usize) -> usize {
    mtu - HEADER_MAXSIZE_LINK - IFAC_MIN_SIZE - LINK_ENVELOPE_OVERHEAD
}

/// TASK-354: [`RELAYED_WIRE_MAX`] for a Link packet on a hop of `mtu`.
pub const fn relayed_wire_max_for(mtu: usize) -> usize {
    mtu - IFAC_MIN_SIZE
}

/// The ceiling of a HEADER_1 packet at the originator: after a relay it grows by
/// [`RELAY_GROWTH`], and with [`IFAC_MIN_SIZE`] it must remain within [`MTU`].
pub const ORIGINATOR_WIRE_MAX: usize = MTU - IFAC_MIN_SIZE - RELAY_GROWTH;

// A change of the address width to a "wide" one must not silently push the budget into underflow:
// let the compilation fail, not the runtime.
const _: () = assert!(MTU > HEADER_MAXSIZE_SINGLE + IFAC_MIN_SIZE);
const _: () = assert!(MDU > SINGLE_ENVELOPE_OVERHEAD);
const _: () = assert!(MTU > HEADER_MAXSIZE_LINK + IFAC_MIN_SIZE + LINK_ENVELOPE_OVERHEAD);

/// The packet does not fit the budget. An analogue of RNS's
/// `IOError("Packet size ... exceeds MTU ...")` (`Packet.py:236`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("packet {len} B exceeds the budget {max} B")]
pub struct OversizeError {
    /// The actual length of the wire buffer.
    pub len: usize,
    /// The ceiling it exceeded.
    pub max: usize,
}

/// The check for our own (HEADER_1) packet: does it fit AFTER the relay.
pub fn ensure_relayable(wire: &[u8]) -> Result<(), OversizeError> {
    check(wire.len(), ORIGINATOR_WIRE_MAX)
}

/// The ceiling of an already-relayed (HEADER_2) packet: [`MTU`] minus the IFAC reserve.
///
/// A separate constant, because the number has two consumers with different
/// inputs: [`ensure_within_mtu`] measures a finished buffer, and the relay must
/// decide BEFORE serialization (`min_node::relay::prepare_relayed_data`,
/// `RELAY-DOES-NOT-CHECK-MTU`). Two places computing `MTU - IFAC_MIN_SIZE`
/// each in its own way would silently drift apart.
pub const RELAYED_WIRE_MAX: usize = relayed_wire_max_for(MTU);

/// The check for an already-relayed (HEADER_2) packet: does it fit into [`MTU`]
/// with the IFAC reserve.
pub fn ensure_within_mtu(wire: &[u8]) -> Result<(), OversizeError> {
    check(wire.len(), RELAYED_WIRE_MAX)
}

fn check(len: usize, max: usize) -> Result<(), OversizeError> {
    if len > max {
        return Err(OversizeError { len, max });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Today's numbers, written out explicitly. The test does not "check the
    /// arithmetic" (that would be circular) — it BREAKS when the address width or
    /// the AEAD suite changes, and thereby forces the budgets to be recomputed by eye,
    /// rather than inheriting a literal. Exactly this did not happen with the `440`, which
    /// survived the `ADDRESS_LEN` 16 → 24 migration silently.
    #[test]
    fn budget_numbers_of_today() {
        assert_eq!(ADDRESS_LEN, 24, "address changed width — recompute below");
        assert_eq!(LINK_ID_LEN, 16, "link_id changed width — recompute below");
        assert_eq!(MTU, 500);
        assert_eq!(HEADER_MINSIZE_SINGLE, 27);
        // TASK-636: no relay reserve, so HEADER_2 is as long as HEADER_1.
        assert_eq!(RELAY_GROWTH, 0);
        assert_eq!(HEADER_MAXSIZE_SINGLE, 27);
        assert_eq!(HEADER_MINSIZE_LINK, 19);
        assert_eq!(HEADER_MAXSIZE_LINK, 19);
        assert_eq!(AEAD_WIRE_OVERHEAD, 41);
        assert_eq!(SINGLE_ENVELOPE_OVERHEAD, 81);
        assert_eq!(LINK_ENVELOPE_OVERHEAD, 42);
        // 500 − 27 − 1 = 472; 472 − 81 = 391; 500 − 19 − 1 − 42 = 438; 500 − 1 = 499.
        assert_eq!(MDU, 472);
        assert_eq!(ENCRYPTED_MDU, 391);
        assert_eq!(LINK_MDU, 438);
        assert_eq!(ORIGINATOR_WIRE_MAX, 499);
    }

    /// The originator's budget — exactly the one after which the relay takes the packet beyond the
    /// MTU. Checked by addition, not by repeating the formula.
    #[test]
    fn originator_budget_is_exactly_what_survives_relay() {
        assert_eq!(ORIGINATOR_WIRE_MAX + RELAY_GROWTH + IFAC_MIN_SIZE, MTU);
        assert!(ensure_relayable(&vec![0u8; ORIGINATOR_WIRE_MAX]).is_ok());
        assert_eq!(
            ensure_relayable(&vec![0u8; ORIGINATOR_WIRE_MAX + 1]),
            Err(OversizeError {
                len: ORIGINATOR_WIRE_MAX + 1,
                max: ORIGINATOR_WIRE_MAX,
            })
        );
    }

    #[test]
    fn relayed_packet_budget_leaves_room_for_ifac() {
        assert!(ensure_within_mtu(&vec![0u8; MTU - IFAC_MIN_SIZE]).is_ok());
        assert!(ensure_within_mtu(&vec![0u8; MTU]).is_err());
    }

    /// A SINGLE packet exactly at the budget, built not by arithmetic but by the builder.
    #[test]
    fn single_packet_at_budget_fits_after_relay() {
        use crate::data::{DataPacket, CONTEXT_NONE};
        let token = vec![0xABu8; ENCRYPTED_MDU + SINGLE_ENVELOPE_OVERHEAD];
        let pkt = DataPacket::new([0x11; ADDRESS_LEN], token, CONTEXT_NONE);
        let wire = pkt.to_bytes();
        assert_eq!(wire.len(), ORIGINATOR_WIRE_MAX);
        assert!(ensure_relayable(&wire).is_ok());

        let mut relayed = pkt.clone();
        relayed.relayed = true;
        assert!(ensure_within_mtu(&relayed.to_bytes()).is_ok());
    }
}
