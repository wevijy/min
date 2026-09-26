// SPDX-License-Identifier: Apache-2.0
//! `PROP-OFFER-WIRE` (`plans/prop-peer-sync.md` steps 5–6): the `/offer`
//! codec — side A asks "which of these do you want", side B answers with a
//! bitmask.
//!
//! # Why the phase exists at all, and what it is worth
//!
//! It was **not** built on the strength of the design. Decision F9(a) of §6.0
//! made the push work first, over the client upload arm, and left `/offer`
//! waiting for a measurement. That measurement
//! (`docs/measure_prop_peer_push_cost_2026-09-21.txt`) priced a push without
//! an offer on a full mesh of `k` propagation nodes at exactly `(k-1)^2`
//! bodies per envelope — 4, 9 and 16 at `k` = 3, 4, 5, with no spread in 90
//! runs. The pre-registered reading that would have closed this task without
//! code ("the ratio is near 1, so an offer buys nothing") was refuted, and
//! the waste it named, `(k-1)(k-2)` bodies per envelope, is what this module
//! removes.
//!
//! # The wire
//!
//! Path `b"/offer"` — the reference's own name (`LXMPeer.py:14`), so a node
//! of either implementation answers the same hash.
//!
//! ```text
//! REQUEST  data: [0] 0x01 version
//!                [1..3]  u16 BE count, count <= MAX_OFFER_IDS
//!                [3..]   count x 16 B transient_id
//!
//! RESPONSE resp: [0] 0x01 version
//!                [1] status (the numbers of `SyncStatus`, LXMPeer.py:24-31)
//!                [2..4] u16 BE want-mask   -- ONLY when status == Ok
//! ```
//!
//! Both decoders demand the exact end of the buffer, as `/get`'s do: a
//! trailing byte is a different protocol, not a longer one.
//!
//! **The mask is positional and the position is the request's.** Bit `i`
//! (counting from the least significant) answers the `i`-th id of the
//! request, and a bit at or above `count` is a decode error rather than a
//! shrug — see [`OfferResponse::wanted`]. The responder cannot say anything
//! about an id the asker did not name, and a mask that tries to is either a
//! different version or a node trying to make the asker index past its own
//! page.
//!
//! # The gate, and what it is for (risk R3)
//!
//! A mask says whether an envelope was ever on this node — its queue or its
//! seen table, which remembers a delivered envelope for the whole of
//! `SEEN_TTL`. Anyone holding a `transient_id` (its sender; anyone who saw
//! the envelope go past) would otherwise learn from `/offer` whether the mail
//! arrived. So the answer carries a mask **only** for a node on this
//! operator's own peer list, and for everyone else it is a status and
//! nothing else — not a full mask, not an empty one. See [`authorize_offer`].
//!
//! Sans-io: no transport, no clock, no store. The node half is
//! `crate::node::prop_offer`.

use min_identity::ADDRESS_LEN;
use thiserror::Error;

use crate::propagation_sync::{SyncStatus, TRANSIENT_ID_LEN};

/// The request path, the reference's own (`LXMPeer.MESSAGE_OFFER_PATH`,
/// `LXMPeer.py:14`).
pub const OFFER_PATH: &[u8] = b"/offer";

/// Payload version. Not a flag: a new set of fields changes the length, and
/// an old decoder must not read a new payload — the same rule `/get` and the
/// `ver=4` envelope follow.
const PROP_OFFER_V1: u8 = 0x01;

/// How many ids one offer may name.
///
/// Sixteen, and the mask is exactly sixteen bits wide, so the two cannot
/// drift apart: a seventeenth id would have nowhere to be answered. The
/// arithmetic behind the number is [`OFFER_MASK_BITS`]'s assertion below plus
/// the packet budget, which is measured rather than computed — see
/// `offer_request_with_a_full_page_fits_the_wire` in `crate::node::prop_offer`.
pub const MAX_OFFER_IDS: usize = 16;

/// Bits in the want-mask. Tied to [`MAX_OFFER_IDS`] by an assertion because
/// they are one decision wearing two names: widen the page and the mask stops
/// being able to answer it, silently, for the ids past the sixteenth.
pub const OFFER_MASK_BITS: usize = u16::BITS as usize;
const _: () = assert!(
    MAX_OFFER_IDS <= OFFER_MASK_BITS,
    "the want-mask is u16: a page longer than 16 ids has bits it cannot answer"
);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OfferCodecError {
    #[error("offer payload decode failed: {0}")]
    Decode(String),
}

/// Side A's question: "of these, which do you not have?"
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferRequest {
    pub ids: Vec<[u8; TRANSIENT_ID_LEN]>,
}

impl OfferRequest {
    /// `ids` is truncated to [`MAX_OFFER_IDS`] here rather than at the call
    /// site, for the reason `SyncRequest::want` gives: a cap every caller
    /// recomputes is a cap one caller will one day compute differently.
    pub fn new(ids: Vec<[u8; TRANSIENT_ID_LEN]>) -> Self {
        let mut ids = ids;
        ids.truncate(MAX_OFFER_IDS);
        Self { ids }
    }

    pub fn encode(&self) -> Vec<u8> {
        let n = self.ids.len().min(MAX_OFFER_IDS);
        let mut out = Vec::with_capacity(3 + n * TRANSIENT_ID_LEN);
        out.push(PROP_OFFER_V1);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        for id in &self.ids[..n] {
            out.extend_from_slice(id);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, OfferCodecError> {
        let mut cur = Cursor::new(buf);
        cur.expect_version()?;
        let n = cur.u16()? as usize;
        if n > MAX_OFFER_IDS {
            return Err(OfferCodecError::Decode(format!(
                "offer count {n} > cap {MAX_OFFER_IDS}"
            )));
        }
        let mut ids = Vec::with_capacity(n);
        for _ in 0..n {
            ids.push(cur.transient_id()?);
        }
        cur.expect_eof()?;
        Ok(Self { ids })
    }
}

/// Side B's answer. A refusal carries no mask at all — that is the gate of
/// risk R3 in the shape of two bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferResponse {
    pub status: SyncStatus,
    /// Bit `i` set = "send me the `i`-th id of your request". Meaningless,
    /// and not encoded, unless `status` is [`SyncStatus::Ok`].
    pub want_mask: u16,
}

impl OfferResponse {
    pub fn error(status: SyncStatus) -> Self {
        Self {
            status,
            want_mask: 0,
        }
    }

    pub fn ok(want_mask: u16) -> Self {
        Self {
            status: SyncStatus::Ok,
            want_mask,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4);
        out.push(PROP_OFFER_V1);
        out.push(self.status.to_byte());
        if self.status == SyncStatus::Ok {
            out.extend_from_slice(&self.want_mask.to_be_bytes());
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, OfferCodecError> {
        let mut cur = Cursor::new(buf);
        cur.expect_version()?;
        let status = SyncStatus::from_byte(cur.byte()?)
            .ok_or_else(|| OfferCodecError::Decode("unknown status".into()))?;
        if status != SyncStatus::Ok {
            cur.expect_eof()?;
            return Ok(Self::error(status));
        }
        let want_mask = cur.u16()?;
        cur.expect_eof()?;
        Ok(Self::ok(want_mask))
    }

    /// The mask read against the request it answers: `count` flags, in the
    /// order the ids were offered.
    ///
    /// A bit set at or above `count` is an **error**, not a bit to ignore.
    /// The asker indexes its own page by these positions, so a mask that
    /// names a position the page does not have is either a version this node
    /// does not speak or an attempt to walk it off the end of its page; both
    /// end the round rather than being rounded down.
    pub fn wanted(&self, count: usize) -> Result<Vec<bool>, OfferCodecError> {
        if count > MAX_OFFER_IDS {
            return Err(OfferCodecError::Decode(format!(
                "offered {count} ids > cap {MAX_OFFER_IDS}"
            )));
        }
        let beyond = if count >= OFFER_MASK_BITS {
            0
        } else {
            self.want_mask >> count
        };
        if beyond != 0 {
            return Err(OfferCodecError::Decode(format!(
                "want-mask {:#06x} sets a bit past the {count} ids offered",
                self.want_mask
            )));
        }
        Ok((0..count).map(|i| self.want_mask & (1 << i) != 0).collect())
    }
}

/// Build the mask side B answers with, from a "is this one new to me"
/// predicate over the offered ids.
///
/// A bit is set exactly when the id is in neither the queue nor the seen
/// table — "new to me" in the only sense the offer means.
pub fn want_mask(
    ids: &[[u8; TRANSIENT_ID_LEN]],
    mut is_new: impl FnMut(&[u8; TRANSIENT_ID_LEN]) -> bool,
) -> u16 {
    let mut mask = 0u16;
    for (i, id) in ids.iter().take(MAX_OFFER_IDS).enumerate() {
        if is_new(id) {
            mask |= 1 << i;
        }
    }
    mask
}

/// What side B decided about an incoming `/offer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferAuth {
    /// A node on this operator's peer list, on a session that proved it.
    Peer([u8; ADDRESS_LEN]),
    /// Nobody gets a mask for this; the status is what goes back.
    Refused(SyncStatus),
}

/// The gate of risk R3, as a decision over two facts and nothing else.
///
/// `identified` is whether anyone at all named themselves on this Link
/// (`LINKIDENTIFY`); `peer` is `crate::peer_channel::peer_of`'s answer — the
/// address the **upgrade's transcript signature** proved, looked up in the
/// operator's list. The second is what matters; the first only separates two
/// refusals that an operator would otherwise have to tell apart by guessing:
///
/// - nobody named themselves at all — [`SyncStatus::NoIdentity`], `0xF0`;
/// - somebody did, and is not on the list — [`SyncStatus::NoAccess`], `0xF1`.
///
/// **An admitted client lands in the second**, and that is the whole point:
/// admission to `/get` is admission to one's own mailbox, and it must not
/// become admission to an oracle over everybody's. A classical
/// `LINKIDENTIFY`, however honest, never answers `Peer` here, because
/// `peer_of` asks the upgrade and not the claim.
pub fn authorize_offer(identified: bool, peer: Option<[u8; ADDRESS_LEN]>) -> OfferAuth {
    match peer {
        Some(address) => OfferAuth::Peer(address),
        None if identified => OfferAuth::Refused(SyncStatus::NoAccess),
        None => OfferAuth::Refused(SyncStatus::NoIdentity),
    }
}

/// One decision of the offer phase, counted. One name per decision, so a zero
/// says which decision was not reached rather than "nothing happened".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferCounter {
    /// Side A put an offer REQUEST on the wire. Once per round.
    Sent,
    /// Side A offered this many ids (added, not incremented): what the phase
    /// costs in payload, against the bodies it saves.
    Offered(u16),
    /// The peer wanted this many of them (added). `Offered - Wanted` is the
    /// traffic the phase removed.
    Wanted(u16),
    /// The mask came back empty: the round paid a Link, an upgrade and a
    /// packet to be told the peer needs nothing. The price of the phase in
    /// its own right, and the number §3.5 of the plan left `UNCONFIRMED`.
    Empty,
    /// The peer answered a status other than Ok, or a mask this node cannot
    /// read. The round ends; nothing is pushed blind.
    Refused,
    /// No answer inside the deadline — a node that does not speak `/offer`
    /// drops the path in silence (risk R8). Separate from [`Self::Refused`]
    /// because it is the only thing that tells "old peer" from "refusing
    /// peer".
    Timeout,
    /// Side B answered a peer's offer with a mask.
    Served,
    /// Side B refused an offer: the R3 gate firing, in a number.
    Denied,
}

/// `request_path_hash` for [`OFFER_PATH`] — `SHA-256("/offer")[:16]`.
pub fn offer_path_hash() -> [u8; min_packet::request::TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(OFFER_PATH)
}

// ───────────────────────────── cursor primitives ─────────────────────────────

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], OfferCodecError> {
        if self.pos + n > self.buf.len() {
            return Err(OfferCodecError::Decode(format!(
                "need {n} bytes at {}, have {}",
                self.pos,
                self.buf.len()
            )));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, OfferCodecError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, OfferCodecError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn transient_id(&mut self) -> Result<[u8; TRANSIENT_ID_LEN], OfferCodecError> {
        let b = self.take(TRANSIENT_ID_LEN)?;
        let mut out = [0u8; TRANSIENT_ID_LEN];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn expect_version(&mut self) -> Result<(), OfferCodecError> {
        match self.byte()? {
            PROP_OFFER_V1 => Ok(()),
            other => Err(OfferCodecError::Decode(format!(
                "unknown offer version {other:#04x}"
            ))),
        }
    }

    fn expect_eof(&self) -> Result<(), OfferCodecError> {
        if self.pos != self.buf.len() {
            return Err(OfferCodecError::Decode(format!(
                "trailing bytes: {} of {} read",
                self.pos,
                self.buf.len()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn tid(byte: u8) -> [u8; TRANSIENT_ID_LEN] {
        [byte; TRANSIENT_ID_LEN]
    }

    fn full_page() -> Vec<[u8; TRANSIENT_ID_LEN]> {
        (0..MAX_OFFER_IDS as u8).map(tid).collect()
    }

    #[test]
    fn a_request_survives_the_round_trip() {
        for n in [0usize, 1, 7, MAX_OFFER_IDS] {
            let req = OfferRequest::new(full_page().into_iter().take(n).collect());
            let wire = req.encode();
            assert_eq!(
                OfferRequest::decode(&wire).expect("decode"),
                req,
                "n = {n}: the request did not survive its own encoding"
            );
        }
    }

    #[test]
    fn a_response_survives_the_round_trip() {
        for r in [
            OfferResponse::ok(0x0000),
            OfferResponse::ok(0xFFFF),
            OfferResponse::ok(0b1010_0101),
            OfferResponse::error(SyncStatus::NoAccess),
            OfferResponse::error(SyncStatus::NoIdentity),
            OfferResponse::error(SyncStatus::Throttled),
        ] {
            let wire = r.encode();
            assert_eq!(OfferResponse::decode(&wire).expect("decode"), r, "{r:?}");
        }
    }

    /// The gate of R3 in the bytes: a refusal is two bytes and has no room
    /// for a mask, whatever the struct happens to hold.
    #[test]
    fn a_refusal_carries_no_mask_on_the_wire() {
        let mut refusal = OfferResponse::error(SyncStatus::NoAccess);
        // Even if a caller stuffed a mask in by hand, it must not be encoded.
        refusal.want_mask = 0xFFFF;
        let wire = refusal.encode();
        assert_eq!(
            wire.len(),
            2,
            "a refusal is version+status and nothing else: {wire:02x?}"
        );
        assert_eq!(wire[1], 0xF1, "the status is NoAccess");
        let back = OfferResponse::decode(&wire).expect("decode");
        assert_eq!(back.want_mask, 0, "a refusal decodes to no wants");
    }

    #[test]
    fn a_trailing_byte_is_refused_on_both_sides() {
        let mut req = OfferRequest::new(vec![tid(1)]).encode();
        req.push(0x00);
        assert!(
            OfferRequest::decode(&req).is_err(),
            "request: trailing byte"
        );

        let mut ok = OfferResponse::ok(0x0001).encode();
        ok.push(0x00);
        assert!(
            OfferResponse::decode(&ok).is_err(),
            "response: trailing byte"
        );

        let mut refused = OfferResponse::error(SyncStatus::NoAccess).encode();
        refused.push(0x00);
        assert!(
            OfferResponse::decode(&refused).is_err(),
            "a refusal with a mask glued on is not a refusal this node reads"
        );
    }

    /// A count over the cap is refused at the decoder, not clamped: the
    /// encoder truncates, so a wire count of 17 came from something that is
    /// not this encoder.
    #[test]
    fn a_count_over_the_cap_is_refused() {
        let mut wire = vec![PROP_OFFER_V1];
        wire.extend_from_slice(&((MAX_OFFER_IDS as u16) + 1).to_be_bytes());
        wire.extend(std::iter::repeat_n(
            0xAAu8,
            (MAX_OFFER_IDS + 1) * TRANSIENT_ID_LEN,
        ));
        let err = OfferRequest::decode(&wire).expect_err("17 ids must not decode");
        assert!(format!("{err}").contains("cap"), "{err}");
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let mut wire = OfferRequest::new(vec![tid(1)]).encode();
        wire[0] = 0x02;
        assert!(OfferRequest::decode(&wire).is_err());
        let mut wire = OfferResponse::ok(1).encode();
        wire[0] = 0x02;
        assert!(OfferResponse::decode(&wire).is_err());
    }

    /// A bit past the offered count is an error. The asker indexes its page
    /// by these positions; a mask that names a position the page does not
    /// have must not be silently narrowed to one that does.
    #[test]
    fn a_mask_bit_past_the_count_is_refused() {
        let resp = OfferResponse::ok(0b1000);
        assert!(
            resp.wanted(3).is_err(),
            "bit 3 set, three ids offered: out of range"
        );
        assert_eq!(
            resp.wanted(4).expect("in range"),
            vec![false, false, false, true]
        );
        // A full mask is legal only for a full page.
        assert!(OfferResponse::ok(0xFFFF).wanted(MAX_OFFER_IDS).is_ok());
        assert!(OfferResponse::ok(0xFFFF).wanted(15).is_err());
        // The empty mask is in range for every count, including zero.
        assert_eq!(
            OfferResponse::ok(0).wanted(0).expect("in range"),
            Vec::<bool>::new()
        );
    }

    #[test]
    fn the_mask_is_built_from_the_predicate_in_offer_order() {
        let ids = vec![tid(1), tid(2), tid(3), tid(4)];
        let known: HashSet<[u8; TRANSIENT_ID_LEN]> = [tid(2), tid(4)].into_iter().collect();
        let mask = want_mask(&ids, |id| !known.contains(id));
        assert_eq!(mask, 0b0101, "bits 0 and 2 are the ids B has never seen");
        assert_eq!(
            OfferResponse::ok(mask).wanted(ids.len()).expect("in range"),
            vec![true, false, true, false]
        );
    }

    /// The truth table of the R3 gate, all three rows. The middle row is the
    /// guard: an admitted client — one that did name itself and would pass
    /// `/get`'s own admission — is refused, and refused by a status that has
    /// no mask behind it.
    #[test]
    fn only_a_proved_listed_peer_is_a_peer() {
        const ADDR: [u8; ADDRESS_LEN] = [0x0B; ADDRESS_LEN];
        assert_eq!(
            authorize_offer(true, Some(ADDR)),
            OfferAuth::Peer(ADDR),
            "proved and listed"
        );
        assert_eq!(
            authorize_offer(true, None),
            OfferAuth::Refused(SyncStatus::NoAccess),
            "an admitted client is NOT a peer (risk R3)"
        );
        assert_eq!(
            authorize_offer(false, None),
            OfferAuth::Refused(SyncStatus::NoIdentity),
            "nobody named themselves at all"
        );
    }

    #[test]
    fn the_path_hash_is_its_own() {
        assert_ne!(
            offer_path_hash(),
            crate::propagation_sync::sync_path_hash(),
            "/offer and /get must not collide: one node serves both"
        );
        assert_eq!(
            offer_path_hash(),
            min_packet::request::truncated_hash(b"/offer")
        );
    }
}
