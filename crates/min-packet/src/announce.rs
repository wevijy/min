// SPDX-License-Identifier: Apache-2.0
//! Reticulum announce packet.
//!
//! ANNOUNCE-A5 (slim announce): the periodic business card carries only what is
//! needed to **learn that a path exists**. PQ material (ML-DSA-65 pub
//! 1952 B + signature 3309 B) is removed from the wire — it travels addressed, on request,
//! once per contact lifetime (`min_ratchet::pq_bundle`, slices A3a/A3b/A4).
//! Wire format (HEADER_1, BROADCAST, SINGLE, ANNOUNCE, without ratchet):
//!
//! ```text
//! flags (1)            = 0x01
//! hops (1)             = 0
//! destination_hash (24)  = ADDRESS_LEN (A1: was 16)
//! context (1)          = 0x00 (NONE)
//! public_key (64)      = X25519_pub || Ed25519_pub
//! name_hash (10)
//! random_hash (10)     = 5 random + 5 timestamp BE seconds
//! signature (64)       = Ed25519(signed_data)
//! app_data (variable)  = profile v2 WITHOUT a prekey (`prekey_len = 0`)
//! ```
//! where `signed_data = destination_hash || public_key || name_hash ||
//! random_hash || app_data`. In total **175 B** without app_data (was 5428) —
//! parity with Reticulum. On the wire with the profile it is 187 B (measurement
//! `line_convergence`, 2026-07-29) = **2 BLE fragments instead of 39**.
//!
//! # What the signature gives, and what it does not
//!
//! Ed25519 covers `destination_hash` (anti-replay, binding to the specific
//! card) and proves ownership of `public_key`. But **the address cannot be recomputed from
//! the slim card**: address = `H(name_hash ‖ H(X25519 ‖ Ed25519 ‖
//! ML-DSA_pub))[:ADDRESS_LEN]` (S8c), and the ML-DSA key is no longer in it.
//! Therefore anyone may name ANY address in a card and honestly sign
//! it with their own key — an announce for an unknown address is an **unverified
//! hint "the path there runs through me"**, not a statement about identity.
//!
//! Hence the signature of [`AnnouncePacket::verify`]: it requires an explicit statement of
//! whether we already know this address's ML-DSA key.
//!
//! - `known_mldsa = None` — the address is not checked, a **core-only** identity is
//!   returned. Good for remembering a path; storage does not let such a record
//!   pass as verified (A2: a core-only upsert does not touch the keys).
//! - `known_mldsa = Some(k)` — the address is recomputed and must match. This is
//!   S8c in full: the path of an **already known** peer cannot be hijacked,
//!   because foreign core keys with its ML-DSA key give a different address.
//!
//! The difference between the two branches is the price of the slim: under a quantum adversary
//! the route to a new address is not protected, and
//! the displayed profile text — but not the authenticity of the identity, nor the content of
//! the correspondence, which the PQ bundle and MLS on top of it hold.
//!
//! Hard cutover: the format is NOT compatible with python-rns, nor with the previous
//! hybrid announce (zero users).

use min_identity::{
    Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN, ML_DSA_65_PUB_LEN, NAME_HASH_LEN,
};
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType};

/// Length of the announced core public key, `X25519_pub || Ed25519_pub`.
pub const PUBLIC_KEY_LEN: usize = min_identity::CORE_PUBLIC_LEN;
/// Length of `random_hash`: 5 random bytes and 5 bytes of Unix seconds.
pub const RANDOM_HASH_LEN: usize = 10;
/// Length of the Ed25519 signature over `signed_data`.
pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;
/// Context byte of a regular announce.
pub const CONTEXT_NONE: u8 = 0x00;
/// `Packet.PATH_RESPONSE = 0x0B` — an announce sent in reply to a path request.
/// The wire format is identical to a regular announce; only the context byte differs.
pub const CONTEXT_PATH_RESPONSE: u8 = 0x0B;
/// Minimum size of a HEADER_1 announce packet without app_data — **175 bytes**
/// (A5: was 5428, of which 5261 — the ML-DSA pubkey + signature). The byte layout
/// is pinned by `golden_vector_slim_announce_layout`.
pub const MIN_ANNOUNCE_LEN_HEADER1: usize =
    1 + 1 + ADDRESS_LEN + 1 + PUBLIC_KEY_LEN + NAME_HASH_LEN + RANDOM_HASH_LEN + SIGNATURE_LEN;
/// Minimum size of a HEADER_2 announce packet (with transport_id) without app_data:
/// the HEADER_1 minimum + `ADDRESS_LEN` bytes of transport_id.
pub const MIN_ANNOUNCE_LEN_HEADER2: usize = MIN_ANNOUNCE_LEN_HEADER1 + ADDRESS_LEN;
/// An alias for backward compatibility — equal to the HEADER_1 minimum.
pub const MIN_ANNOUNCE_LEN: usize = MIN_ANNOUNCE_LEN_HEADER1;

/// Ceiling of `app_data` on RECEIVE — **512 bytes**.
///
/// Before this constant there was no upper bound at all: [`AnnouncePacket::from_bytes`]
/// took the entire buffer tail, and the only bound was the transport read buffer —
/// 64 KiB for TCP (`tcp_client::MAX_PENDING_FRAME`,
/// `tcp_server::MAX_PENDING_FRAME`), the same for the UDP datagram of AutoInterface and
/// for the BLE reassembler (`ble::fragment::MAX_REASSEMBLY_BYTES`), while HDLC has no frame
/// ceiling at all. So a foreign card could bring ≈65 KiB, which we would
/// copy into a `Vec`, run through Ed25519 verify (the signature covers
/// `app_data`) and lay out in `PathTable`/`known_destinations`. This is a remote DoS from an
/// UNKNOWN node, not malformed input from our own user: on sending, the name and
/// status are cut long ago (`min_node::profile`, 128 + 256 B).
///
/// Why 512 and not an MTU-derived number. Our own sender is entitled to
/// emit `app_data` up to **391 B** (profile v2: tag + 2+128 name + 2+256
/// status + 2+0 prekey). A ceiling below 391 would silence the cards of our own
/// users with a long name and status — the DoS fix would switch the network off.
/// 512 — the nearest power of two above 391: a margin of 121 B for a future profile field,
/// and at the same time 128 times below the former actual limit of 64 KiB
/// (the whole announce: ≤ 711 B against 65,536 B). The link to the number 391 is checked
/// not by eye but by the test `min_node::profile::worst_case_profile_fits_announce_app_data_cap`
/// — by the same technique as `mtu::AEAD_WIRE_OVERHEAD` (a crate lower in the dependencies
/// cannot reference a constant of a crate higher up).
///
/// What this ceiling does NOT promise: that an accepted announce fits the wire budget.
/// A card at this cap is past [`crate::mtu::ORIGINATOR_WIRE_MAX`], and the cap
/// is not narrowed for it: receiving must be wider than sending. The two other
/// halves hold the wire: our own sender trims the status to the relay budget
/// (`min_node::profile`, `ANNOUNCE-SEND-NO-MTU-GATE`), and a relay drops a copy
/// past the wire (`min_node::relay::AnnounceRelay::Oversize`).
pub const MAX_APP_DATA_LEN: usize = 512;

/// A slim announce, as built for sending or parsed from the wire (see the
/// module doc for the layout and what its signature proves).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncePacket {
    /// The announced address; covered by the signature, but not recomputable
    /// from the card alone.
    pub destination_hash: [u8; ADDRESS_LEN],
    /// The announcer's core public key, `X25519_pub || Ed25519_pub`.
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// Name hash of the announced destination.
    pub name_hash: [u8; NAME_HASH_LEN],
    /// Supplied by the caller of [`AnnouncePacket::build`]; on the air, 5
    /// random bytes followed by 5 bytes of Unix seconds, big-endian.
    pub random_hash: [u8; RANDOM_HASH_LEN],
    /// Ed25519 signature over `signed_data` (see the module doc).
    pub signature: [u8; SIGNATURE_LEN],
    /// Application data (the profile), at most [`MAX_APP_DATA_LEN`] bytes on
    /// receipt.
    pub app_data: Vec<u8>,
    /// Hop count on receipt (incremented by each relay).
    pub hops: u8,
    /// Transport id of the relay — present only if the packet arrived with HEADER_2.
    /// `to_bytes()` always emits HEADER_1 (an outgoing announce without relay).
    pub transport_id: Option<[u8; ADDRESS_LEN]>,
    /// `true` if the announce was received with `context = PATH_RESPONSE (0x0B)` —
    /// a relay node's reply to our path request; the wire format matches a regular announce.
    pub is_path_response: bool,
}

/// Why [`AnnouncePacket::from_bytes`] rejected a buffer.
#[derive(Debug, Error)]
pub enum AnnounceParseError {
    /// The buffer is shorter than the minimum announce for its header type.
    #[error("buffer too short: {got} bytes, minimum {min}")]
    TooShort {
        /// Length of the buffer received, in bytes.
        got: usize,
        /// [`MIN_ANNOUNCE_LEN_HEADER1`] or [`MIN_ANNOUNCE_LEN_HEADER2`].
        min: usize,
    },
    /// The context byte is neither [`CONTEXT_NONE`] nor
    /// [`CONTEXT_PATH_RESPONSE`]; carries the byte.
    #[error("unexpected context = 0x{0:02x}, expected 0x00 (NONE) or 0x0B (PATH_RESPONSE)")]
    UnexpectedContext(u8),
    /// The flags byte is not an announce to a SINGLE destination with the
    /// context flag clear (a ratchet announce is not supported); carries the
    /// byte.
    #[error(
        "unsupported flags 0x{0:02x}: expected an announce to SINGLE without the context flag"
    )]
    UnsupportedFlags(u8),
    /// `app_data` is longer than [`MAX_APP_DATA_LEN`].
    #[error("app_data {got} bytes exceeds the ceiling {max}")]
    AppDataTooLong {
        /// Length of `app_data` received, in bytes.
        got: usize,
        /// The ceiling, [`MAX_APP_DATA_LEN`].
        max: usize,
    },
}

impl AnnouncePacket {
    /// Build and sign an announce. `random_hash` is supplied from outside (testability and
    /// the ability to fix the timestamp in `[5..10]` for the golden test).
    ///
    /// For over-the-air use `random_hash` is built as
    /// `5 random bytes || 5 bytes UNIX-time-seconds big-endian` — the format of reference RNS.
    pub fn build(
        identity: &PrivateIdentity,
        destination: &Destination,
        random_hash: [u8; RANDOM_HASH_LEN],
        app_data: &[u8],
    ) -> Self {
        Self::build_for(
            identity,
            destination.hash,
            destination.name_hash,
            random_hash,
            app_data,
        )
    }

    /// [`AnnouncePacket::build`] for an address that is not recomputed from
    /// `identity`: a rendezvous address answers with a key derived for it
    /// (TASK-598), and no `Destination` stands behind the pair.
    pub fn build_for(
        identity: &PrivateIdentity,
        destination_hash: [u8; ADDRESS_LEN],
        name_hash: [u8; NAME_HASH_LEN],
        random_hash: [u8; RANDOM_HASH_LEN],
        app_data: &[u8],
    ) -> Self {
        let public_key = identity.public_bytes();

        let signed = build_signed_data(
            &destination_hash,
            &public_key,
            &name_hash,
            &random_hash,
            app_data,
        );

        let signature = identity.sign(&signed);

        Self {
            destination_hash,
            public_key,
            name_hash,
            random_hash,
            signature,
            app_data: app_data.to_vec(),
            hops: 0,
            transport_id: None,
            is_path_response: false,
        }
    }

    /// Serialize to wire bytes (without HDLC framing).
    ///
    /// If `transport_id` = `None` → HEADER_1 BROADCAST (originator).
    /// If `transport_id` = `Some(_)` → HEADER_2 TRANSPORT (relay): between `hops` and
    /// `destination_hash` the `ADDRESS_LEN`-byte (24) transport_id is written
    /// (= the hash of the intermediate node).
    /// This is what reference RNS does in `Transport.transport_outgoing`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (header_type, transport_type, extra) =
            crate::header::relay_header_parts(self.transport_id.is_some());
        let flags = PacketFlags {
            header_type,
            context_flag: false,
            transport_type,
            destination_type: DestinationType::Single,
            packet_type: PacketType::Announce,
        };

        let mut out = Vec::with_capacity(MIN_ANNOUNCE_LEN_HEADER1 + extra + self.app_data.len());
        out.push(flags.pack());
        out.push(self.hops);
        if let Some(tid) = &self.transport_id {
            out.extend_from_slice(tid);
        }
        out.extend_from_slice(&self.destination_hash);
        out.push(if self.is_path_response {
            CONTEXT_PATH_RESPONSE
        } else {
            CONTEXT_NONE
        });
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.name_hash);
        out.extend_from_slice(&self.random_hash);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.app_data);
        out
    }

    /// Parse wire bytes into an `AnnouncePacket`. HEADER_1 (originator) and
    /// HEADER_2 (via transport relay) are supported, both without ratchet.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, AnnounceParseError> {
        if buf.len() < MIN_ANNOUNCE_LEN_HEADER1 {
            return Err(AnnounceParseError::TooShort {
                got: buf.len(),
                min: MIN_ANNOUNCE_LEN_HEADER1,
            });
        }

        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        let supported_base = !flags.context_flag
            && flags.destination_type == DestinationType::Single
            && flags.packet_type == PacketType::Announce;
        if !supported_base {
            return Err(AnnounceParseError::UnsupportedFlags(flags_byte));
        }

        let hops = buf[1];

        let (transport_id, mut cursor) = match flags.header_type {
            HeaderType::Header1 => (None, 2usize),
            HeaderType::Header2 => {
                if buf.len() < MIN_ANNOUNCE_LEN_HEADER2 {
                    return Err(AnnounceParseError::TooShort {
                        got: buf.len(),
                        min: MIN_ANNOUNCE_LEN_HEADER2,
                    });
                }
                let mut tid = [0u8; ADDRESS_LEN];
                tid.copy_from_slice(&buf[2..2 + ADDRESS_LEN]);
                (Some(tid), 2 + ADDRESS_LEN)
            }
        };

        let mut destination_hash = [0u8; ADDRESS_LEN];
        destination_hash.copy_from_slice(&buf[cursor..cursor + ADDRESS_LEN]);
        cursor += ADDRESS_LEN;

        let context_byte = buf[cursor];
        let is_path_response = match context_byte {
            CONTEXT_NONE => false,
            CONTEXT_PATH_RESPONSE => true,
            other => return Err(AnnounceParseError::UnexpectedContext(other)),
        };
        cursor += 1;

        let mut public_key = [0u8; PUBLIC_KEY_LEN];
        public_key.copy_from_slice(&buf[cursor..cursor + PUBLIC_KEY_LEN]);
        cursor += PUBLIC_KEY_LEN;

        let mut name_hash = [0u8; NAME_HASH_LEN];
        name_hash.copy_from_slice(&buf[cursor..cursor + NAME_HASH_LEN]);
        cursor += NAME_HASH_LEN;

        let mut random_hash = [0u8; RANDOM_HASH_LEN];
        random_hash.copy_from_slice(&buf[cursor..cursor + RANDOM_HASH_LEN]);
        cursor += RANDOM_HASH_LEN;

        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(&buf[cursor..cursor + SIGNATURE_LEN]);
        cursor += SIGNATURE_LEN;

        // The only variable-length announce field — and so far the only one without an
        // upper bound (see [`MAX_APP_DATA_LEN`]). We measure the tail AFTER the cursor,
        // not the length of the whole buffer: HEADER_2 has an extra `ADDRESS_LEN` bytes of
        // transport_id in front, and a buffer-based ceiling would cut relayed cards by 24 B
        // before its own.
        let app_data_len = buf.len() - cursor;
        if app_data_len > MAX_APP_DATA_LEN {
            return Err(AnnounceParseError::AppDataTooLong {
                got: app_data_len,
                max: MAX_APP_DATA_LEN,
            });
        }
        let app_data = buf[cursor..].to_vec();

        Ok(Self {
            destination_hash,
            public_key,
            name_hash,
            random_hash,
            signature,
            app_data,
            hops,
            transport_id,
            is_path_response,
        })
    }

    /// Verify the Ed25519 signature and — if the ML-DSA key of this address is already known —
    /// recompute the address (S8c). Returns a **core-only** [`PublicIdentity`]:
    /// the slim card does not carry a PQ key, so there is nothing to add to the knowledge about
    /// the peer's keys (see `Store::known_dest_upsert` — a core-only record must not
    /// overwrite a verified one).
    ///
    /// `known_mldsa` is a parameter, not a lookup inside, because the decision
    /// "we check the address or accept the hint" must be made explicitly at
    /// each call site:
    ///
    /// - `None` — we know nothing about such an address yet. The address is NOT checked:
    ///   any node may name any address. Good only for remembering the path;
    ///   the TOFU decision about identity is made by a human (SEC-15), and the keys
    ///   arrive via the PQ bundle (A3b/A4).
    /// - `Some(k)` — the peer is already verified (the bundle has been pulled). Then the address
    ///   is recomputed from the card's `public_key` AND `k`, and must match.
    ///   This very branch prevents **hijacking the path of a known peer**: with
    ///   foreign core keys the address will not match, and picking core keys to fit a
    ///   ready address = breaking SHA-256.
    pub fn verify(
        &self,
        known_mldsa: Option<&[u8; ML_DSA_65_PUB_LEN]>,
    ) -> Result<PublicIdentity, AnnounceVerifyError> {
        let pub_identity = PublicIdentity::from_bytes(&self.public_key)
            .map_err(|_| AnnounceVerifyError::InvalidPublicKey)?;

        let signed = build_signed_data(
            &self.destination_hash,
            &self.public_key,
            &self.name_hash,
            &self.random_hash,
            &self.app_data,
        );

        if !pub_identity.verify(&signed, &self.signature) {
            return Err(AnnounceVerifyError::BadSignature);
        }

        // S8c in the scope available after the slim: the address commits to the ML-DSA key,
        // so it can be checked exactly when we have that key.
        if let Some(mldsa_public) = known_mldsa {
            let bound = PublicIdentity::from_core_and_mldsa(&self.public_key, mldsa_public)
                .map_err(|_| AnnounceVerifyError::InvalidPublicKey)?;
            let expected = min_identity::compute_destination_hash_from_name_hash(
                &self.name_hash,
                &bound.hash(),
            );
            if expected != self.destination_hash {
                return Err(AnnounceVerifyError::DestinationMismatch);
            }
        }

        Ok(pub_identity)
    }
}

/// Why [`AnnouncePacket::verify`] rejected an announce.
#[derive(Debug, Error)]
pub enum AnnounceVerifyError {
    /// `public_key` does not decode into an identity, or does not combine
    /// with the known ML-DSA key.
    #[error("public key invalid (Ed25519/X25519 cannot be recovered)")]
    InvalidPublicKey,
    /// The Ed25519 signature does not verify against `public_key`.
    #[error("announce signature invalid")]
    BadSignature,
    /// With a known ML-DSA key given, the recomputed address differs from
    /// `destination_hash`.
    #[error("destination_hash does not match the address computed from the card's core keys and the peer's known ML-DSA key (S8c)")]
    DestinationMismatch,
}

/// The shared `signed_data` of an announce (DRY between `build` and `verify`):
/// `dest_hash || pubkey || name_hash || random_hash || app_data`.
///
/// A5: `mldsa_public` left the signed material together with the wire.
/// The binding to the PQ key was not lost, it became transitive — the signature covers
/// `destination_hash`, and that commits to the ML-DSA key (S8c).
fn build_signed_data(
    destination_hash: &[u8; ADDRESS_LEN],
    public_key: &[u8; PUBLIC_KEY_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    random_hash: &[u8; RANDOM_HASH_LEN],
    app_data: &[u8],
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        ADDRESS_LEN + PUBLIC_KEY_LEN + NAME_HASH_LEN + RANDOM_HASH_LEN + app_data.len(),
    );
    signed.extend_from_slice(destination_hash);
    signed.extend_from_slice(public_key);
    signed.extend_from_slice(name_hash);
    signed.extend_from_slice(random_hash);
    signed.extend_from_slice(app_data);
    signed
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    fn make_random_hash(seed: u8) -> [u8; RANDOM_HASH_LEN] {
        let mut h = [0u8; RANDOM_HASH_LEN];
        for (i, b) in h.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        h
    }

    #[test]
    fn build_then_to_bytes_then_from_bytes_roundtrip() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let rh = make_random_hash(0x42);

        let announce = AnnouncePacket::build(&id, &dest, rh, b"");
        let bytes = announce.to_bytes();
        assert_eq!(bytes.len(), MIN_ANNOUNCE_LEN);
        let parsed = AnnouncePacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, announce);
    }

    #[test]
    fn roundtrip_with_app_data() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let rh = make_random_hash(0x07);
        let app = b"hello, mesh";

        let announce = AnnouncePacket::build(&id, &dest, rh, app);
        let bytes = announce.to_bytes();
        assert_eq!(bytes.len(), MIN_ANNOUNCE_LEN + app.len());
        let parsed = AnnouncePacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.app_data, app);
    }

    /// A5 gate: a slim card = **175 bytes** and in exactly this field order.
    ///
    /// The golden vector here is not byte-for-byte (the signature depends on the key), but a
    /// layout one: the length + the field positions + the check that each field lies where
    /// `from_bytes` expects it. It catches exactly what the slice was for —
    /// a silent return of PQ material to the wire (any field back = not
    /// 175) and a layout shift when the address width changes.
    #[test]
    fn golden_vector_slim_announce_layout() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let rh = make_random_hash(0x11);
        let bytes = AnnouncePacket::build(&id, &dest, rh, b"").to_bytes();

        assert_eq!(bytes.len(), 175, "slim announce must be 175 B");
        assert_eq!(bytes.len(), MIN_ANNOUNCE_LEN);

        let mut at = 0usize;
        assert_eq!(bytes[at], 0x01, "flags: HEADER_1 BROADCAST SINGLE ANNOUNCE");
        at += 1;
        assert_eq!(bytes[at], 0, "hops");
        at += 1;
        assert_eq!(&bytes[at..at + ADDRESS_LEN], &dest.hash[..]);
        at += ADDRESS_LEN;
        assert_eq!(bytes[at], CONTEXT_NONE);
        at += 1;
        assert_eq!(&bytes[at..at + PUBLIC_KEY_LEN], &id.public_bytes()[..]);
        at += PUBLIC_KEY_LEN;
        assert_eq!(&bytes[at..at + NAME_HASH_LEN], &dest.name_hash[..]);
        at += NAME_HASH_LEN;
        assert_eq!(&bytes[at..at + RANDOM_HASH_LEN], &rh[..]);
        at += RANDOM_HASH_LEN;
        at += SIGNATURE_LEN;
        assert_eq!(at, 175, "buffer must be exhausted after the signature");
    }

    #[test]
    fn verify_accepts_well_formed_announce() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let announce = AnnouncePacket::build(&id, &dest, make_random_hash(1), b"meta");

        // An unknown peer: the signature checks out, the identity comes back core-only —
        // no address is computed from it, and this is visible in the type.
        let verified = announce.verify(None).expect("must be validated");
        assert!(!verified.is_pq_bound());
        assert_eq!(verified.to_bytes(), id.public().to_bytes());

        // A known peer: the address is recomputed and matches.
        let bound = announce
            .verify(Some(&id.mldsa_public_bytes()))
            .expect("address must match for a known peer");
        assert!(!bound.is_pq_bound(), "the key card adds nothing");
    }

    #[test]
    fn verify_rejects_tampered_app_data() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(2), b"orig");
        announce.app_data = b"tamp".to_vec();
        assert!(matches!(
            announce.verify(None),
            Err(AnnounceVerifyError::BadSignature)
        ));
    }

    #[test]
    fn verify_rejects_wrong_destination_hash() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(3), b"");
        // We change dest_hash to a foreign one, but keep the signature from the original.
        announce.destination_hash[0] ^= 0xFF;
        let err = announce.verify(None).unwrap_err();
        // The signature fails (it contains dest_hash) — the address check is never reached.
        assert!(matches!(err, AnnounceVerifyError::BadSignature));
    }

    /// A5, **the load-bearing line of defence of the slim announce**: the path of an already
    /// known peer cannot be hijacked.
    ///
    /// The adversary generates their own core keys, names a FOREIGN address in the card and
    /// honestly signs it with their own Ed25519 — the signature is flawless, because
    /// they sign their own. Only recomputing the address can expose the forgery,
    /// and that is possible exactly because the victim's ML-DSA key is already known to us
    /// (the PQ bundle was pulled, A3b/A4).
    ///
    /// The other side of the same test — the first half: without a known key
    /// (`None`) the same forgery passes. This is not a defect, but the recorded price of
    /// the slim (see the module doc): a card from a stranger =
    /// a hint about the path, not a statement about identity. If the first half
    /// ever starts failing — someone restored a check that has nothing to work with;
    /// if the second — the slim announce has stopped protecting known paths.
    #[test]
    fn a5_known_peer_path_cannot_be_hijacked_unknown_peer_is_only_a_hint() {
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let victim_dest = Destination::single_input(&victim.public(), "min", &["chat"]).unwrap();

        // The adversary's card, but with the victim's address; the signature is their own.
        let mut forged = AnnouncePacket::build(&attacker, &victim_dest, make_random_hash(7), b"");
        forged.name_hash = victim_dest.name_hash;
        forged.destination_hash = victim_dest.hash;
        let signed = build_signed_data(
            &forged.destination_hash,
            &forged.public_key,
            &forged.name_hash,
            &forged.random_hash,
            &forged.app_data,
        );
        forged.signature = attacker.sign(&signed);

        // The victim is unknown to us ⇒ there is nothing to check against; the forgery looks valid.
        assert!(forged.verify(None).is_ok());

        // The victim is known (we have their ML-DSA key) ⇒ the address does not match.
        assert!(matches!(
            forged.verify(Some(&victim.mldsa_public_bytes())),
            Err(AnnounceVerifyError::DestinationMismatch)
        ));
    }

    /// The address check really DEPENDS on the ML-DSA key passed in:
    /// a genuine card with a foreign key must be rejected. Otherwise
    /// `known_mldsa` would be a decorative parameter.
    #[test]
    fn verify_with_wrong_known_mldsa_rejects_genuine_announce() {
        let id = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let announce = AnnouncePacket::build(&id, &dest, make_random_hash(6), b"");
        assert!(matches!(
            announce.verify(Some(&other.mldsa_public_bytes())),
            Err(AnnounceVerifyError::DestinationMismatch)
        ));
    }

    #[test]
    fn from_bytes_rejects_short_buffer() {
        let err = AnnouncePacket::from_bytes(&[0x01, 0x00]).unwrap_err();
        assert!(matches!(err, AnnounceParseError::TooShort { .. }));
    }

    #[test]
    fn from_bytes_rejects_non_announce_flags() {
        let mut buf = vec![0u8; MIN_ANNOUNCE_LEN];
        buf[0] = 0x00; // DATA
        let err = AnnouncePacket::from_bytes(&buf).unwrap_err();
        assert!(matches!(err, AnnounceParseError::UnsupportedFlags(0x00)));
    }

    #[test]
    fn parses_path_response_context() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(&id, &dest, make_random_hash(9), b"");
        // Simulate a path response: set the flag → to_bytes emits context=0x0B.
        announce.is_path_response = true;
        let bytes = announce.to_bytes();
        // the context byte after flags(1) + hops(1) + dest_hash.
        assert_eq!(bytes[1 + 1 + ADDRESS_LEN], CONTEXT_PATH_RESPONSE);

        let parsed = AnnouncePacket::from_bytes(&bytes).unwrap();
        assert!(parsed.is_path_response);
        // The signature stays valid — it does not cover the context.
        let verified = parsed
            .verify(Some(&id.mldsa_public_bytes()))
            .expect("path-response announce must be validated");
        assert_eq!(verified.to_bytes(), id.public().to_bytes());
    }

    /// The boundary of the `app_data` ceiling on receive, pinned from both sides by one
    /// test: 512 B pass, 513 are rejected, and the rejection is NAMED — with exact
    /// numbers, not "some error". The exact numbers are no decoration here: the
    /// warn log in `try_parse_packet` is tied to `AppDataTooLong`, and if the ceiling
    /// ever moves, exactly this assert fails, not the network.
    #[test]
    fn from_bytes_accepts_app_data_at_cap_and_rejects_one_byte_over() {
        assert_eq!(
            MAX_APP_DATA_LEN, 512,
            "the ceiling changed — update the numbers below"
        );

        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();

        let at_cap = AnnouncePacket::build(
            &id,
            &dest,
            make_random_hash(0x21),
            &vec![0xAB; MAX_APP_DATA_LEN],
        )
        .to_bytes();
        assert_eq!(at_cap.len(), 687, "175 B card + 512 B app_data");
        let parsed = AnnouncePacket::from_bytes(&at_cap).expect("exactly the ceiling must pass");
        assert_eq!(parsed.app_data.len(), MAX_APP_DATA_LEN);
        // The signature covers app_data — an accepted card must remain valid.
        assert!(parsed.verify(Some(&id.mldsa_public_bytes())).is_ok());

        let over = AnnouncePacket::build(
            &id,
            &dest,
            make_random_hash(0x22),
            &vec![0xAB; MAX_APP_DATA_LEN + 1],
        )
        .to_bytes();
        let err = AnnouncePacket::from_bytes(&over).unwrap_err();
        let AnnounceParseError::AppDataTooLong { got, max } = err else {
            panic!("refusal must name the reason, got: {err}");
        };
        assert_eq!(got, 513);
        assert_eq!(max, 512);
    }

    /// The ceiling is measured by `app_data`, not by the buffer length. HEADER_2 has
    /// `ADDRESS_LEN` (24) bytes of transport_id in front, so a check of the form
    /// `buf.len() > MIN_ANNOUNCE_LEN_HEADER1 + MAX_APP_DATA_LEN` would silently eat
    /// 24 B of EVERY relayed card — that is, exactly of those that came
    /// from afar and need it most.
    #[test]
    fn app_data_cap_is_measured_past_the_header2_transport_id() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let mut announce = AnnouncePacket::build(
            &id,
            &dest,
            make_random_hash(0x23),
            &vec![0xCD; MAX_APP_DATA_LEN],
        );
        announce.transport_id = Some([0x33; ADDRESS_LEN]);

        let bytes = announce.to_bytes();
        assert_eq!(bytes.len(), 711, "199 B card with transport_id + 512 B");
        assert_eq!(bytes.len(), MIN_ANNOUNCE_LEN_HEADER2 + MAX_APP_DATA_LEN);
        let parsed = AnnouncePacket::from_bytes(&bytes).expect("HEADER_2 at the ceiling passes");
        assert_eq!(parsed.app_data.len(), MAX_APP_DATA_LEN);
        assert_eq!(parsed.transport_id, Some([0x33; ADDRESS_LEN]));
    }

    /// The witness of the defect `ANNOUNCE-APP-DATA-NO-RX-CAP` itself: a card from a
    /// stranger at 64 KiB — that is how much all the transport read buffers passed
    /// (TCP/UDP/BLE at 64 KiB each, HDLC with no frame ceiling at all), and exactly that much
    /// we used to copy into a `Vec` and run through Ed25519 verify. The number 65,361 =
    /// 64 KiB minus 175 B of the card itself — what physically arrived.
    #[test]
    fn a_sixty_four_kib_announce_from_a_stranger_is_rejected_by_name() {
        const TRANSPORT_DE_FACTO_APP_DATA: usize = 64 * 1024 - MIN_ANNOUNCE_LEN_HEADER1;
        assert_eq!(TRANSPORT_DE_FACTO_APP_DATA, 65_361);

        let stranger = PrivateIdentity::generate();
        let dest = Destination::single_input(&stranger.public(), "min", &["chat"]).unwrap();
        let flood = AnnouncePacket::build(
            &stranger,
            &dest,
            make_random_hash(0x24),
            &vec![0x00; TRANSPORT_DE_FACTO_APP_DATA],
        )
        .to_bytes();
        assert_eq!(flood.len(), 64 * 1024, "this much fit into the read buffer");

        let err = AnnouncePacket::from_bytes(&flood).unwrap_err();
        let AnnounceParseError::AppDataTooLong { got, max } = err else {
            panic!("64 KiB must be rejected by name, got: {err}");
        };
        assert_eq!(got, TRANSPORT_DE_FACTO_APP_DATA);
        assert_eq!(max, MAX_APP_DATA_LEN);
    }

    /// A control arm to the three tests above: our OWN current card
    /// (187 B on the wire, `app_data` = 12 B — the `line_convergence` measurement)
    /// passes the ceiling with a ×42 margin. If the fix ever starts cutting
    /// its own traffic, this test fails, not the field network.
    #[test]
    fn our_own_wire_announce_passes_the_cap_with_measured_margin() {
        // 12 B — profile v2 with a 5-byte name: tag + (2+5) + (2+0) + (2+0).
        const OUR_APP_DATA_LEN: usize = 12;
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let bytes = AnnouncePacket::build(
            &id,
            &dest,
            make_random_hash(0x25),
            &[0x02; OUR_APP_DATA_LEN],
        )
        .to_bytes();

        assert_eq!(bytes.len(), 187, "card after slim A5");
        let parsed = AnnouncePacket::from_bytes(&bytes).expect("own card must pass");
        assert_eq!(parsed.app_data.len(), OUR_APP_DATA_LEN);
        assert_eq!(MAX_APP_DATA_LEN / OUR_APP_DATA_LEN, 42, "ceiling headroom");
    }

    #[test]
    fn from_bytes_rejects_unknown_context() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "min", &["chat"]).unwrap();
        let announce = AnnouncePacket::build(&id, &dest, make_random_hash(10), b"");
        let mut bytes = announce.to_bytes();
        bytes[1 + 1 + ADDRESS_LEN] = 0x42; // unknown context
        assert!(matches!(
            AnnouncePacket::from_bytes(&bytes),
            Err(AnnounceParseError::UnexpectedContext(0x42))
        ));
    }
}
