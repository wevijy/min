// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A3: PQ bundle — heavy key material of an identity, delivered
//! addressed and on request instead of being broadcast.
//!
//! Today the announce carries an ML-DSA-65 pubkey (1952 B), an ML-DSA signature (3309 B) and a
//! static ML-KEM-1024 pre-key (1568 B) — 97% of the packet at 7008 B, i.e.
//! 39 BLE fragments, of which losing even one is enough to fail. This material is needed
//! EXACTLY by one node and EXACTLY once in the life of a contact. The bundle takes it out of the
//! broadcast: the card stays single-fragment (A5), and the PQ keys travel over the
//! established Link via `min-resource` (chunks + ARQ).
//!
//! ## Wire format
//!
//! ```text
//! prefix (1)             = 0xC1
//! ver (1)                = 1
//! mldsa_public (1952)
//! mlkem_prekey (1568)
//! name_hash (10)
//! freshness (10)         = random bytes, or the asker's challenge when the
//!                          owner answers about itself (TASK-170 §3.0)
//! signature (64)         = Ed25519(bundle_signed)
//! mldsa_signature (3309) = ML-DSA-65(bundle_signed)
//! ```
//! where `bundle_signed = ver ‖ destination_hash ‖ mldsa_public ‖ mlkem_prekey ‖
//! name_hash ‖ freshness`.
//!
//! `destination_hash` is signed but NOT transmitted: the verifier must
//! name the address it verifies. A bundle taken from someone else's exchange will not fit
//! another address, and the API does not offer "accept a bundle at all" — only
//! "accept a bundle FOR this address".
//!
//! `ver` is part of the signed material: otherwise a future version could be glued
//! onto a signature from an old one.
//!
//! ## Why this is safe: the address commits to the PQ key (S8c)
//!
//! `identity_hash = SHA-256(X25519_pub ‖ Ed25519_pub ‖ ML-DSA_pub)[:ADDRESS_LEN]`,
//! `destination_hash = SHA-256(name_hash ‖ identity_hash)[:ADDRESS_LEN]`.
//! So **the address itself is the authentication of the ML-DSA key**: substituting someone else's
//! `mldsa_public` and keeping the address is impossible, even after breaking Ed25519 — the
//! recomputation
//! will not match. Therefore [`PqBundlePartB::verify`] first recomputes the address, and
//! only then checks the signatures.
//!
//! The signatures here are not for the ML-DSA key but for the **pre-key**: `mlkem_prekey` is not
//! part of the address, and its authenticity is held by the same AND-gate (Ed25519 AND
//! ML-DSA) as in the announce. The strength of the pre-key does not change — it simply
//! moves from the broadcast path to the addressed one.
//!
//! `name_hash` is in the bundle on purpose. The verifier knows the peer's address but does not
//! know which `name_hash` it was built from (the path table stores the address, not the name),
//! and without `name_hash` the address equation does not close. There is no need to trust the sent
//! value: it is checked by the same equality — substituting someone else's
//! value means not matching the address.

use min_identity::{
    compute_destination_hash_from_name_hash, mldsa_verify, Destination, PrivateIdentity,
    PublicIdentity, ADDRESS_LEN, CORE_PUBLIC_LEN, ML_DSA_65_PUB_LEN, ML_DSA_65_SIG_LEN,
    NAME_HASH_LEN,
};
use thiserror::Error;

use crate::pqxdh::MLKEM1024_EK_LEN;
use crate::prekey_rotation::PrekeyPublic;

/// Prefix of the bundle REQUEST (A3b). It differs from both the response (`0xC1`) and
/// the offline envelope (`0xC0`): the request travels in a separate Link context
/// (`min_packet::CONTEXT_PQ_BUNDLE_REQ`), and the response is a Resource, and both
/// sides must be told apart by an EXPLICIT tag, not by length.
pub const PQ_BUNDLE_REQUEST_PREFIX: u8 = 0xC2;

/// Length of the freshness field: random bytes, or the asker's challenge when
/// the owner answers about itself (TASK-170 §3.0). Same width as an
/// announce's `random_hash` (`min_packet::announce::RANDOM_HASH_LEN`).
pub const FRESHNESS_LEN: usize = 10;

/// Length of the Ed25519 signature.
pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;

/// Why a bundle request, part, cache answer or "busy" answer was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqBundleError {
    /// A request or a "busy" answer is not its fixed length.
    #[error("PQ bundle: invalid request length (got {got})")]
    BadLength {
        /// Length received, in bytes.
        got: usize,
    },
    /// The first byte is not the prefix of the message being decoded.
    #[error("PQ bundle: invalid prefix {got:#04x}")]
    BadPrefix {
        /// The first byte received.
        got: u8,
    },
    /// Part A carries another version than [`PQ_BUNDLE_SPLIT_VER`].
    #[error("PQ bundle: unsupported version {got} (supported {PQ_BUNDLE_SPLIT_VER})")]
    UnsupportedVersion {
        /// The version byte received.
        got: u8,
    },
    /// The request has its own version (TASK-170 §3.0 S1): a request of
    /// another version carries no challenge and is refused by name.
    #[error("PQ bundle: unsupported request version {got} (supported {PQ_BUNDLE_REQUEST_VER})")]
    UnsupportedRequestVersion {
        /// The version byte received.
        got: u8,
    },
    /// The address recomputed from the bundle did not match the requested one. **The main
    /// refusal**: it is exactly this that catches a substitution of the ML-DSA key, the
    /// substitution of someone else's `name_hash`, and replaying the bundle elsewhere.
    #[error("PQ bundle: recomputed destination_hash did not match the requested one")]
    AddressMismatch,
    /// The core keys, or core keys plus ML-DSA key, do not form a public
    /// identity.
    #[error("PQ bundle: peer core keys invalid")]
    InvalidPublicKey,
    /// Part B's Ed25519 signature does not verify.
    #[error("PQ bundle: Ed25519 signature invalid")]
    BadSignature,
    /// Part B's ML-DSA-65 signature does not verify (the Ed25519 one did).
    #[error("PQ bundle: ML-DSA-65 signature invalid (AND-gate)")]
    BadMldsaSignature,
    /// S4: the length of part A. Deliberately separate from [`PqBundleError::BadLength`] —
    /// "a monolith arrived instead of a part" must be readable in the log, not look
    /// like a broken byte.
    #[error("PQ bundle, part A: invalid length (expected {PQ_BUNDLE_PART_A_WIRE_LEN}, got {got})")]
    BadPartALength {
        /// Length received (or `len_a` of a cache answer), in bytes.
        got: usize,
    },
    /// Part B is not [`PQ_BUNDLE_PART_B_WIRE_LEN`] long.
    #[error("PQ bundle, part B: invalid length (expected {PQ_BUNDLE_PART_B_WIRE_LEN}, got {got})")]
    BadPartBLength {
        /// Length received, in bytes.
        got: usize,
    },
    /// `PREKEY-ROTATION` S2: part B has its own version since the rotating SPK
    /// went on the wire (hard cutover `ver=2 -> 3`); part A and the request
    /// stay at [`PQ_BUNDLE_SPLIT_VER`], so one shared variant would name the
    /// wrong expected value for one of them.
    #[error("PQ bundle, part B: unsupported version {got} (supported {PQ_BUNDLE_PART_B_VER})")]
    UnsupportedPartBVersion {
        /// The version byte received.
        got: u8,
    },
    /// TASK-170 §3.0: length of a cache answer; both parts have fixed sizes.
    #[error(
        "PQ bundle, cache answer: bad length (expected {PQ_BUNDLE_CACHED_WIRE_LEN}, got {got})"
    )]
    BadCachedLength {
        /// Length received, in bytes.
        got: usize,
    },
    /// A request names a part code that is not a [`PqBundleWant`].
    #[error("PQ bundle: unknown requested part code {got:#04x}")]
    UnknownWant {
        /// The part code received.
        got: u8,
    },
    /// S4: part B arrived for a peer that does not yet have an ML-DSA key. There is nothing
    /// to check the signature with — part A first.
    #[error("PQ bundle, part B: peer not yet bound (no ML-DSA key) — part A first")]
    PeerNotBound,
}

fn hex_short(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ─────────── SIM-FIND-13 S4: the bundle is split into "verify" and "pre-key" ───────────
//
// The S3 measurement (`min-sim/scenarios/ble_sparse.toml`): in a dense scene two thirds of all
// the radio are parts of this bundle, and an arm without the first contacts gives delivery 0.287
// against 0.080 with them. It can be split by purpose because the consumers
// of the halves are DIFFERENT and this is verified by the code, not inferred:
//
// - `is_pq_bound()` = `mldsa_public.is_some()` and nothing else; the pre-key is not part of
// this condition and lives in a separate column `known_destinations.mlkem_prekey`;
// - the online handshake carries the ML-KEM material in LR/LP themselves (`pq_link.rs`);
// from the bundle it needs exactly `mldsa_public`;
// - the only consumer of the STORED pre-key is the offline path P3-C.2.
//
// **The delivery order is set by this, not by convenience.** Part B is needed exactly when
// the addressee is ALREADY unreachable, and it can only be pulled from a PRESENT
// peer — so "B on demand" is infeasible by construction, and the rule
// reads "A at once, B in the background while the peer is still here" (decision 2026-07-31).
//
// ```text
// part A:  prefix (1) = 0xC3 ‖ ver (1) = 2 ‖ mldsa_public (1952) ‖ name_hash (10)
// part B:  prefix (1) = 0xC4 ‖ ver (1) = 3 ‖ name_hash (10) ‖ freshness (10)
//                              ‖ valid_until (8, BE unix-s) ‖ spk_x25519 (32)
//                              ‖ spk_mlkem_ek (1568) ‖ signature (64) ‖ mldsa_signature (3309)
// ```
//
// PREKEY-ROTATION S2: part B carries the
// CURRENT signed prekey of a rotating store (`crate::prekey_rotation`), both
// halves, plus the moment it retires. `ver=2` (one static, seed-derived ML-KEM
// key) is refused — hard cutover, no grandfathering.
//
// `name_hash` is in BOTH parts, and these are deliberate 10 bytes: it enters the
// signed material, and we have nowhere to store it (`known_destinations` holds only the
// address and identity, no name). Without the duplicate, part B arriving after a
// restart would become unverifiable — a defect found while planning the wiring,
// before the node code.
//
// The parts are told apart by an EXPLICIT prefix, not by length: length is a property of the keys,
// and
// when the PQ parameters change it will stop telling them apart (the same argument by which
// request `0xC2` is separated from response `0xC1`).
//
// **Part A has no signatures and must not have any** — it is authenticated by the address
// equation (S8c). Part B is signed by the same AND-gate as the monolith, and its
// signature commits to `mldsa_public` and `name_hash` FROM PART A ⇒ B cannot be replayed onto
// another identity, and B cannot be verified without a verified A — by the type's
// signature: [`PqBundlePartB::verify`] requires `&PqBundlePartA`.

/// Version of the split bundle. It enters the signed material of part B, so
/// the signature of the monolith (`ver = 1`) is not part B.
pub const PQ_BUNDLE_SPLIT_VER: u8 = 2;

/// Prefix of part A "verify".
pub const PQ_BUNDLE_PART_A_PREFIX: u8 = 0xC3;

/// Prefix of part B "pre-key for offline".
pub const PQ_BUNDLE_PART_B_PREFIX: u8 = 0xC4;

/// 1964 B — what travels on FIRST contact (it was 6915).
pub const PQ_BUNDLE_PART_A_WIRE_LEN: usize = 1 + 1 + ML_DSA_65_PUB_LEN + NAME_HASH_LEN;

/// `PREKEY-ROTATION` S2: part B version. Separate from [`PQ_BUNDLE_SPLIT_VER`]
/// because only part B changed; it is the first byte of the signed material,
/// so a `ver=2` signature cannot be glued onto the `ver=3` layout.
pub const PQ_BUNDLE_PART_B_VER: u8 = 3;

/// TASK-595: what a contact card's part B signs before the usual material.
/// A part B served over the wire signs without it, so neither verifies as
/// the other whatever its freshness field holds: a card's freshness commits
/// to the card's secret, and a wire answer's is derived from a value the
/// asker chose.
pub const PQ_BUNDLE_PART_B_CARD_DOMAIN: &[u8] = b"min-intro-card-v1/";

/// What a part B served over the wire signs before the usual material:
/// nothing.
const PQ_BUNDLE_PART_B_WIRE_DOMAIN: &[u8] = b"";

/// `valid_until`: big-endian unix seconds at which the SPK stops being current.
pub const VALID_UNTIL_LEN: usize = 8;

/// The X25519 half of the SPK (the slot's own key, not the identity's).
pub const SPK_X25519_LEN: usize = 32;

/// 5003 B — what travels in the background while the peer is still online.
pub const PQ_BUNDLE_PART_B_WIRE_LEN: usize = 1
    + 1
    + NAME_HASH_LEN
    + FRESHNESS_LEN
    + VALID_UNTIL_LEN
    + SPK_X25519_LEN
    + MLKEM1024_EK_LEN
    + SIGNATURE_LEN
    + ML_DSA_65_SIG_LEN;

/// Which part the request asks for. On the wire — one byte; it is encoded explicitly, because
/// "derive it from the context" here would mean "guess from what you already
/// have", and the responder does not have that knowledge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqBundleWant {
    /// Part A — the ML-DSA key that makes the address verifiable.
    Verify,
    /// Part B — the static ML-KEM pre-key for the offline path.
    Prekey,
    /// TASK-170 §3.0: both parts plus the core key, answered by anyone who
    /// holds the bundle ([`PqBundleCached`]), the owner included.
    Cached,
}

impl PqBundleWant {
    const WIRE_VERIFY: u8 = 0x01;
    const WIRE_PREKEY: u8 = 0x02;
    const WIRE_CACHED: u8 = 0x03;

    /// The one-byte part code of a request.
    pub fn to_wire(self) -> u8 {
        match self {
            Self::Verify => Self::WIRE_VERIFY,
            Self::Prekey => Self::WIRE_PREKEY,
            Self::Cached => Self::WIRE_CACHED,
        }
    }

    /// Decode a request's part code; an unknown code is
    /// [`PqBundleError::UnknownWant`].
    pub fn from_wire(byte: u8) -> Result<Self, PqBundleError> {
        match byte {
            Self::WIRE_VERIFY => Ok(Self::Verify),
            Self::WIRE_PREKEY => Ok(Self::Prekey),
            Self::WIRE_CACHED => Ok(Self::Cached),
            got => Err(PqBundleError::UnknownWant { got }),
        }
    }
}

/// Version of the bundle REQUEST, separate from the answer's
/// [`PQ_BUNDLE_SPLIT_VER`] (TASK-170 §3.0 S1). 3 — the request carries the
/// asker's challenge.
pub const PQ_BUNDLE_REQUEST_VER: u8 = 3;

/// Length of a split bundle request:
/// `prefix ‖ ver ‖ want ‖ destination_hash ‖ challenge`.
pub const PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN: usize = 1 + 1 + 1 + ADDRESS_LEN + FRESHNESS_LEN;

/// A decoded bundle request. `challenge` is fixed for the whole pull; the
/// owner answering about itself puts it into part B's `freshness`, which is
/// what lets the asker accept that part B past the forward-only rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqBundleRequest {
    /// Address whose bundle is asked for.
    pub wanted: [u8; ADDRESS_LEN],
    /// Which part is asked for.
    pub want: PqBundleWant,
    /// The asker's challenge for this pull.
    pub challenge: [u8; FRESHNESS_LEN],
}

/// Part A: the identity's ML-DSA key and its `name_hash`. Self-verifying against the
/// address, carries no signatures.
#[derive(Clone, PartialEq, Eq)]
pub struct PqBundlePartA {
    /// The identity's ML-DSA-65 public key.
    pub mldsa_public: [u8; ML_DSA_65_PUB_LEN],
    /// Name hash of the destination the address is computed from.
    pub name_hash: [u8; NAME_HASH_LEN],
}

impl std::fmt::Debug for PqBundlePartA {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqBundlePartA")
            .field("name_hash", &hex_short(&self.name_hash))
            .field("mldsa_public[..4]", &hex_short(&self.mldsa_public[..4]))
            .finish_non_exhaustive()
    }
}

impl PqBundlePartA {
    /// Part A of this node for `my_dest`.
    pub fn build(me: &PrivateIdentity, my_dest: &Destination) -> Self {
        Self {
            mldsa_public: me.mldsa_public_bytes(),
            name_hash: my_dest.name_hash,
        }
    }

    /// Wire form, [`PQ_BUNDLE_PART_A_WIRE_LEN`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_BUNDLE_PART_A_WIRE_LEN);
        out.push(PQ_BUNDLE_PART_A_PREFIX);
        out.push(PQ_BUNDLE_SPLIT_VER);
        out.extend_from_slice(&self.mldsa_public);
        out.extend_from_slice(&self.name_hash);
        out
    }

    /// Parse the wire form: length, prefix and version only, no
    /// verification ([`Self::verify`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqBundleError> {
        if bytes.len() != PQ_BUNDLE_PART_A_WIRE_LEN {
            return Err(PqBundleError::BadPartALength { got: bytes.len() });
        }
        if bytes[0] != PQ_BUNDLE_PART_A_PREFIX {
            return Err(PqBundleError::BadPrefix { got: bytes[0] });
        }
        if bytes[1] != PQ_BUNDLE_SPLIT_VER {
            return Err(PqBundleError::UnsupportedVersion { got: bytes[1] });
        }
        let mut mldsa_public = [0u8; ML_DSA_65_PUB_LEN];
        mldsa_public.copy_from_slice(&bytes[2..2 + ML_DSA_65_PUB_LEN]);
        let mut name_hash = [0u8; NAME_HASH_LEN];
        name_hash.copy_from_slice(&bytes[2 + ML_DSA_65_PUB_LEN..]);
        Ok(Self {
            mldsa_public,
            name_hash,
        })
    }

    /// Verify against the address for which the part was requested. The check is the same
    /// as the first one in [`PqBundlePartB::verify`], and it is also the only one needed:
    /// substituting someone else's `mldsa_public` while keeping the address is impossible,
    /// Ed25519.
    pub fn verify(
        &self,
        expected_dest_hash: &[u8; ADDRESS_LEN],
        core: &PublicIdentity,
    ) -> Result<PublicIdentity, PqBundleError> {
        let bound = PublicIdentity::from_core_and_mldsa(&core.to_bytes(), &self.mldsa_public)
            .map_err(|_| PqBundleError::InvalidPublicKey)?;
        let recomputed = compute_destination_hash_from_name_hash(&self.name_hash, &bound.hash());
        if &recomputed != expected_dest_hash {
            return Err(PqBundleError::AddressMismatch);
        }
        Ok(bound)
    }
}

/// Part B: the current SPK (both halves) under the same AND-gate as the monolith.
///
/// `name_hash` is duplicated here on purpose, and this is not a forgotten normalization.
/// The signed material includes `name_hash`, and we have nowhere to store it: in
/// `known_destinations` lies the address and identity, no name. Without these 10 bytes
/// part B, arriving AFTER a restart (or simply later than part A), would become
/// unverifiable, and the already received 1964 B would have to be pulled again.
#[derive(Clone, PartialEq, Eq)]
pub struct PqBundlePartB {
    /// Name hash of the owner's destination, part of the signed material.
    pub name_hash: [u8; NAME_HASH_LEN],
    /// Random bytes, or the asker's challenge when the owner answers about
    /// itself.
    pub freshness: [u8; FRESHNESS_LEN],
    /// Unix seconds at which the SPK retires (`issued_at + T`).
    pub valid_until: u64,
    /// X25519 public half of the current SPK.
    pub spk_x25519: [u8; SPK_X25519_LEN],
    /// ML-KEM-1024 encapsulation key of the current SPK.
    pub spk_mlkem_ek: [u8; MLKEM1024_EK_LEN],
    /// The owner's Ed25519 signature over the part B signed material.
    pub signature: [u8; SIGNATURE_LEN],
    /// The owner's ML-DSA-65 signature over the same material.
    pub mldsa_signature: [u8; ML_DSA_65_SIG_LEN],
}

impl std::fmt::Debug for PqBundlePartB {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqBundlePartB")
            .field("freshness", &hex_short(&self.freshness))
            .field("valid_until", &self.valid_until)
            .field("spk_mlkem_ek[..4]", &hex_short(&self.spk_mlkem_ek[..4]))
            .finish_non_exhaustive()
    }
}

/// What a verified part B yields: the peer's signed prekey, both halves and
/// the moment it retires. The epoch number is not on the wire (plan §4 layout);
/// `valid_until` orders a peer's keys.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedPrekey {
    /// Unix seconds at which the prekey retires.
    pub valid_until: u64,
    /// X25519 public half of the prekey.
    pub x25519_pub: [u8; SPK_X25519_LEN],
    /// ML-KEM-1024 encapsulation key of the prekey.
    pub mlkem_ek: [u8; MLKEM1024_EK_LEN],
}

impl std::fmt::Debug for SignedPrekey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedPrekey")
            .field("valid_until", &self.valid_until)
            .field("mlkem_ek[..4]", &hex_short(&self.mlkem_ek[..4]))
            .finish_non_exhaustive()
    }
}

impl PqBundlePartB {
    /// `freshness` is supplied by the caller: the crate has no clock and no RNG, as
    /// [`PqBundlePartA::build`]. `spk` is the CURRENT public half of the local
    /// rotating store ([`crate::prekey_rotation::OfflinePrekeyStore::current`]).
    pub fn build(
        me: &PrivateIdentity,
        my_dest: &Destination,
        spk: &PrekeyPublic,
        freshness: [u8; FRESHNESS_LEN],
    ) -> Self {
        let signed = own_signed_data(PQ_BUNDLE_PART_B_WIRE_DOMAIN, me, my_dest, spk, &freshness);
        Self::signed_with(
            my_dest,
            spk,
            freshness,
            me.sign(&signed),
            me.mldsa_sign(&signed),
        )
    }

    /// The part B of a contact card: the same layout, signed under
    /// [`PQ_BUNDLE_PART_B_CARD_DOMAIN`]. Only [`Self::verify_card`] takes it.
    /// A signature format of its own, so it signs in its own function.
    pub fn build_for_card(
        me: &PrivateIdentity,
        my_dest: &Destination,
        spk: &PrekeyPublic,
        freshness: [u8; FRESHNESS_LEN],
    ) -> Self {
        let signed = own_signed_data(PQ_BUNDLE_PART_B_CARD_DOMAIN, me, my_dest, spk, &freshness);
        Self::signed_with(
            my_dest,
            spk,
            freshness,
            me.sign(&signed),
            me.mldsa_sign(&signed),
        )
    }

    fn signed_with(
        my_dest: &Destination,
        spk: &PrekeyPublic,
        freshness: [u8; FRESHNESS_LEN],
        signature: [u8; SIGNATURE_LEN],
        mldsa_signature: [u8; ML_DSA_65_SIG_LEN],
    ) -> Self {
        Self {
            name_hash: my_dest.name_hash,
            freshness,
            valid_until: spk.valid_until,
            spk_x25519: spk.x25519_pub,
            spk_mlkem_ek: spk.mlkem_ek,
            signature,
            mldsa_signature,
        }
    }

    /// Wire form, [`PQ_BUNDLE_PART_B_WIRE_LEN`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_BUNDLE_PART_B_WIRE_LEN);
        out.push(PQ_BUNDLE_PART_B_PREFIX);
        out.push(PQ_BUNDLE_PART_B_VER);
        out.extend_from_slice(&self.name_hash);
        out.extend_from_slice(&self.freshness);
        out.extend_from_slice(&self.valid_until.to_be_bytes());
        out.extend_from_slice(&self.spk_x25519);
        out.extend_from_slice(&self.spk_mlkem_ek);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.mldsa_signature);
        out
    }

    /// Parse the wire form: length, prefix and version only, no
    /// verification ([`Self::verify`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqBundleError> {
        if bytes.len() != PQ_BUNDLE_PART_B_WIRE_LEN {
            return Err(PqBundleError::BadPartBLength { got: bytes.len() });
        }
        if bytes[0] != PQ_BUNDLE_PART_B_PREFIX {
            return Err(PqBundleError::BadPrefix { got: bytes[0] });
        }
        if bytes[1] != PQ_BUNDLE_PART_B_VER {
            return Err(PqBundleError::UnsupportedPartBVersion { got: bytes[1] });
        }
        let mut cursor = 2;
        let mut take = |n: usize| {
            let s = &bytes[cursor..cursor + n];
            cursor += n;
            s
        };
        let mut name_hash = [0u8; NAME_HASH_LEN];
        name_hash.copy_from_slice(take(NAME_HASH_LEN));
        let mut freshness = [0u8; FRESHNESS_LEN];
        freshness.copy_from_slice(take(FRESHNESS_LEN));
        let mut valid_until = [0u8; VALID_UNTIL_LEN];
        valid_until.copy_from_slice(take(VALID_UNTIL_LEN));
        let mut spk_x25519 = [0u8; SPK_X25519_LEN];
        spk_x25519.copy_from_slice(take(SPK_X25519_LEN));
        let mut spk_mlkem_ek = [0u8; MLKEM1024_EK_LEN];
        spk_mlkem_ek.copy_from_slice(take(MLKEM1024_EK_LEN));
        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(take(SIGNATURE_LEN));
        let mut mldsa_signature = [0u8; ML_DSA_65_SIG_LEN];
        mldsa_signature.copy_from_slice(take(ML_DSA_65_SIG_LEN));
        Ok(Self {
            name_hash,
            freshness,
            valid_until: u64::from_be_bytes(valid_until),
            spk_x25519,
            spk_mlkem_ek,
            signature,
            mldsa_signature,
        })
    }

    /// Verify the pre-key. Accepts the **bound** identity of the peer — the one that already
    /// came from part A and lies in `known_destinations`.
    ///
    /// "Only after A" here is not a convention but a type: a core-only identity has no
    /// ML-DSA key, there is nothing to check the signature with, and this is a separate refusal
    /// [`PqBundleError::PeerNotBound`], not a "bad signature".
    ///
    /// The address equation is recomputed here ANEW, from the sent
    /// `name_hash` and the stored ML-DSA key: the sent name is not trusted — it would not
    /// match the address, which means part B is not from this peer.
    pub fn verify(
        &self,
        expected_dest_hash: &[u8; ADDRESS_LEN],
        bound: &PublicIdentity,
    ) -> Result<SignedPrekey, PqBundleError> {
        self.verify_in(PQ_BUNDLE_PART_B_WIRE_DOMAIN, expected_dest_hash, bound)
    }

    /// Verify the part B of a contact card ([`Self::build_for_card`]). A part
    /// served over the wire fails here on its signature.
    pub fn verify_card(
        &self,
        expected_dest_hash: &[u8; ADDRESS_LEN],
        bound: &PublicIdentity,
    ) -> Result<SignedPrekey, PqBundleError> {
        self.verify_in(PQ_BUNDLE_PART_B_CARD_DOMAIN, expected_dest_hash, bound)
    }

    fn verify_in(
        &self,
        domain: &[u8],
        expected_dest_hash: &[u8; ADDRESS_LEN],
        bound: &PublicIdentity,
    ) -> Result<SignedPrekey, PqBundleError> {
        let mldsa_public = *bound.mldsa_public().ok_or(PqBundleError::PeerNotBound)?;

        let recomputed = compute_destination_hash_from_name_hash(&self.name_hash, &bound.hash());
        if &recomputed != expected_dest_hash {
            return Err(PqBundleError::AddressMismatch);
        }

        let signed = build_part_b_signed_data(
            domain,
            PQ_BUNDLE_PART_B_VER,
            expected_dest_hash,
            &mldsa_public,
            &self.name_hash,
            &self.freshness,
            self.valid_until,
            &self.spk_x25519,
            &self.spk_mlkem_ek,
        );
        if !bound.verify(&signed, &self.signature) {
            return Err(PqBundleError::BadSignature);
        }
        if !mldsa_verify(&mldsa_public, &signed, &self.mldsa_signature) {
            return Err(PqBundleError::BadMldsaSignature);
        }
        Ok(SignedPrekey {
            valid_until: self.valid_until,
            x25519_pub: self.spk_x25519,
            mlkem_ek: self.spk_mlkem_ek,
        })
    }
}

/// TASK-170 §3.0: prefix of a cache answer (`want = Cached`).
pub const PQ_BUNDLE_CACHED_PREFIX: u8 = 0xC9;

/// Width of the `len_a` field of a cache answer.
const CACHED_LEN_A_LEN: usize = 2;

/// 7034 B: `prefix ‖ core_pub ‖ len_a ‖ part_a ‖ part_b`.
pub const PQ_BUNDLE_CACHED_WIRE_LEN: usize =
    1 + CORE_PUBLIC_LEN + CACHED_LEN_A_LEN + PQ_BUNDLE_PART_A_WIRE_LEN + PQ_BUNDLE_PART_B_WIRE_LEN;

/// A whole bundle as a cache hands it out (plan `pq-pair-envelope.md` §3.0):
///
/// ```text
/// 0xC9 ‖ core_pub (64) ‖ len_a (2, BE) ‖ part_a ‖ part_b
/// ```
///
/// Self-verifying, so the node that serves it needs no trust: part A closes
/// the address equation over `core_pub`, part B is signed by the identity
/// part A binds. The core key rides along because the asker may never have
/// heard the owner's announce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqBundleCached {
    /// The owner's core public keys (X25519 ‖ Ed25519).
    pub core_pub: [u8; CORE_PUBLIC_LEN],
    /// The owner's part A.
    pub part_a: PqBundlePartA,
    /// The owner's part B.
    pub part_b: PqBundlePartB,
}

impl PqBundleCached {
    /// Wire form, [`PQ_BUNDLE_CACHED_WIRE_LEN`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_BUNDLE_CACHED_WIRE_LEN);
        out.push(PQ_BUNDLE_CACHED_PREFIX);
        out.extend_from_slice(&self.core_pub);
        out.extend_from_slice(&(PQ_BUNDLE_PART_A_WIRE_LEN as u16).to_be_bytes());
        out.extend_from_slice(&self.part_a.to_bytes());
        out.extend_from_slice(&self.part_b.to_bytes());
        out
    }

    /// Parse the wire form and both parts, with no verification
    /// ([`Self::verify`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqBundleError> {
        if bytes.len() != PQ_BUNDLE_CACHED_WIRE_LEN {
            return Err(PqBundleError::BadCachedLength { got: bytes.len() });
        }
        if bytes[0] != PQ_BUNDLE_CACHED_PREFIX {
            return Err(PqBundleError::BadPrefix { got: bytes[0] });
        }
        let (core, rest) = bytes[1..].split_at(CORE_PUBLIC_LEN);
        let (len_a, parts) = rest.split_at(CACHED_LEN_A_LEN);
        let len_a = usize::from(u16::from_be_bytes([len_a[0], len_a[1]]));
        if len_a != PQ_BUNDLE_PART_A_WIRE_LEN {
            return Err(PqBundleError::BadPartALength { got: len_a });
        }
        let (part_a, part_b) = parts.split_at(len_a);
        let mut core_pub = [0u8; CORE_PUBLIC_LEN];
        core_pub.copy_from_slice(core);
        Ok(Self {
            core_pub,
            part_a: PqBundlePartA::from_bytes(part_a)?,
            part_b: PqBundlePartB::from_bytes(part_b)?,
        })
    }

    /// The address this answer is for, derived from `core_pub` and part A.
    /// Only a key for the pull registry: [`Self::verify`] is what accepts.
    pub fn address(&self) -> Result<[u8; ADDRESS_LEN], PqBundleError> {
        let bound = PublicIdentity::from_core_and_mldsa(&self.core_pub, &self.part_a.mldsa_public)
            .map_err(|_| PqBundleError::InvalidPublicKey)?;
        Ok(compute_destination_hash_from_name_hash(
            &self.part_a.name_hash,
            &bound.hash(),
        ))
    }

    /// Verify both parts for the address the asker requested: the bound
    /// identity part A yields, and the prekey part B carries.
    pub fn verify(
        &self,
        expected_dest_hash: &[u8; ADDRESS_LEN],
    ) -> Result<(PublicIdentity, SignedPrekey), PqBundleError> {
        let core = PublicIdentity::from_bytes(&self.core_pub)
            .map_err(|_| PqBundleError::InvalidPublicKey)?;
        let bound = self.part_a.verify(expected_dest_hash, &core)?;
        let prekey = self.part_b.verify(expected_dest_hash, &bound)?;
        Ok((bound, prekey))
    }
}

/// TASK-170 §3.0: prefix of the "busy" answer — the request was within the
/// node's right but past its share of the serve window.
pub const PQ_BUNDLE_BUSY_PREFIX: u8 = 0xCA;

/// 3 B: `0xCA ‖ retry_after (2, BE seconds to the end of the window)`.
pub const PQ_BUNDLE_BUSY_WIRE_LEN: usize = 3;

/// The "busy" answer, carried as Link data in the request's own context.
pub fn encode_bundle_busy(retry_after_secs: u16) -> [u8; PQ_BUNDLE_BUSY_WIRE_LEN] {
    let [hi, lo] = retry_after_secs.to_be_bytes();
    [PQ_BUNDLE_BUSY_PREFIX, hi, lo]
}

/// The seconds a "busy" answer asks to wait.
pub fn decode_bundle_busy(bytes: &[u8]) -> Result<u16, PqBundleError> {
    if bytes.len() != PQ_BUNDLE_BUSY_WIRE_LEN {
        return Err(PqBundleError::BadLength { got: bytes.len() });
    }
    if bytes[0] != PQ_BUNDLE_BUSY_PREFIX {
        return Err(PqBundleError::BadPrefix { got: bytes[0] });
    }
    Ok(u16::from_be_bytes([bytes[1], bytes[2]]))
}

/// Split bundle request: the address, which part, and the asker's challenge.
pub fn encode_split_bundle_request(
    wanted: &[u8; ADDRESS_LEN],
    want: PqBundleWant,
    challenge: &[u8; FRESHNESS_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN);
    out.push(PQ_BUNDLE_REQUEST_PREFIX);
    out.push(PQ_BUNDLE_REQUEST_VER);
    out.push(want.to_wire());
    out.extend_from_slice(wanted);
    out.extend_from_slice(challenge);
    out
}

/// Decode a split bundle request.
pub fn decode_split_bundle_request(bytes: &[u8]) -> Result<PqBundleRequest, PqBundleError> {
    if bytes.len() != PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN {
        return Err(PqBundleError::BadLength { got: bytes.len() });
    }
    if bytes[0] != PQ_BUNDLE_REQUEST_PREFIX {
        return Err(PqBundleError::BadPrefix { got: bytes[0] });
    }
    if bytes[1] != PQ_BUNDLE_REQUEST_VER {
        return Err(PqBundleError::UnsupportedRequestVersion { got: bytes[1] });
    }
    let want = PqBundleWant::from_wire(bytes[2])?;
    let mut wanted = [0u8; ADDRESS_LEN];
    wanted.copy_from_slice(&bytes[3..3 + ADDRESS_LEN]);
    let mut challenge = [0u8; FRESHNESS_LEN];
    challenge.copy_from_slice(&bytes[3 + ADDRESS_LEN..]);
    Ok(PqBundleRequest {
        wanted,
        want,
        challenge,
    })
}

/// Signed material of the owner's own part B under `domain`.
fn own_signed_data(
    domain: &[u8],
    me: &PrivateIdentity,
    my_dest: &Destination,
    spk: &PrekeyPublic,
    freshness: &[u8; FRESHNESS_LEN],
) -> Vec<u8> {
    build_part_b_signed_data(
        domain,
        PQ_BUNDLE_PART_B_VER,
        &my_dest.hash,
        &me.mldsa_public_bytes(),
        &my_dest.name_hash,
        freshness,
        spk.valid_until,
        &spk.x25519_pub,
        &spk.mlkem_ek,
    )
}

/// Signed material of part B with an EXPLICIT version, in plan §4 order:
/// `ver ‖ dest_hash ‖ mldsa_public ‖ name_hash ‖ freshness ‖ valid_until ‖
/// spk_x25519 ‖ spk_mlkem_ek`. The version is the first byte, so a signature of
/// another version (the monolith `ver=1`, the static-prekey split `ver=2`) does
/// not verify as `ver=3`. `domain` goes before all of it and is empty for a
/// part served over the wire.
#[allow(clippy::too_many_arguments)]
fn build_part_b_signed_data(
    domain: &[u8],
    ver: u8,
    destination_hash: &[u8; ADDRESS_LEN],
    mldsa_public: &[u8; ML_DSA_65_PUB_LEN],
    name_hash: &[u8; NAME_HASH_LEN],
    freshness: &[u8; FRESHNESS_LEN],
    valid_until: u64,
    spk_x25519: &[u8; SPK_X25519_LEN],
    spk_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
) -> Vec<u8> {
    let mut signed = Vec::with_capacity(
        domain.len()
            + 1
            + ADDRESS_LEN
            + ML_DSA_65_PUB_LEN
            + NAME_HASH_LEN
            + FRESHNESS_LEN
            + VALID_UNTIL_LEN
            + SPK_X25519_LEN
            + MLKEM1024_EK_LEN,
    );
    signed.extend_from_slice(domain);
    signed.push(ver);
    signed.extend_from_slice(destination_hash);
    signed.extend_from_slice(mldsa_public);
    signed.extend_from_slice(name_hash);
    signed.extend_from_slice(freshness);
    signed.extend_from_slice(&valid_until.to_be_bytes());
    signed.extend_from_slice(spk_x25519);
    signed.extend_from_slice(spk_mlkem_ek);
    signed
}

#[cfg(test)]
mod tests;
