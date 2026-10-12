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
        let signed = build_part_b_signed_data(
            PQ_BUNDLE_PART_B_VER,
            &my_dest.hash,
            &me.mldsa_public_bytes(),
            &my_dest.name_hash,
            &freshness,
            spk.valid_until,
            &spk.x25519_pub,
            &spk.mlkem_ek,
        );
        Self {
            name_hash: my_dest.name_hash,
            freshness,
            valid_until: spk.valid_until,
            spk_x25519: spk.x25519_pub,
            spk_mlkem_ek: spk.mlkem_ek,
            signature: me.sign(&signed),
            mldsa_signature: me.mldsa_sign(&signed),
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
        let mldsa_public = *bound.mldsa_public().ok_or(PqBundleError::PeerNotBound)?;

        let recomputed = compute_destination_hash_from_name_hash(&self.name_hash, &bound.hash());
        if &recomputed != expected_dest_hash {
            return Err(PqBundleError::AddressMismatch);
        }

        let signed = build_part_b_signed_data(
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

/// Signed material of part B with an EXPLICIT version, in plan §4 order:
/// `ver ‖ dest_hash ‖ mldsa_public ‖ name_hash ‖ freshness ‖ valid_until ‖
/// spk_x25519 ‖ spk_mlkem_ek`. The version is the first byte, so a signature of
/// another version (the monolith `ver=1`, the static-prekey split `ver=2`) does
/// not verify as `ver=3`.
#[allow(clippy::too_many_arguments)]
fn build_part_b_signed_data(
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
        1 + ADDRESS_LEN
            + ML_DSA_65_PUB_LEN
            + NAME_HASH_LEN
            + FRESHNESS_LEN
            + VALID_UNTIL_LEN
            + SPK_X25519_LEN
            + MLKEM1024_EK_LEN,
    );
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
mod tests {
    use super::*;
    use crate::prekey_rotation::{OfflinePrekeyStore, PrekeyPublic};

    /// Unix seconds the test slots are issued at.
    const T0: u64 = 1_800_000_000;

    struct Peer {
        priv_id: PrivateIdentity,
        dest: Destination,
        /// The current SPK of a rotating store — what part B `ver=3` carries.
        spk: PrekeyPublic,
    }

    fn peer() -> Peer {
        let priv_id = PrivateIdentity::generate();
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let spk = OfflinePrekeyStore::new(T0).current();
        Peer { priv_id, dest, spk }
    }

    impl Peer {
        /// What the recipient knows about the peer from a slim announce: the address + core keys.
        fn core(&self) -> PublicIdentity {
            PublicIdentity::from_bytes(&self.priv_id.public().to_bytes()).unwrap()
        }
    }

    // ─────────── S4: split into parts A and B ───────────

    impl Peer {
        fn part_a(&self) -> PqBundlePartA {
            PqBundlePartA::build(&self.priv_id, &self.dest)
        }
        /// What we know about the peer AFTER part A: the bound identity — exactly it
        /// goes into `known_destinations`, and exactly it is then received by part B.
        fn bound(&self) -> PublicIdentity {
            self.part_a().verify(&self.dest.hash, &self.core()).unwrap()
        }
        fn part_b(&self) -> PqBundlePartB {
            PqBundlePartB::build(&self.priv_id, &self.dest, &self.spk, [0x5A; FRESHNESS_LEN])
        }
    }

    /// The reason for the slice: first contact weighs 1964 B instead of 6915 (×3.5).
    #[test]
    fn split_sizes_are_the_point_of_the_slice() {
        let p = peer();
        let a = p.part_a().to_bytes();
        let b = p.part_b().to_bytes();

        assert_eq!(a.len(), PQ_BUNDLE_PART_A_WIRE_LEN);
        assert_eq!(PQ_BUNDLE_PART_A_WIRE_LEN, 1964);
        assert_eq!(b.len(), PQ_BUNDLE_PART_B_WIRE_LEN);
        // PREKEY-ROTATION S2: 4963 -> 5003 = +8 `valid_until` +32 `spk_x25519`.
        assert_eq!(PQ_BUNDLE_PART_B_WIRE_LEN, 5003);

        // First contact — the reason for the slice: 1964 B instead of 6915 for the former
        // monolith (×3.5). The price of the split is named, not hidden: the sum of the parts
        // 6927 B = 6915 + an extra pair `prefix ‖ ver` (2 B) + the duplicated
        // `name_hash` (10 B), without which part B after a restart cannot be
        // verified. S2 adds the 40 B of the rotating SPK on top: 6967.
        assert_eq!(a.len() + b.len(), 6967);
    }

    #[test]
    fn part_a_roundtrip_and_verify_yields_bound_identity() {
        let p = peer();
        let wire = p.part_a().to_bytes();
        let parsed = PqBundlePartA::from_bytes(&wire).expect("parse");
        assert_eq!(parsed, p.part_a());

        let bound = parsed.verify(&p.dest.hash, &p.core()).expect("verify");
        assert!(bound.is_pq_bound());
        assert_eq!(
            bound.mldsa_public().unwrap(),
            &p.priv_id.mldsa_public_bytes()
        );
    }

    /// Part A has no signatures — so all its protection rests on the address
    /// equation. This test is the check that it does rest on it.
    #[test]
    fn part_a_with_swapped_key_fails_on_address() {
        let p = peer();
        let other = peer();
        let mut forged = p.part_a();
        forged.mldsa_public = other.priv_id.mldsa_public_bytes();

        assert_eq!(
            forged.verify(&p.dest.hash, &p.core()),
            Err(PqBundleError::AddressMismatch),
        );
    }

    #[test]
    fn part_b_roundtrip_yields_prekey_under_and_gate() {
        let p = peer();
        let wire = p.part_b().to_bytes();
        let parsed = PqBundlePartB::from_bytes(&wire).expect("parse");

        let spk = parsed.verify(&p.dest.hash, &p.bound()).expect("verify");
        assert_eq!(spk.mlkem_ek, p.spk.mlkem_ek);
        assert_eq!(spk.x25519_pub, p.spk.x25519_pub);
        assert_eq!(spk.valid_until, p.spk.valid_until);
    }

    #[test]
    fn tampered_prekey_in_part_b_is_rejected() {
        let p = peer();
        let mut b = p.part_b();
        b.spk_mlkem_ek[0] ^= 0xFF;

        assert_eq!(
            b.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
    }

    /// Both S2 fields are signed: the X25519 half of the SPK (without it forward
    /// secrecy would rest on ML-KEM alone) and `valid_until` (a sender must not
    /// be talked into treating a retired key as current).
    #[test]
    fn tampered_spk_x25519_or_valid_until_in_part_b_is_rejected() {
        let p = peer();

        let mut x = p.part_b();
        x.spk_x25519[0] ^= 0xFF;
        assert_eq!(
            x.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );

        let mut until = p.part_b();
        until.valid_until += 1;
        assert_eq!(
            until.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
    }

    /// Part B of a foreign peer is not glued to our record: its signature commits to the
    /// ML-DSA key, and that one we store — from part A.
    #[test]
    fn part_b_of_another_peer_does_not_stick_to_our_record() {
        let p = peer();
        let other = peer();

        assert_eq!(
            other.part_b().verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
    }

    /// "A first, then B" is not a convention but a type: a core-only record has no
    /// ML-DSA key, nothing to check the signature with, and this is a SEPARATE refusal
    /// not a "bad signature".
    #[test]
    fn part_b_without_part_a_is_a_named_refusal() {
        let p = peer();
        assert_eq!(
            p.part_b().verify(&p.dest.hash, &p.core()),
            Err(PqBundleError::PeerNotBound),
        );
    }

    /// The sent name is not trusted: a substituted `name_hash` breaks the address
    /// equation before the signatures are reached.
    #[test]
    fn tampered_name_hash_in_part_b_breaks_the_address() {
        let p = peer();
        let mut b = p.part_b();
        b.name_hash[0] ^= 0xFF;

        assert_eq!(
            b.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::AddressMismatch),
        );
    }

    /// The version is the FIRST byte of the signed material, so a signature
    /// made over the material of an older version is not a part B `ver=3`:
    /// neither the monolith (`ver=1`) nor the pre-rotation split (`ver=2`).
    /// The older material is assembled by hand, over the very same fields.
    #[test]
    fn signature_over_ver2_material_is_not_a_valid_ver3_part_b() {
        let p = peer();
        let freshness = [0x5A; FRESHNESS_LEN];
        for older in [1u8, PQ_BUNDLE_SPLIT_VER] {
            let signed_older = build_part_b_signed_data(
                older,
                &p.dest.hash,
                &p.priv_id.mldsa_public_bytes(),
                &p.dest.name_hash,
                &freshness,
                p.spk.valid_until,
                &p.spk.x25519_pub,
                &p.spk.mlkem_ek,
            );
            let smuggled = PqBundlePartB {
                name_hash: p.dest.name_hash,
                freshness,
                valid_until: p.spk.valid_until,
                spk_x25519: p.spk.x25519_pub,
                spk_mlkem_ek: p.spk.mlkem_ek,
                signature: p.priv_id.sign(&signed_older),
                mldsa_signature: p.priv_id.mldsa_sign(&signed_older),
            };

            assert_eq!(
                smuggled.verify(&p.dest.hash, &p.bound()),
                Err(PqBundleError::BadSignature),
                "a signature over ver={older} material verified as part B ver=3",
            );
        }
    }

    /// Hard cutover (plan §3 D1): a part B of the previous version is refused,
    /// not half-parsed. The 4963-byte `ver=2` layout fails on length before
    /// anything else; a blob of the new length carrying `ver=2` fails on the
    /// version byte — the length alone must not be what tells them apart.
    #[test]
    fn a_ver2_part_b_is_refused_after_cutover() {
        const LEGACY_V2_PART_B_WIRE_LEN: usize = 4963;
        let p = peer();

        let mut legacy = vec![0u8; LEGACY_V2_PART_B_WIRE_LEN];
        legacy[0] = PQ_BUNDLE_PART_B_PREFIX;
        legacy[1] = PQ_BUNDLE_SPLIT_VER;
        assert_eq!(
            PqBundlePartB::from_bytes(&legacy),
            Err(PqBundleError::BadPartBLength {
                got: LEGACY_V2_PART_B_WIRE_LEN
            }),
        );

        let mut relabelled = p.part_b().to_bytes();
        relabelled[1] = PQ_BUNDLE_SPLIT_VER;
        assert_eq!(
            PqBundlePartB::from_bytes(&relabelled),
            Err(PqBundleError::UnsupportedPartBVersion {
                got: PQ_BUNDLE_SPLIT_VER
            }),
        );
    }

    /// Golden: the `ver=3` layout is pinned by length, by field offsets and by a
    /// digest over a struct with fixed field values. Signatures are fixed bytes
    /// here on purpose — the pin is about WHERE each field sits, and ML-DSA
    /// signing is not byte-deterministic.
    #[test]
    fn part_b_v3_layout_is_pinned_by_length_and_digest() {
        use sha2::{Digest, Sha256};

        assert_eq!(PQ_BUNDLE_PART_B_WIRE_LEN, 5003);

        let b = PqBundlePartB {
            name_hash: [0x11; NAME_HASH_LEN],
            freshness: [0x22; FRESHNESS_LEN],
            valid_until: 0x0102_0304_0506_0708,
            spk_x25519: [0x33; SPK_X25519_LEN],
            spk_mlkem_ek: [0x44; MLKEM1024_EK_LEN],
            signature: [0x55; SIGNATURE_LEN],
            mldsa_signature: [0x66; ML_DSA_65_SIG_LEN],
        };
        let wire = b.to_bytes();
        assert_eq!(wire.len(), 5003);

        assert_eq!(wire[0], PQ_BUNDLE_PART_B_PREFIX);
        assert_eq!(wire[1], 3);
        assert_eq!(&wire[2..12], &[0x11; 10]);
        assert_eq!(&wire[12..22], &[0x22; 10]);
        assert_eq!(&wire[22..30], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&wire[30..62], &[0x33; 32]);
        assert_eq!(&wire[62..1630], &[0x44; 1568][..]);
        assert_eq!(&wire[1630..1694], &[0x55; 64][..]);
        assert_eq!(&wire[1694..], &[0x66; 3309][..]);

        // Cross-checked outside the codec: the same bytes assembled by hand from
        // the plan §4 layout in Python give the same digest prefix.
        let digest = Sha256::digest(&wire);
        assert_eq!(
            hex_short(&digest[..8]),
            "7a585fa8dfa4b32d",
            "part B v3 layout changed — this is a wire break, not a refactor",
        );

        assert_eq!(PqBundlePartB::from_bytes(&wire), Ok(b));
    }

    /// The parts are told apart by an EXPLICIT tag. The test also catches the reverse:
    /// a monolith passed as a part is rejected by length, not parsed halfway.
    #[test]
    fn parts_are_told_apart_by_prefix_not_by_length() {
        let p = peer();
        let prefixes = [
            PQ_BUNDLE_REQUEST_PREFIX,
            PQ_BUNDLE_PART_A_PREFIX,
            PQ_BUNDLE_PART_B_PREFIX,
            PQ_BUNDLE_CACHED_PREFIX,
        ];
        for (i, a) in prefixes.iter().enumerate() {
            for b in &prefixes[i + 1..] {
                assert_ne!(a, b, "bundle prefixes must differ");
            }
        }

        // A foreign length (what the monolith `ver = 1` weighed) is rejected by BOTH
        // parts by length, not parsed halfway.
        let alien = vec![PQ_BUNDLE_PART_A_PREFIX; 6915];
        assert_eq!(
            PqBundlePartA::from_bytes(&alien),
            Err(PqBundleError::BadPartALength { got: 6915 }),
        );
        assert_eq!(
            PqBundlePartB::from_bytes(&alien),
            Err(PqBundleError::BadPartBLength { got: 6915 }),
        );

        // Part A given as part B: the length does not match before the prefix.
        let mut a_wire = p.part_a().to_bytes();
        assert!(matches!(
            PqBundlePartB::from_bytes(&a_wire),
            Err(PqBundleError::BadPartBLength { .. })
        ));

        // But with the right length it is the prefix that decides.
        a_wire[0] = PQ_BUNDLE_PART_B_PREFIX;
        assert_eq!(
            PqBundlePartA::from_bytes(&a_wire),
            Err(PqBundleError::BadPrefix {
                got: PQ_BUNDLE_PART_B_PREFIX
            }),
        );
    }

    #[test]
    fn split_request_carries_address_which_part_and_challenge() {
        let p = peer();
        let challenge = [0x3C; FRESHNESS_LEN];
        for want in [
            PqBundleWant::Verify,
            PqBundleWant::Prekey,
            PqBundleWant::Cached,
        ] {
            let wire = encode_split_bundle_request(&p.dest.hash, want, &challenge);
            assert_eq!(wire.len(), PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN);
            assert_eq!(
                decode_split_bundle_request(&wire).expect("decode"),
                PqBundleRequest {
                    wanted: p.dest.hash,
                    want,
                    challenge,
                },
            );
        }

        // The want byte is wire: pinned, not derived from the enum order.
        assert_eq!(PqBundleWant::Cached.to_wire(), 0x03);

        let mut bad = encode_split_bundle_request(&p.dest.hash, PqBundleWant::Verify, &challenge);
        bad[2] = 0x09;
        assert_eq!(
            decode_split_bundle_request(&bad),
            Err(PqBundleError::UnknownWant { got: 0x09 }),
        );

        // "Which part" is a field, not a guess from the length; the call goes at the tail.
        assert_eq!(
            PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN,
            3 + ADDRESS_LEN + FRESHNESS_LEN
        );
        assert_eq!(PQ_BUNDLE_REQUEST_VER, 3);
    }

    /// TASK-170 §3.0 S1: the request has its own version, so a request
    /// without a challenge (the split-era `ver = 2`) is refused by name
    /// rather than read as a shorter request.
    #[test]
    fn request_of_the_split_version_is_refused() {
        let p = peer();
        let mut old =
            encode_split_bundle_request(&p.dest.hash, PqBundleWant::Prekey, &[0; FRESHNESS_LEN]);
        old[1] = PQ_BUNDLE_SPLIT_VER;
        assert_eq!(
            decode_split_bundle_request(&old),
            Err(PqBundleError::UnsupportedRequestVersion {
                got: PQ_BUNDLE_SPLIT_VER
            }),
        );
    }

    /// Golden: the layout of part A is pinned by a digest with fixed seeds.
    /// Non-circular: the address is computed independently of the codec, via
    /// `compute_destination_hash_from_name_hash`, and part A is enough for
    /// it to match.
    #[test]
    fn golden_part_a_layout_is_pinned() {
        use sha2::{Digest, Sha256};

        let priv_id = PrivateIdentity::from_seeds([0x11; 32], [0x22; 32]);
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let wire = PqBundlePartA::build(&priv_id, &dest).to_bytes();

        assert_eq!(wire[0], PQ_BUNDLE_PART_A_PREFIX);
        assert_eq!(wire[1], PQ_BUNDLE_SPLIT_VER);
        assert_eq!(
            &wire[2..2 + ML_DSA_65_PUB_LEN],
            &priv_id.mldsa_public_bytes()[..]
        );
        assert_eq!(&wire[2 + ML_DSA_65_PUB_LEN..], &dest.name_hash[..]);

        let digest = Sha256::digest(&wire);
        assert_eq!(
            hex_short(&digest[..8]),
            "2b476b38c4ce9dae",
            "part A layout changed — this is a wire break, not a refactor",
        );

        // The non-circular half: the address is computed AROUND the bundle codec, and part
        // A is enough for it to match. If the split carried away from A something
        // needed for the equation, it would break precisely here.
        assert_eq!(
            compute_destination_hash_from_name_hash(&dest.name_hash, &priv_id.public().hash()),
            dest.hash,
        );
    }
    // ─────────── TASK-170 §3.0: the bundle from a cache ───────────

    impl Peer {
        fn cached(&self) -> PqBundleCached {
            PqBundleCached {
                core_pub: self.priv_id.public().to_bytes(),
                part_a: self.part_a(),
                part_b: self.part_b(),
            }
        }
    }

    /// The answer carries the core key, so a node that never heard the
    /// owner's announce verifies it and ends up where parts A and B lead.
    #[test]
    fn cached_answer_roundtrips_and_verifies_to_the_bound_identity_and_prekey() {
        let p = peer();
        let wire = p.cached().to_bytes();
        assert_eq!(wire.len(), PQ_BUNDLE_CACHED_WIRE_LEN);
        assert_eq!(PQ_BUNDLE_CACHED_WIRE_LEN, 7034);
        assert_eq!(wire[0], PQ_BUNDLE_CACHED_PREFIX);
        assert_eq!(&wire[1..1 + CORE_PUBLIC_LEN], &p.core().to_bytes()[..]);
        assert_eq!(
            &wire[1 + CORE_PUBLIC_LEN..3 + CORE_PUBLIC_LEN],
            &(PQ_BUNDLE_PART_A_WIRE_LEN as u16).to_be_bytes()[..],
        );

        let parsed = PqBundleCached::from_bytes(&wire).expect("parse");
        assert_eq!(parsed, p.cached());
        let (bound, prekey) = parsed.verify(&p.dest.hash).expect("verify");
        assert_eq!(bound, p.bound());
        assert_eq!(prekey, p.part_b().verify(&p.dest.hash, &p.bound()).unwrap());
    }

    /// The answer names its own address; the pull registry keys on it.
    #[test]
    fn cached_answer_names_its_address_and_refuses_another() {
        let p = peer();
        let other = peer();
        assert_eq!(p.cached().address(), Ok(p.dest.hash));
        assert_eq!(
            p.cached().verify(&other.dest.hash),
            Err(PqBundleError::AddressMismatch),
        );
    }

    /// A cache cannot glue parts of two identities: a foreign core key breaks
    /// the address equation, a foreign part B breaks the signature.
    #[test]
    fn cached_answer_does_not_verify_with_foreign_parts() {
        let p = peer();
        let other = peer();

        let mut foreign_core = p.cached();
        foreign_core.core_pub = other.priv_id.public().to_bytes();
        assert_eq!(
            foreign_core.verify(&p.dest.hash),
            Err(PqBundleError::AddressMismatch),
        );

        let mut foreign_b = p.cached();
        foreign_b.part_b = other.part_b();
        assert_eq!(
            foreign_b.verify(&p.dest.hash),
            Err(PqBundleError::BadSignature),
        );
    }

    #[test]
    fn malformed_cached_answers_are_refused_by_field() {
        let wire = peer().cached().to_bytes();

        assert_eq!(
            PqBundleCached::from_bytes(&wire[..wire.len() - 1]),
            Err(PqBundleError::BadCachedLength {
                got: PQ_BUNDLE_CACHED_WIRE_LEN - 1
            }),
        );

        let mut bad = wire.clone();
        bad[0] = PQ_BUNDLE_PART_A_PREFIX;
        assert_eq!(
            PqBundleCached::from_bytes(&bad),
            Err(PqBundleError::BadPrefix {
                got: PQ_BUNDLE_PART_A_PREFIX
            }),
        );

        let mut bad = wire.clone();
        bad[1 + CORE_PUBLIC_LEN..3 + CORE_PUBLIC_LEN].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(
            PqBundleCached::from_bytes(&bad),
            Err(PqBundleError::BadPartALength { got: 7 }),
        );

        let mut bad = wire.clone();
        bad[3 + CORE_PUBLIC_LEN + PQ_BUNDLE_PART_A_WIRE_LEN] = PQ_BUNDLE_PART_A_PREFIX;
        assert_eq!(
            PqBundleCached::from_bytes(&bad),
            Err(PqBundleError::BadPrefix {
                got: PQ_BUNDLE_PART_A_PREFIX
            }),
        );
    }

    #[test]
    fn busy_answer_is_pinned_and_refuses_a_request() {
        let wire = encode_bundle_busy(0x0102);
        assert_eq!(wire, [0xCA, 0x01, 0x02]);
        assert_eq!(decode_bundle_busy(&wire), Ok(0x0102));
        assert_eq!(
            decode_bundle_busy(&wire[..2]),
            Err(PqBundleError::BadLength { got: 2 })
        );
        let request =
            encode_split_bundle_request(&[1; ADDRESS_LEN], PqBundleWant::Cached, &[2; 10]);
        assert_eq!(
            decode_bundle_busy(&request),
            Err(PqBundleError::BadLength { got: request.len() })
        );
        assert_eq!(
            decode_split_bundle_request(&wire),
            Err(PqBundleError::BadLength { got: 3 }),
            "a busy answer is not read as a request"
        );
    }

    /// Coverage No. 1 that survived the monolith's removal: substitution of the CORE keys.
    /// The address equation closes on the whole triple, so a foreign X25519/Ed25519
    /// with a correct ML-DSA does not match, just as the reverse substitution does not.
    #[test]
    fn part_a_does_not_verify_against_another_peers_core_keys() {
        let p = peer();
        let other = peer();
        assert_eq!(
            p.part_a().verify(&p.dest.hash, &other.core()),
            Err(PqBundleError::AddressMismatch),
        );
    }

    /// Coverage No. 2: part A, taken from someone else's exchange, does not fit
    /// another address — the API does not offer "accept a part at all".
    #[test]
    fn part_a_does_not_verify_against_another_address() {
        let p = peer();
        let other = peer();
        assert_eq!(
            p.part_a().verify(&other.dest.hash, &p.core()),
            Err(PqBundleError::AddressMismatch),
        );
    }

    /// Coverage No. 3: `freshness` is part of the signed material, and a substitution
    /// is caught by the signature (the address does not commit to it).
    #[test]
    fn tampered_freshness_in_part_b_is_rejected() {
        let p = peer();
        let mut b = p.part_b();
        b.freshness[0] ^= 0xFF;
        assert_eq!(
            b.verify(&p.dest.hash, &p.bound()),
            Err(PqBundleError::BadSignature),
        );
    }
}
