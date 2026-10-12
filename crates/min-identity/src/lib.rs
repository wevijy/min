// SPDX-License-Identifier: Apache-2.0
//! Cryptographic identity and destination addressing of the Reticulum protocol.
//!
//! Implemented after `python-rns` (markqvist) as the reference. No Beechat code is used.
//! See ROADMAP.md, section "Zero-Beechat policy".
//!
//! A Reticulum identity consists of two key pairs:
//! - Ed25519 — signatures (announce, link proof, etc.).
//! - X25519  — Diffie-Hellman key exchange for subsequent symmetric encryption.
//!
//! Identity hash = `SHA-256(pub_x25519 || pub_ed25519 || pub_mldsa)[:ADDRESS_LEN]`
//! (S8c — the address commits to the PQ key).
//! Destination hash (for SINGLE) =
//! `SHA-256( SHA-256(name_utf8)[:10] || identity_hash )[:ADDRESS_LEN]`,
//! where `name_utf8` is `app_name` or `app_name.aspect1.aspect2…` without the identity hex.
//!
//! [`ADDRESS_LEN`] = 24 bytes; RNS uses 16, and at this point we deliberately
//! diverge from it (see the constant's doc).

#![warn(missing_docs)]

pub mod mnemonic;
pub mod storage;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::rand_core::UnwrapErr;
use rand::{rngs::SysRng, Rng};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Address width (`identity_hash`, `destination_hash`, `transport_id`,
/// `source_hash`) — 24 bytes (192 bits).
///
/// A self-certifying address has two different strengths, and they protect
/// different things. **Second-preimage** (forging *someone else's* existing address) = 2^(8·N)
/// — this is what protects the user, and it was already out of reach at 16 bytes.
/// **Collision** (finding two of one's own key pairs with one address) = 2^(4·N): at
/// 16 bytes this is 2^64, minutes of work for a network at Bitcoin scale, and it breaks the
/// logic "the address uniquely identifies the person" — roles in the roster, MLS membership.
/// 24 bytes give 2^96, which is enough for this class with a margin.
///
/// Why not 32: the address appears twice in a relayed packet
/// (`destination_hash` + `transport_id`), and a typical message with a 128 B payload
/// gives 179 B with 24-byte addresses (one BLE fragment) versus 195 B with 32 (two) —
/// doubling the loss probability on the most frequent packet in the mesh. Incidentally,
/// 24 B = exactly 32 base64 characters, without padding.
///
/// **Not to be confused with [`TRUNCATED_HASH_LEN`]**: that one denotes RNS
/// `Identity.truncated_hash` and stays 16 bytes.
/// Slice `ANNOUNCE-A1`.
pub const ADDRESS_LEN: usize = 24;

/// Length of the RNS `Identity.truncated_hash` — 16 bytes (128 bits).
///
/// This is **not** the address width (see [`ADDRESS_LEN`]). Under this constant live
/// values that are not addresses and stay byte-exact with python-rns:
/// `msg_hash` (hash of the signed LXMF wire), `request_id` / `path_hash`
/// (`min-packet::request`, its own constant), resource hashes (`min-resource`,
/// its own constant), `packet_hash`. Widening it together with the address would be
/// an error: it would silently inflate them too.
pub const TRUNCATED_HASH_LEN: usize = 16;
/// Compile-time invariant: the address is WIDER than the RNS-truncated hash.
///
/// The whole safety of the width migration rests on this difference: while the lengths
/// differ, the compiler will not let `link_id`/`packet_hash`/`msg_hash` be substituted
/// where an address is expected, and vice versa. If the constants ever become equal,
/// the build fails, not a test.
const _ASSERT_ADDRESS_WIDER_THAN_TRUNCATED_HASH: () = assert!(ADDRESS_LEN > TRUNCATED_HASH_LEN);

/// Length of the name hash used for destinations — 10 bytes (80 bits).
pub const NAME_HASH_LEN: usize = 10;

/// WIRE-CRYPTO-2 S8: length of the ML-DSA-65 public key (FIPS 204, Cat-3) — 1952 bytes.
pub const ML_DSA_65_PUB_LEN: usize = 1952;
/// WIRE-CRYPTO-2 S8: length of the ML-DSA-65 signature — 3309 bytes.
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// Length of the X25519 public key — 32 bytes. This is also the width of the "first
/// half" of the core pubkey (`pubkey64[..32]`), which previously lived as a bare
/// literal in slices.
pub const X25519_PUB_LEN: usize = 32;
/// Length of the Ed25519 public key — 32 bytes ("second half" of the core pubkey,
/// `pubkey64[32..]`).
pub const ED25519_PUB_LEN: usize = 32;
/// Length of the Ed25519 signature — 64 bytes. Fixed by the algorithm; the single
/// source for all layers (`min-packet` announce/proof/identify/link,
/// `min-crypto` group, `min-lxmf`), where it was previously declared again.
pub const ED25519_SIG_LEN: usize = 64;
/// Length of a hybrid signature: Ed25519 (64) ‖ ML-DSA-65 (3309).
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN;

/// Length of the classic part of the public identity: X25519 pub (32) ‖ Ed25519 pub (32).
///
/// ANNOUNCE-A2: this is also the length of the **core-only** persist representation — records
/// about a peer whose PQ key has not yet been received (see [`PublicIdentity::from_stored_bytes`]).
pub const CORE_PUBLIC_LEN: usize = X25519_PUB_LEN + ED25519_PUB_LEN;
/// Length of the hybrid representation of the public identity: core (64) ‖ ML-DSA-65 pub (1952).
pub const HYBRID_PUBLIC_LEN: usize = CORE_PUBLIC_LEN + ML_DSA_65_PUB_LEN;
/// HKDF info for deriving the ML-DSA seed from the Ed25519 sign-seed (domain separation).
const MLDSA_SEED_INFO: &[u8] = b"min/mldsa65/v1";
/// PQ-BODY-1 P3-B.2: HKDF info for deriving the static offline ML-KEM base seed
/// from the same Ed25519 sign-seed. Separated by domain from [`MLDSA_SEED_INFO`] ⇒
/// the offline pre-key is independent of the ML-DSA key under a shared recovery seed.
const MLKEM_SEED_INFO: &[u8] = b"min/mlkem1024/v1";

/// `X25519-LOW-ORDER-UNCHECKED`: the scalar of the probe DH in
/// [`x25519_pub_is_degenerate`]. Any non-zero one suits — after clamping
/// X25519 it stays non-zero, and the degeneracy of the checked point does not depend on the choice
/// of scalar.
const X25519_PROBE_SCALAR: [u8; X25519_PUB_LEN] = [1u8; X25519_PUB_LEN];

/// `X25519-LOW-ORDER-UNCHECKED`: whether BOTH sides contributed their secret to this
/// shared secret.
///
/// X25519 outputs 32 zero bytes exactly when the foreign point has small
/// order (RFC 7748 §6.1: "check whether the output is the all-zero value").
/// Such a "shared secret" is not a secret: it does not depend on either private
/// key, so anyone can compute the AEAD key derived from it from public data alone.
/// An analogue of `x25519_dalek::SharedSecret::was_contributory`,
/// but over raw bytes — our DH hands out `[u8; 32]` through
/// [`PrivateIdentity::diffie_hellman`], not a `SharedSecret`.
///
/// Folded with `|`, not an early exit: the argument is a secret, and branching on it
/// is not allowed.
pub fn x25519_shared_is_contributory(shared: &[u8; X25519_PUB_LEN]) -> bool {
    shared.iter().fold(0u8, |acc, b| acc | b) != 0
}

/// The same question for a FOREIGN public key BEFORE any DH: will it give a zero
/// shared secret with anyone at all. Answered by a probe DH on
/// [`X25519_PROBE_SCALAR`] — the predicate stays one for both forms of the question
/// ([`x25519_shared_is_contributory`]).
///
/// It is the check on the OUTPUT that counts, not a list of known small-order points:
/// a list does not cover non-canonical encodings (the high bit, values ≥ p),
/// whereas the output covers all of them.
pub fn x25519_pub_is_degenerate(peer_pub: &[u8; X25519_PUB_LEN]) -> bool {
    let probe = StaticSecret::from(X25519_PROBE_SCALAR);
    let shared = probe.diffie_hellman(&PublicKey::from(*peer_pub)).to_bytes();
    !x25519_shared_is_contributory(&shared)
}

/// Split a core public key into its X25519 and Ed25519 halves. The one place
/// that knows the layout `X25519 pub ‖ Ed25519 pub`; the halves are not
/// checked, [`PublicIdentity::from_bytes`] does that.
pub fn split_core_public(
    core: &[u8; CORE_PUBLIC_LEN],
) -> ([u8; X25519_PUB_LEN], [u8; ED25519_PUB_LEN]) {
    let mut x25519 = [0u8; X25519_PUB_LEN];
    let mut ed25519 = [0u8; ED25519_PUB_LEN];
    x25519.copy_from_slice(&core[..X25519_PUB_LEN]);
    ed25519.copy_from_slice(&core[X25519_PUB_LEN..]);
    (x25519, ed25519)
}

/// Join X25519 and Ed25519 public keys into a core public key, the inverse of
/// [`split_core_public`].
pub fn join_core_public(
    x25519: &[u8; X25519_PUB_LEN],
    ed25519: &[u8; ED25519_PUB_LEN],
) -> [u8; CORE_PUBLIC_LEN] {
    let mut core = [0u8; CORE_PUBLIC_LEN];
    core[..X25519_PUB_LEN].copy_from_slice(x25519);
    core[X25519_PUB_LEN..].copy_from_slice(ed25519);
    core
}

/// Why public key bytes do not make an identity.
#[derive(Debug, Error)]
pub enum IdentityError {
    /// The key bytes have the wrong length.
    #[error("invalid public key length: expected {expected}, got {got}")]
    InvalidKeyLength {
        /// The length the format requires.
        expected: usize,
        /// The length given.
        got: usize,
    },
    /// ANNOUNCE-A2: the persist representation allows exactly two lengths —
    /// [`CORE_PUBLIC_LEN`] (PQ key not yet received) and [`HYBRID_PUBLIC_LEN`].
    /// A separate variant is needed so that the message does not lie about the single
    /// "expected".
    #[error("invalid persist-identity length: expected {CORE_PUBLIC_LEN} (core-only) or {HYBRID_PUBLIC_LEN} (hybrid), got {got}")]
    InvalidStoredLength {
        /// The length given.
        got: usize,
    },
    /// The Ed25519 half is not a valid point.
    #[error("invalid Ed25519 key: {0}")]
    InvalidEd25519(#[from] ed25519_dalek::SignatureError),
    /// `X25519-LOW-ORDER-UNCHECKED`: the X25519 half of the key is small-order ⇒
    /// a DH with it gives a zero "shared secret" that any
    /// observer can compute. It is rejected at parse time, so further down the stack
    /// a degenerate recipient cannot exist — see
    /// [`x25519_pub_is_degenerate`].
    #[error("X25519 half of the public key is degenerate (small order)")]
    DegenerateX25519,
}

/// Why a destination name is refused: the dot separates name parts, so
/// no part may contain one.
#[derive(Debug, Error)]
pub enum DestinationError {
    /// The app name contains a dot.
    #[error("app_name must not contain a dot: {0:?}")]
    DotInAppName(String),
    /// An aspect contains a dot.
    #[error("aspect must not contain a dot: {0:?}")]
    DotInAspect(String),
}

/// Private identity — a pair of secret keys.
///
/// SEC-4: both fields (`SigningKey`, `StaticSecret`) implement `ZeroizeOnDrop`
/// via the default features of `ed25519-dalek`/`x25519-dalek` (workspace pins
/// both with `default-features=true` → enables the `zeroize` feature). On drop of
/// `PrivateIdentity` a cascade zeroize of both keys happens. The type does not
/// implement `Clone` (prevents a silent copy of the key material).
/// Compile-time check of the invariant — `_assert_dalek_zeroize_on_drop`
/// below: if a future dalek upgrade disables the `zeroize` feature,
/// the crate will not compile.
pub struct PrivateIdentity {
    sign_key: SigningKey,
    enc_secret: StaticSecret,
    /// AUDIT-4: the ML-DSA-65 public key, expanded once. Every `public()` /
    /// `hash()` used to rederive it from the seed (≈255 µs a call, release).
    /// Public material, so caching it costs nothing in secrecy.
    mldsa_public: std::sync::OnceLock<Box<[u8; ML_DSA_65_PUB_LEN]>>,
}

/// SEC-4 compile-time check: both dalek key types wipe their key material on
/// drop. Since dalek 3 both carry the `ZeroizeOnDrop` marker (x25519-dalek 2.0
/// had `Zeroize` plus a hand-written `Drop` instead). Should a future dalek
/// upgrade turn the `zeroize` feature off, this check fails the gate.
#[allow(dead_code)]
fn _assert_dalek_zeroize_on_drop() {
    fn _check_marker<T: ZeroizeOnDrop>() {}
    _check_marker::<SigningKey>();
    _check_marker::<StaticSecret>();
}

impl std::fmt::Debug for PrivateIdentity {
    /// Safe Debug: shows only the public hash, without private keys.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateIdentity")
            .field("hash", &hex::encode(self.hash()))
            .finish_non_exhaustive()
    }
}

impl PrivateIdentity {
    /// Generate a new identity with cryptographically strong randomness.
    pub fn generate() -> Self {
        // Same as dalek's `SigningKey::generate`: the secret key is 32 random bytes.
        let mut sign_seed = Zeroizing::new([0u8; 32]);
        UnwrapErr(SysRng).fill_bytes(&mut *sign_seed);
        let sign_key = SigningKey::from_bytes(&sign_seed);
        let enc_secret = StaticSecret::random();
        Self {
            sign_key,
            enc_secret,
            mldsa_public: std::sync::OnceLock::new(),
        }
    }

    /// Create an identity from fixed seed bytes. Used in interop tests
    /// for deterministic generation; in production code apply it only if
    /// the seed comes from a cryptographically strong source (HKDF, OS RNG, etc.).
    pub fn from_seeds(mut sign_seed: [u8; 32], mut enc_seed: [u8; 32]) -> Self {
        let sign_key = SigningKey::from_bytes(&sign_seed);
        // SEC-4: StaticSecret::from(enc_seed) copies a Copy array → the local
        // enc_seed remains a valid copy; the zeroize below wipes it.
        let enc_secret = StaticSecret::from(enc_seed);
        sign_seed.zeroize();
        enc_seed.zeroize();
        Self {
            sign_key,
            enc_secret,
            mldsa_public: std::sync::OnceLock::new(),
        }
    }

    /// Serialize the private keys to 64 bytes: `X25519_priv (32) || Ed25519_priv (32)`.
    /// The same format as `RNS.Identity.load_private_key` — gives transparent compatibility
    /// for importing/exporting an identity between Min and reference RNS.
    ///
    /// SEC-4: returns `Zeroizing<[u8;64]>` — the buffer is wiped on drop,
    /// even if the caller merely read the slice through Deref. Intermediate
    /// `.to_bytes()` from dalek (stack `[u8; 32]`) are also Zeroizing-wrapped.
    pub fn private_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        let enc = Zeroizing::new(self.enc_secret.to_bytes());
        let sign = Zeroizing::new(self.sign_key.to_bytes());
        out[..32].copy_from_slice(&*enc);
        out[32..].copy_from_slice(&*sign);
        out
    }

    /// Restore an identity from the 64-byte representation (`RNS` format).
    pub fn from_private_bytes(bytes: &[u8; 64]) -> Self {
        // SEC-4: local seed copies are wrapped in Zeroizing —
        // wiped on exit. Passing to from_seeds is a Copy copy,
        // it is zeroed already inside from_seeds (sign_seed.zeroize/enc_seed
        // .zeroize); here we clear our own stack arrays.
        let mut enc_arr = Zeroizing::new([0u8; 32]);
        enc_arr.copy_from_slice(&bytes[..32]);
        let mut sign_arr = Zeroizing::new([0u8; 32]);
        sign_arr.copy_from_slice(&bytes[32..]);
        Self::from_seeds(*sign_arr, *enc_arr)
    }

    /// The public part of the identity. S8c: carries the ML-DSA-65 pub ⇒ `hash()`
    /// returns the binding address (dest_hash commits to the PQ key).
    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            verifying_key: self.sign_key.verifying_key(),
            encryption_pub: PublicKey::from(&self.enc_secret),
            mldsa_public: Some(Box::new(self.mldsa_public_bytes())),
        }
    }

    /// Truncated identity hash ([`ADDRESS_LEN`] bytes). S8c: binding (includes ML-DSA pub).
    pub fn hash(&self) -> [u8; ADDRESS_LEN] {
        self.public().hash()
    }

    /// S8c: hybrid bytes of one's own public identity (2016 B = 64 B core || 1952 B
    /// ML-DSA pub). Infallible — one's own identity is always bound. The canonical
    /// storage/comparison format of the member/owner identity in the group layer.
    pub fn public_hybrid_bytes(&self) -> Vec<u8> {
        self.public()
            .hybrid_bytes()
            .expect("own identity always carries the ML-DSA pub")
    }

    /// Sign an arbitrary message with the Ed25519 key.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.sign_key.sign(message).to_bytes()
    }

    /// Raw representation of the public part in the Reticulum format:
    /// X25519 pub (32) || Ed25519 pub (32) = 64 bytes.
    pub fn public_bytes(&self) -> [u8; 64] {
        self.public().to_bytes()
    }

    /// X25519 Diffie-Hellman: the shared secret with the peer by its X25519 public key.
    pub fn diffie_hellman(&self, peer_pub: &[u8; 32]) -> [u8; 32] {
        let peer = PublicKey::from(*peer_pub);
        self.enc_secret.diffie_hellman(&peer).to_bytes()
    }

    /// A-S4a: 32-byte seed of the Ed25519 key (for the MLS BasicCredential
    /// signer). Zeroizing — wiped on drop.
    pub fn sign_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.sign_key.to_bytes())
    }

    /// Common primitive: HKDF-expand 32 bytes from the Ed25519 sign-seed under the given
    /// `info` (domain separation). The single implementation — [`Self::mldsa_signing_key`]
    /// and [`Self::mlkem_derivation_seed`] differ only by domain.
    fn derive_seed32(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let sign_seed = self.sign_key_bytes();
        let mut seed = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, &sign_seed[..])
            .expand(info, &mut seed[..])
            .expect("HKDF expand 32B always succeeds");
        seed
    }

    /// WIRE-CRYPTO-2 S8: deterministic ML-DSA-65 signing key derived
    /// from the Ed25519 sign-seed via HKDF. The same seed is already sealed at rest and in
    /// the mnemonic ⇒ the PQ key is recreated without new key material (zero blast
    /// radius for identity-at-rest/recovery/FFI). The key is transient (lives for
    /// the operation); the ml-dsa `zeroize` feature gives zero-on-drop for the seed.
    fn mldsa_signing_key(&self) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
        let seed = self.derive_seed32(MLDSA_SEED_INFO);
        let xi = ml_dsa::Seed::try_from(&seed[..]).expect("seed must be exactly 32 bytes");
        ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&xi)
    }

    /// WIRE-CRYPTO-2 S8: the ML-DSA-65 public key (1952 bytes). Declared
    /// in the announce and authenticated by the classic Ed25519 signature of the announce.
    /// S8c: IS part of destination_hash (see [`PublicIdentity::hash`]) — the address
    /// commits to the PQ key; substituting ML-DSA changes the address (hard cutover).
    pub fn mldsa_public_bytes(&self) -> [u8; ML_DSA_65_PUB_LEN] {
        **self.mldsa_public.get_or_init(|| {
            let enc = self
                .mldsa_signing_key()
                .expanded_key()
                .verifying_key()
                .encode();
            let mut out = Box::new([0u8; ML_DSA_65_PUB_LEN]);
            out.copy_from_slice(&enc[..]);
            out
        })
    }

    /// WIRE-CRYPTO-2 S8: detached ML-DSA-65 signature (3309 bytes) over `message`
    /// (deterministic — no RNG, reproducible). Hybrid: alongside Ed25519.
    pub fn mldsa_sign(&self, message: &[u8]) -> [u8; ML_DSA_65_SIG_LEN] {
        let sig = self
            .mldsa_signing_key()
            .expanded_key()
            .sign_deterministic(message, &[])
            .expect("ML-DSA sign_deterministic with empty ctx does not fail");
        let enc = sig.encode();
        let mut out = [0u8; ML_DSA_65_SIG_LEN];
        out.copy_from_slice(&enc[..]);
        out
    }

    /// PQ-BODY-1 P3-B.2: 32-byte base seed for deriving the static offline
    /// ML-KEM-1024 pre-key (`min-ratchet::pqxdh::derive_static_mlkem_from_seed`).
    /// Derived from the same Ed25519 sign-seed via HKDF with domain separation
    /// [`MLKEM_SEED_INFO`] ⇒ the pre-key is recreated from the recovery mnemonic without
    /// new key material (mirrors the ML-DSA path). `min-identity` does NOT pull in
    /// `ml-kem` (otherwise a `min-ratchet`↔`min-identity` cycle) — keygen is done
    /// by the caller from min-ratchet. Zeroizing — wiped on drop.
    pub fn mlkem_derivation_seed(&self) -> Zeroizing<[u8; 32]> {
        self.derive_seed32(MLKEM_SEED_INFO)
    }
}

/// WIRE-CRYPTO-2 S8: verify a detached ML-DSA-65 signature over `message` for
/// the given public key. Fail-closed: an incorrect key or signature length or encoding
/// ⇒ `false`. The pubkey arrives TOFU from an announce (see
/// [`PrivateIdentity::mldsa_public_bytes`]).
pub fn mldsa_verify(
    public_bytes: &[u8; ML_DSA_65_PUB_LEN],
    message: &[u8],
    signature: &[u8; ML_DSA_65_SIG_LEN],
) -> bool {
    let Ok(enc_vk) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(&public_bytes[..])
    else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc_vk);
    let Ok(enc_sig) = ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(&signature[..]) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&enc_sig) else {
        return false;
    };
    vk.verify_with_context(message, &[], &sig)
}

/// The public identity — what can be shown to other participants of the network.
///
/// S8c dest_hash binding: `mldsa_public` carries the ML-DSA-65 pub (1952B) when
/// it is known (one's own identity or a peer from a verified announce). `hash()`
/// mixes it into the address ⇒ substituting the PQ key changes dest_hash. `None` —
/// an identity restored from the 64B core (link/group/MLS Ed25519 verify),
/// where the address is NOT computed; `hash()` of such an identity is the legacy core hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    verifying_key: VerifyingKey,
    encryption_pub: PublicKey,
    mldsa_public: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
}

impl PublicIdentity {
    /// Create from raw 64 bytes (X25519 pub || Ed25519 pub).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != CORE_PUBLIC_LEN {
            return Err(IdentityError::InvalidKeyLength {
                expected: CORE_PUBLIC_LEN,
                got: bytes.len(),
            });
        }
        let mut core = [0u8; CORE_PUBLIC_LEN];
        core.copy_from_slice(bytes);
        let (enc_arr, sig_arr) = split_core_public(&core);
        // `X25519-LOW-ORDER-UNCHECKED`: the single funnel through which
        // a foreign X25519 key enters the type. By cutting off a degenerate point here,
        // we get a type-level guarantee for `min_crypto::pair_envelope::seal`, whose signature
        // cannot refuse.
        if x25519_pub_is_degenerate(&enc_arr) {
            return Err(IdentityError::DegenerateX25519);
        }
        let encryption_pub = PublicKey::from(enc_arr);

        let verifying_key = VerifyingKey::from_bytes(&sig_arr)?;

        Ok(Self {
            verifying_key,
            encryption_pub,
            mldsa_public: None,
        })
    }

    /// S8c: build a bound identity from 64B core (X25519 pub || Ed25519 pub)
    /// and ML-DSA-65 pub (1952B). `hash()` of such an identity is the binding address.
    /// Use on address paths (verified announce, warm-up from persist).
    pub fn from_core_and_mldsa(
        core: &[u8; 64],
        mldsa_public: &[u8; ML_DSA_65_PUB_LEN],
    ) -> Result<Self, IdentityError> {
        let mut me = Self::from_bytes(&core[..])?;
        me.mldsa_public = Some(Box::new(*mldsa_public));
        Ok(me)
    }

    /// S8c: parse hybrid bytes (2016B = 64B core || 1952B ML-DSA pub).
    /// Symmetric to [`PublicIdentity::hybrid_bytes`]; used by the warm-up
    /// of the path table from `known_destinations.identity_pub`.
    pub fn from_hybrid_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != HYBRID_PUBLIC_LEN {
            return Err(IdentityError::InvalidKeyLength {
                expected: HYBRID_PUBLIC_LEN,
                got: bytes.len(),
            });
        }
        let mut core = [0u8; CORE_PUBLIC_LEN];
        core.copy_from_slice(&bytes[..CORE_PUBLIC_LEN]);
        let mut mldsa = [0u8; ML_DSA_65_PUB_LEN];
        mldsa.copy_from_slice(&bytes[CORE_PUBLIC_LEN..]);
        Self::from_core_and_mldsa(&core, &mldsa)
    }

    /// ANNOUNCE-A2: parse the **persist representation** — what lies in
    /// `known_destinations.identity_pub`. Exactly two lengths are allowed:
    ///
    /// - [`HYBRID_PUBLIC_LEN`] (2016) — the PQ key is received, identity bound,
    ///   `hash()` gives the address;
    /// - [`CORE_PUBLIC_LEN`] (64) — **the PQ key is not yet received**. Such an identity
    ///   is fine for the whole classic path (X25519 encryption, Ed25519 verify),
    ///   but its `hash()` is NOT an address (see the struct doc), and `mldsa_public()` gives
    ///   `None`, and this is the only sign that "the bundle has not been fetched yet".
    ///
    /// Needed because after a slim announce (A5) the peer is first known only by its core keys,
    /// and its path must survive a restart before the PQ bundle is requested.
    /// The inverse operation is [`PublicIdentity::stored_bytes`].
    pub fn from_stored_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        match bytes.len() {
            HYBRID_PUBLIC_LEN => Self::from_hybrid_bytes(bytes),
            CORE_PUBLIC_LEN => Self::from_bytes(bytes),
            got => Err(IdentityError::InvalidStoredLength { got }),
        }
    }

    /// 64 bytes: X25519 pub (32) || Ed25519 pub (32).
    pub fn to_bytes(&self) -> [u8; 64] {
        join_core_public(
            self.encryption_pub.as_bytes(),
            self.verifying_key.as_bytes(),
        )
    }

    /// S8c: 2016 bytes = `to_bytes()` (64) || ML-DSA-65 pub (1952). For persisting a
    /// bound identity in `known_destinations`. `None` for an unbound identity
    /// (without ML-DSA pub) — there is no point in storing it as an addressable peer.
    pub fn hybrid_bytes(&self) -> Option<Vec<u8>> {
        let m = self.mldsa_public.as_ref()?;
        let mut out = Vec::with_capacity(HYBRID_PUBLIC_LEN);
        out.extend_from_slice(&self.to_bytes());
        out.extend_from_slice(&m[..]);
        Some(out)
    }

    /// ANNOUNCE-A2: the persist representation — [`HYBRID_PUBLIC_LEN`] bytes for a
    /// bound identity, [`CORE_PUBLIC_LEN`] for core-only. Unlike
    /// [`PublicIdentity::hybrid_bytes`] it cannot return `None`: a core-only peer is
    /// now stored deliberately (the path to it is needed before the PQ bundle).
    /// The inverse operation is [`PublicIdentity::from_stored_bytes`].
    pub fn stored_bytes(&self) -> Vec<u8> {
        self.hybrid_bytes()
            .unwrap_or_else(|| self.to_bytes().to_vec())
    }

    /// ANNOUNCE-A2: whether this peer's PQ key has been received. `false` ⇒ the address of
    /// this identity is **not computed**, and there is nothing to check the Link-proof PQ
    /// signature with — a PQ-bundle request is needed (A3/A4).
    pub fn is_pq_bound(&self) -> bool {
        self.mldsa_public.is_some()
    }

    /// S8c: the peer's ML-DSA-65 pub, if the identity is bound (from announce/
    /// persist). Needed to verify the Link-proof PQ signature against the key
    /// committed by dest_hash. `None` for an unbound (64B-core) identity.
    pub fn mldsa_public(&self) -> Option<&[u8; ML_DSA_65_PUB_LEN]> {
        self.mldsa_public.as_deref()
    }

    /// Raw 32 bytes of the X25519 public key.
    pub fn encryption_pub_bytes(&self) -> [u8; 32] {
        *self.encryption_pub.as_bytes()
    }

    /// A-S4a: raw 32 bytes of the Ed25519 public key. They match the second
    /// 32B of `public_bytes()`; exported separately for identity binding
    /// MLS BasicCredential (`min-ratchet::Identity::from_min_identity`).
    pub fn sign_pub_bytes(&self) -> [u8; 32] {
        *self.verifying_key.as_bytes()
    }

    /// Identity hash. Bound (S8c): `SHA-256(X25519_pub || Ed25519_pub ||
    /// ML-DSA-65_pub)[:ADDRESS_LEN]` ⇒ the address commits to the PQ key. Unbound
    /// (no ML-DSA pub): `SHA-256(X25519_pub || Ed25519_pub)[:ADDRESS_LEN]` —
    /// **this is NOT an address**, but a hash of the core keys of the same width, and it
    /// will not stop the compiler from being substituted for the address. Check
    /// [`PublicIdentity::is_pq_bound`] before treating the result as an
    /// address (ANNOUNCE-A2: core-only entries are now normal).
    pub fn hash(&self) -> [u8; ADDRESS_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(self.encryption_pub.as_bytes());
        hasher.update(self.verifying_key.as_bytes());
        if let Some(m) = &self.mldsa_public {
            hasher.update(&m[..]);
        }
        let digest = hasher.finalize();
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(&digest[..ADDRESS_LEN]);
        out
    }

    /// Identity hash in hex (48 characters) — for display and for the destination display name.
    pub fn hex_hash(&self) -> String {
        hex::encode(self.hash())
    }

    /// Verify an Ed25519 signature with the identity's key.
    pub fn verify(&self, message: &[u8], signature_bytes: &[u8; 64]) -> bool {
        let Ok(sig) = Signature::from_slice(signature_bytes) else {
            return false;
        };
        self.verifying_key.verify_strict(message, &sig).is_ok()
    }
}

/// Destination type. SINGLE and GROUP (broadcast) are supported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationType {
    /// One identity's inbox: the payload is encrypted to its X25519 key.
    Single,
    /// GROUP — the broadcast address of channels/groups. The address is computed IDENTICALLY
    /// to SINGLE; the only difference is the symmetric PSK encryption of the payload
    /// (`min-crypto::GroupSecret`), not X25519. See `group_input`.
    Group,
    // Plain, Link — implemented in the following steps.
}

/// Destination — an addressable endpoint in the Reticulum network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    destination_type: DestinationType,
    /// Hash of the identity itself ([`ADDRESS_LEN`] bytes).
    pub identity_hash: [u8; ADDRESS_LEN],
    /// Destination hash ([`ADDRESS_LEN`] bytes): the address that packets are sent to.
    pub hash: [u8; ADDRESS_LEN],
    /// Name hash (10 bytes, without identity hex), carried in the announce payload.
    pub name_hash: [u8; NAME_HASH_LEN],
    /// Full display name: `app_name.identity_hex.aspect1.aspect2`.
    pub display_name: String,
}

impl Destination {
    /// SINGLE destination — addressed unambiguously to a specific identity.
    ///
    /// Returns an error if `app_name` or any aspect contains a dot —
    /// the reference `python-rns` forbids it too, and a silent difference breaks wire compat.
    ///
    /// Arguments:
    /// - `identity` — the public part of the destination's owner.
    /// - `app_name` — application name (for example, `"min"` or `"lxmf"`).
    /// - `aspects` — hierarchy refinements (`["delivery"]`, `["v1", "chat"]`, etc.). May be empty.
    pub fn single_input(
        identity: &PublicIdentity,
        app_name: &str,
        aspects: &[&str],
    ) -> Result<Self, DestinationError> {
        if app_name.contains('.') {
            return Err(DestinationError::DotInAppName(app_name.to_string()));
        }
        for aspect in aspects {
            if aspect.contains('.') {
                return Err(DestinationError::DotInAspect((*aspect).to_string()));
            }
        }

        let identity_hash = identity.hash();
        let hashing_name = build_hashing_name(app_name, aspects);
        let display_name = build_display_name(app_name, &identity.hex_hash(), aspects);
        let name_hash = compute_name_hash(&hashing_name);
        let hash = compute_destination_hash_from_name_hash(&name_hash, &identity_hash);

        Ok(Self {
            destination_type: DestinationType::Single,
            identity_hash,
            hash,
            name_hash,
            display_name,
        })
    }

    /// GROUP destination — the broadcast address of a channel or group.
    ///
    /// The address is computed **exactly like SINGLE**: in the `python-rns`
    /// reference a GROUP IN destination is addressed by an ordinary identity
    /// (`Destination.hash`), and the symmetric secret plays no part in it. The
    /// secret lives apart (`min-crypto::GroupSecret`) and only keys the payload
    /// AEAD.
    ///
    /// It therefore reuses `single_input` with no hashing of its own; only the
    /// destination type changes.
    pub fn group_input(
        identity: &PublicIdentity,
        app_name: &str,
        aspects: &[&str],
    ) -> Result<Self, DestinationError> {
        let mut dest = Self::single_input(identity, app_name, aspects)?;
        dest.destination_type = DestinationType::Group;
        Ok(dest)
    }

    /// Single or group.
    pub fn destination_type(&self) -> DestinationType {
        self.destination_type
    }

    /// The address as lowercase hex.
    pub fn hex_hash(&self) -> String {
        hex::encode(self.hash)
    }
}

/// The name for hashing a destination — without identity hex.
/// Example: app="min", aspects=["delivery", "v1"]  =>  "min.delivery.v1".
/// Teaching point: empty/whitespace aspects are currently simply concatenated; we do NOT panic
/// and do NOT filter — because this is a decision the app's author must make, and changing
/// the behaviour later is easier than rolling back silent filtering from the release wire format.
fn build_hashing_name(app_name: &str, aspects: &[&str]) -> String {
    if aspects.is_empty() {
        app_name.to_string()
    } else {
        let mut s = String::with_capacity(
            app_name.len() + 1 + aspects.iter().map(|a| a.len() + 1).sum::<usize>(),
        );
        s.push_str(app_name);
        for aspect in aspects {
            s.push('.');
            s.push_str(aspect);
        }
        s
    }
}

/// Display name — for UI and logs. Includes the hex hash of the identity.
/// Example: "min.5b1a…f0.delivery".
fn build_display_name(app_name: &str, identity_hex: &str, aspects: &[&str]) -> String {
    let mut s = String::new();
    s.push_str(app_name);
    s.push('.');
    s.push_str(identity_hex);
    for aspect in aspects {
        s.push('.');
        s.push_str(aspect);
    }
    s
}

/// `Identity.full_hash` — full SHA-256 of arbitrary bytes (32 bytes).
///
/// Reference: `python-rns/RNS/Identity.py::full_hash` →
/// `RNS.Cryptography.sha256(data)`. The primitive is needed by the Resource layer
/// (`resource hash`, `expected_proof`, `get_map_hash`) over
/// an arbitrary stream, not only identity keys.
pub fn full_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// `full_hash(a ‖ b)` without an intermediate buffer — SHA-256 accepts
/// the concatenation as a stream.
///
/// The Resource layer computes all its hashes over `payload ‖ random_hash` or
/// `payload ‖ resource_hash`, and its three functions repeated
/// "Vec::with_capacity → extend → extend → full_hash", allocating a full
/// copy of the payload (up to 1 MiB) on every call.
pub fn full_hash_concat(a: &[u8], b: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}

/// `Identity.truncated_hash` — truncated SHA-256 (`full_hash[:16]`).
///
/// Reference: `python-rns/RNS/Identity.py::truncated_hash` →
/// `full_hash(data)[:TRUNCATED_HASHLENGTH//8]` (128/8 = 16).
pub fn truncated_hash(data: &[u8]) -> [u8; TRUNCATED_HASH_LEN] {
    let mut out = [0u8; TRUNCATED_HASH_LEN];
    out.copy_from_slice(&full_hash(data)[..TRUNCATED_HASH_LEN]);
    out
}

/// name_hash = `SHA-256(hashing_name)[:10]`. Used in both the destination hash and the announce.
fn compute_name_hash(hashing_name: &str) -> [u8; NAME_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(hashing_name.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; NAME_HASH_LEN];
    out.copy_from_slice(&digest[..NAME_HASH_LEN]);
    out
}

/// Destination hash = `SHA-256( name_hash || identity_hash )[:ADDRESS_LEN]`.
///
/// **The single source of this derivation.** Everyone who verifies the address
/// recomputes it: `verify()` of an announce and the PQ-bundle check
/// (`min-ratchet::pq_bundle`). Each consumer keeping its own copy is
/// a direct route to them silently diverging (lesson A1: one value
/// had been declared in four places).
pub fn compute_destination_hash_from_name_hash(
    name_hash: &[u8; NAME_HASH_LEN],
    identity_hash: &[u8; ADDRESS_LEN],
) -> [u8; ADDRESS_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(name_hash);
    hasher.update(identity_hash);
    let digest = hasher.finalize();

    let mut out = [0u8; ADDRESS_LEN];
    out.copy_from_slice(&digest[..ADDRESS_LEN]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip_bytes() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        // 64B core roundtrip → unbound identity: the same core keys, but WITHOUT
        // ML-DSA pub ⇒ != bound pub_id and core-hash != binding-hash.
        let unbound = PublicIdentity::from_bytes(&pub_id.to_bytes()).expect("parse core");
        assert_eq!(unbound.to_bytes(), pub_id.to_bytes());
        assert!(unbound.mldsa_public().is_none());
        assert_ne!(unbound, pub_id);
        assert_ne!(unbound.hash(), pub_id.hash(), "core-hash != binding-hash");
    }

    #[test]
    fn core_public_split_and_join_follow_the_identity_layout() {
        let pub_id = PrivateIdentity::generate().public();
        let core = pub_id.to_bytes();
        let (x25519, ed25519) = split_core_public(&core);
        assert_eq!(x25519, pub_id.encryption_pub_bytes());
        assert_eq!(ed25519, pub_id.sign_pub_bytes());
        assert_eq!(join_core_public(&x25519, &ed25519), core);
    }

    /// S8c: hybrid bytes (2016B) restore the bound identity byte for byte,
    /// the binding hash matches; the address commits to the ML-DSA pub.
    #[test]
    fn identity_hybrid_roundtrip_binds_mldsa() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let hybrid = pub_id.hybrid_bytes().expect("bound → Some");
        assert_eq!(hybrid.len(), 64 + ML_DSA_65_PUB_LEN);
        let parsed = PublicIdentity::from_hybrid_bytes(&hybrid).expect("parse hybrid");
        assert_eq!(parsed, pub_id);
        assert_eq!(parsed.hash(), pub_id.hash());
        assert_eq!(
            parsed.mldsa_public().expect("bound"),
            &priv_id.mldsa_public_bytes()
        );
        // the binding hash really depends on the ML-DSA pub: by substituting the ML-DSA
        // of another identity (the same core), we get a different address.
        let other_mldsa = PrivateIdentity::generate().mldsa_public_bytes();
        let core = pub_id.to_bytes();
        let spoofed =
            PublicIdentity::from_core_and_mldsa(&core, &other_mldsa).expect("spoof bound");
        assert_ne!(
            spoofed.hash(),
            pub_id.hash(),
            "substituting ML-DSA changes the address"
        );
    }

    /// ANNOUNCE-A2: the persist representation is read by both widths, and
    /// core-only honestly reports that there is no PQ key.
    #[test]
    fn stored_bytes_roundtrip_core_only_and_hybrid() {
        let priv_id = PrivateIdentity::generate();
        let bound = priv_id.public();
        let core_only = PublicIdentity::from_bytes(&bound.to_bytes()).expect("parse core");

        let bound_blob = bound.stored_bytes();
        assert_eq!(bound_blob.len(), HYBRID_PUBLIC_LEN);
        let parsed = PublicIdentity::from_stored_bytes(&bound_blob).expect("hybrid");
        assert_eq!(parsed, bound);
        assert!(parsed.is_pq_bound());

        let core_blob = core_only.stored_bytes();
        assert_eq!(core_blob.len(), CORE_PUBLIC_LEN);
        let parsed = PublicIdentity::from_stored_bytes(&core_blob).expect("core-only");
        assert_eq!(parsed, core_only);
        assert!(!parsed.is_pq_bound());
        // The core keys are the same — encryption and signature verify are possible already now.
        assert_eq!(parsed.to_bytes(), bound.to_bytes());
        // …but it has no address: hash() of core-only matches the core hash,
        // not the address of a bound identity.
        assert_ne!(parsed.hash(), bound.hash());
    }

    /// Any other length of a persist blob is an error, not "almost core".
    #[test]
    fn from_stored_bytes_rejects_other_lengths() {
        for len in [
            0usize,
            32,
            63,
            65,
            HYBRID_PUBLIC_LEN - 1,
            HYBRID_PUBLIC_LEN + 1,
        ] {
            let err = PublicIdentity::from_stored_bytes(&vec![0u8; len]).unwrap_err();
            assert!(
                matches!(err, IdentityError::InvalidStoredLength { got } if got == len),
                "len={len} → {err}"
            );
        }
    }

    #[test]
    fn identity_hash_is_address_wide_and_stable() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let h1 = pub_id.hash();
        let h2 = pub_id.hash();
        assert_eq!(h1.len(), ADDRESS_LEN);
        assert_eq!(h1, h2);
    }

    /// The widths are fixed by values: address — 24, RNS-truncated hash — 16.
    /// Their INEQUALITY itself is checked at compile time
    /// ([`_ASSERT_ADDRESS_WIDER_THAN_TRUNCATED_HASH`]) — it is exactly this that
    /// makes the compiler find the address sites, and if the constants
    /// become equal, the build fails, not a test.
    #[test]
    fn address_and_truncated_hash_widths_are_pinned() {
        assert_eq!(ADDRESS_LEN, 24);
        assert_eq!(TRUNCATED_HASH_LEN, 16);
        assert_eq!(truncated_hash(b"x").len(), TRUNCATED_HASH_LEN);
    }

    #[test]
    fn identity_signs_and_verifies() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let msg = b"hello reticulum";
        let sig = priv_id.sign(msg);
        assert!(pub_id.verify(msg, &sig));
        // tamper: should fail
        let mut bad = sig;
        bad[0] ^= 0x01;
        assert!(!pub_id.verify(msg, &bad));
    }

    #[test]
    fn destination_hash_is_deterministic() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        let d2 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        assert_eq!(d1.hash, d2.hash);
        assert_eq!(d1.identity_hash, pub_id.hash());
    }

    #[test]
    fn group_destination_address_equals_single() {
        // Anchor of the feasibility-doc correction (S-CH1, confirmed by golden vs
        // python-rns): the GROUP address is IDENTICAL to SINGLE; the PSK is orthogonal.
        // If this assert fails, someone reintroduced the wrong
        // identity_hash=SHA256(psk) logic. The type is Group in that case.
        let pub_id = PrivateIdentity::generate().public();
        let single = Destination::single_input(&pub_id, "min", &["channel"]).unwrap();
        let group = Destination::group_input(&pub_id, "min", &["channel"]).unwrap();
        assert_eq!(group.hash, single.hash, "GROUP address must == SINGLE");
        assert_eq!(group.identity_hash, single.identity_hash);
        assert_eq!(group.name_hash, single.name_hash);
        assert_eq!(group.destination_type(), DestinationType::Group);
        assert_eq!(single.destination_type(), DestinationType::Single);
    }

    #[test]
    fn group_input_inherits_dot_validation() {
        let pub_id = PrivateIdentity::generate().public();
        assert!(matches!(
            Destination::group_input(&pub_id, "min.evil", &["c"]).unwrap_err(),
            DestinationError::DotInAppName(_)
        ));
        assert!(matches!(
            Destination::group_input(&pub_id, "min", &["a.b"]).unwrap_err(),
            DestinationError::DotInAspect(_)
        ));
    }

    #[test]
    fn destination_hashing_name_excludes_identity_hex() {
        // Teaching point: the name for hashing must NOT contain the identity hex —
        // it goes into the hash as a separate binary argument. This test guards
        // against a regression where someone mixes hex into hashing_name.
        let name_no_aspects = build_hashing_name("min", &[]);
        assert_eq!(name_no_aspects, "min");
        let name_with = build_hashing_name("min", &["delivery", "v1"]);
        assert_eq!(name_with, "min.delivery.v1");
    }

    #[test]
    fn destination_display_name_contains_identity_hex() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let dest = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        assert!(dest.display_name.starts_with("min."));
        assert!(dest.display_name.ends_with(".chat"));
        assert!(dest.display_name.contains(&pub_id.hex_hash()));
    }

    #[test]
    fn different_app_names_produce_different_destinations() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        let d2 = Destination::single_input(&pub_id, "lxmf", &["chat"]).unwrap();
        assert_ne!(d1.hash, d2.hash);
    }

    #[test]
    fn different_aspects_produce_different_destinations() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let d1 = Destination::single_input(&pub_id, "min", &["chat"]).unwrap();
        let d2 = Destination::single_input(&pub_id, "min", &["delivery"]).unwrap();
        assert_ne!(d1.hash, d2.hash);
    }

    #[test]
    fn app_name_with_dot_is_rejected() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let err = Destination::single_input(&pub_id, "min.evil", &["chat"]).unwrap_err();
        assert!(matches!(err, DestinationError::DotInAppName(_)));
    }

    #[test]
    fn aspect_with_dot_is_rejected() {
        let priv_id = PrivateIdentity::generate();
        let pub_id = priv_id.public();
        let err = Destination::single_input(&pub_id, "min", &["chat.v1"]).unwrap_err();
        assert!(matches!(err, DestinationError::DotInAspect(_)));
    }

    /// S8: the ML-DSA-65 key is deterministic from the sign-seed (one seed ⇒ one
    /// pubkey), sign/verify round-trip passes, lengths are wire-exact.
    #[test]
    fn mldsa_deterministic_and_roundtrip() {
        let id = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let id_same = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let pk = id.mldsa_public_bytes();
        assert_eq!(pk.len(), ML_DSA_65_PUB_LEN);
        assert_eq!(
            pk,
            id_same.mldsa_public_bytes(),
            "same seed ⇒ same ML-DSA pubkey"
        );
        let msg = b"announce signed bytes";
        let sig = id.mldsa_sign(msg);
        assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
        assert!(mldsa_verify(&pk, msg, &sig), "round-trip verify");
    }

    /// S8: fail-closed — tampering with a message/signature and a foreign key are rejected.
    #[test]
    fn mldsa_tamper_and_wrong_key_rejected() {
        let id = PrivateIdentity::from_seeds([1u8; 32], [2u8; 32]);
        let other = PrivateIdentity::from_seeds([3u8; 32], [4u8; 32]);
        let msg = b"hello pq world";
        let pk = id.mldsa_public_bytes();
        let mut sig = id.mldsa_sign(msg);
        assert!(mldsa_verify(&pk, msg, &sig));
        assert!(!mldsa_verify(&pk, b"hello pq w0rld", &sig), "tamper msg");
        assert!(
            !mldsa_verify(&other.mldsa_public_bytes(), msg, &sig),
            "foreign key"
        );
        sig[10] ^= 0xFF;
        assert!(!mldsa_verify(&pk, msg, &sig), "tamper sig");
    }

    /// P3-B.2: the ML-KEM base seed is deterministic from the identity (the same identity ⇒
    /// the same seed), differs between identities, and is domain-separated from the ML-DSA
    /// seed of the same identity.
    #[test]
    fn mlkem_derivation_seed_deterministic_and_domain_separated() {
        let id = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let id_same = PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
        let other = PrivateIdentity::from_seeds([1u8; 32], [2u8; 32]);
        let seed = id.mlkem_derivation_seed();
        assert_eq!(seed.len(), 32);
        assert_eq!(
            *seed,
            *id_same.mlkem_derivation_seed(),
            "same identity ⇒ same ML-KEM seed"
        );
        assert_ne!(
            *seed,
            *other.mlkem_derivation_seed(),
            "different identities ⇒ different seeds"
        );
        // Domain separation: ML-KEM seed ≠ HKDF(sign_seed, MLDSA_SEED_INFO).
        let mut mldsa_seed = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, &id.sign_key_bytes()[..])
            .expand(MLDSA_SEED_INFO, &mut mldsa_seed[..])
            .unwrap();
        assert_ne!(*seed, *mldsa_seed, "ML-KEM domain ≠ ML-DSA domain");
    }

    // ── `X25519-LOW-ORDER-UNCHECKED` ────────────────────────────────────────

    /// Canonical small-order Curve25519 points (orders 1, 2, 4 and 8) —
    /// the same set as libsodium's blacklist. Here they are the INPUT of the test, not the
    /// implementation: the code checks the DH output, so the list need not be
    /// complete for the check to work.
    const LOW_ORDER_POINTS: [[u8; 32]; 4] = [
        // order 1 — the neutral element
        [0u8; 32],
        // order 2
        {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        },
        // order 8
        hex_point(b"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        // order 8 (second)
        hex_point(b"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    ];

    /// const-hex: the point literal is read by eye against the published
    /// value, not assembled from decimal bytes.
    const fn hex_point(hex: &[u8; 64]) -> [u8; 32] {
        const fn nib(c: u8) -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => panic!("not hex"),
            }
        }
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            out[i] = (nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]);
            i += 1;
        }
        out
    }

    #[test]
    fn low_order_points_collapse_the_shared_secret_to_zero() {
        // The mechanism the check is for: with such a point ANY secret
        // gives the same zero "shared secret".
        let a = PrivateIdentity::generate();
        let b = PrivateIdentity::generate();
        let mut checked = 0usize;
        for point in LOW_ORDER_POINTS {
            assert_eq!(
                a.diffie_hellman(&point),
                [0u8; 32],
                "small-order point must yield a zero secret"
            );
            assert_eq!(a.diffie_hellman(&point), b.diffie_hellman(&point));
            assert!(x25519_pub_is_degenerate(&point));
            checked += 1;
        }
        assert_eq!(checked, LOW_ORDER_POINTS.len(), "points examined");
    }

    #[test]
    fn honest_key_is_contributory_and_not_degenerate() {
        // Control arm: without it "everything is degenerate" is indistinguishable from "the check
        // works".
        let a = PrivateIdentity::generate();
        let b = PrivateIdentity::generate();
        let b_pub = b.public().encryption_pub_bytes();
        assert!(!x25519_pub_is_degenerate(&b_pub));
        let shared = a.diffie_hellman(&b_pub);
        assert!(x25519_shared_is_contributory(&shared));
        assert_ne!(shared, [0u8; 32]);
    }

    #[test]
    fn from_bytes_rejects_a_degenerate_x25519_half() {
        // Type funnel: a degenerate recipient does not reach `min_crypto::pair_envelope::seal`,
        // because a `PublicIdentity` with it cannot be built.
        let good = PrivateIdentity::generate().public();
        let mut rejected = 0usize;
        for point in LOW_ORDER_POINTS {
            let mut raw = good.to_bytes();
            raw[..32].copy_from_slice(&point);
            match PublicIdentity::from_bytes(&raw) {
                Err(IdentityError::DegenerateX25519) => rejected += 1,
                other => panic!("expected DegenerateX25519, got {other:?}"),
            }
        }
        assert_eq!(rejected, LOW_ORDER_POINTS.len(), "points rejected");
        // Control: honest bytes of the same shape are accepted.
        assert!(PublicIdentity::from_bytes(&good.to_bytes()).is_ok());
    }

    #[test]
    fn hybrid_and_stored_parsers_inherit_the_same_gate() {
        // `from_hybrid_bytes` / `from_stored_bytes` go through `from_bytes`,
        // and the check must be one for all three entry points.
        let good = PrivateIdentity::generate().public();
        let hybrid = good.hybrid_bytes().expect("own identity — hybrid");
        let mut bad = hybrid.clone();
        bad[..32].copy_from_slice(&LOW_ORDER_POINTS[2]);
        assert!(matches!(
            PublicIdentity::from_hybrid_bytes(&bad),
            Err(IdentityError::DegenerateX25519)
        ));
        assert!(matches!(
            PublicIdentity::from_stored_bytes(&bad),
            Err(IdentityError::DegenerateX25519)
        ));
        assert!(PublicIdentity::from_hybrid_bytes(&hybrid).is_ok());
        assert!(PublicIdentity::from_stored_bytes(&hybrid).is_ok());
    }
}
