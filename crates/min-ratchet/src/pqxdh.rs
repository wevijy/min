// SPDX-License-Identifier: Apache-2.0
//! A-S2: PQXDH hybrid handshake (X25519 + ML-KEM-1024).
//!
//! Produces the shared 32-byte secret that is injected into MLS as an ExternalPsk
//! (see `Identity::register_external_psk`). This is a hybrid PQ-resistant key
//! agreement: an attacker must break BOTH X25519 (classical) AND ML-KEM-1024
//! (post-quantum, Cat-5 ≈AES-256) at the same time to recover the resulting secret.
//!
//! **Why ml-kem here but not in IDEXPORT #3.** Backup envelope #3 since
//! 2026-08-12 is also an AND-gate (password AND mnemonic), but there both halves are
//! symmetric and already PQ-resistant, while an ML-KEM key would be derived from the same
//! mnemonic — zero gain, PQ theatre. (In the former OR-gate the argument was different:
//! the weak link was the passphrase arm, which the attacker went through. The conclusion
//! survived the change of construction, the justification did not.) Here ikm is the
//! `X25519_ss ‖ MLKEM_ss` concatenation under one HKDF (S6-A3/R3: the public `context` moved to
//! HKDF-**info**, NIST SP800-56C): compromise of any single KEM/DH secret
//! does NOT by itself reveal hybrid_secret (the other half remains in ikm and
//! passes through HKDF-Extract). This is the standard Signal/IETF construction
//! (see the PQXDH whitepaper).
//!
//! Wire transport mechanism for bundle/response (a separate pre-MLS exchange or
//! a KeyPackage extension) — a design choice; the A-S2 scaffold implements the pure
//! crypto side without wire codecs. Binding to the LXMF/Link arm = A-S3/A-S4.

use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::kem::Key;
use ml_kem::ml_kem_1024 as mlk;
use ml_kem::{
    Ciphertext, Decapsulate, Encapsulate, FromSeed, Kem, KeyExport, MlKem1024, Seed, TryKeyInit,
};
use rand::rngs::SysRng;
use rand_core::{TryRng, UnwrapErr};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

use crate::RatchetError;

/// Length of the final hybrid secret (in bytes). 32B = enough for ChaCha20-
/// Poly1305 / AES-256, matches the MLS PSK secret.
pub const PQXDH_HYBRID_SECRET_LEN: usize = 32;

/// HKDF `info` domain separator for PQXDH (`min-pqxdh-v1`).
pub const PQXDH_INFO: &[u8] = b"min-pqxdh-v1";

/// Length of the public bytes of an ML-KEM-1024 encapsulation key.
pub const MLKEM1024_EK_LEN: usize = 1568;
/// Length of an ML-KEM-1024 ciphertext.
pub const MLKEM1024_CT_LEN: usize = 1568;

/// A-S4b: wire version of the codec. `0x01` = ML-KEM-768 (legacy, pre-cutover);
/// `0x02` = ML-KEM-1024 (WIRE-CRYPTO-2 max-security). An unknown version = reject.
pub const PQXDH_WIRE_VERSION: u8 = 0x02;
/// Length of the serialized `InitiatorBundle`: 1B version + 32B X25519 + 1568B MLKEM EK.
pub const PQXDH_BUNDLE_WIRE_LEN: usize = 1 + 32 + MLKEM1024_EK_LEN;
/// Length of the serialized `ResponderResponse`: 1B version + 32B X25519 + 1568B MLKEM CT.
pub const PQXDH_RESPONSE_WIRE_LEN: usize = 1 + 32 + MLKEM1024_CT_LEN;

type MlkemDk = mlk::DecapsulationKey;
type MlkemEk = mlk::EncapsulationKey;
type MlkemCt = Ciphertext<MlKem1024>;

/// Ephemeral state of the PQXDH initiator. Destroyed after `complete`.
///
/// Zeroize approach: both fields implement `ZeroizeOnDrop` (x25519-dalek 3
/// `StaticSecret`, ml-kem `DecapsulationKey`), so each wipes itself when the
/// struct is dropped and no manual `Drop` is needed.
pub struct InitiatorEphemeral {
    x25519_priv: X25519Secret,
    mlkem_dk: MlkemDk,
}

/// Public bundle of the initiator, passed to the responder.
pub struct InitiatorBundle {
    /// The initiator's ephemeral X25519 public key.
    pub x25519_pub: [u8; 32],
    /// The initiator's ephemeral ML-KEM-1024 encapsulation key.
    pub mlkem_ek: [u8; MLKEM1024_EK_LEN],
}

impl InitiatorBundle {
    /// A-S4b: serialization into the fixed wire format
    /// `[version(1) | x25519_pub(32) | mlkem_ek(1568)]`. The size is always
    /// `PQXDH_BUNDLE_WIRE_LEN`, no length fields.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQXDH_BUNDLE_WIRE_LEN);
        out.push(PQXDH_WIRE_VERSION);
        out.extend_from_slice(&self.x25519_pub);
        out.extend_from_slice(&self.mlkem_ek);
        out
    }

    /// A-S4b: deserialization. Rejects an unknown version and any length
    /// not equal to `PQXDH_BUNDLE_WIRE_LEN`.
    pub fn from_wire_bytes(buf: &[u8]) -> Result<Self, RatchetError> {
        if buf.len() != PQXDH_BUNDLE_WIRE_LEN {
            return Err(RatchetError::Codec(format!(
                "InitiatorBundle: length {} ≠ {}",
                buf.len(),
                PQXDH_BUNDLE_WIRE_LEN
            )));
        }
        if buf[0] != PQXDH_WIRE_VERSION {
            return Err(RatchetError::Codec(format!(
                "InitiatorBundle: unknown wire version 0x{:02X}",
                buf[0]
            )));
        }
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[1..33]);
        let mut mlkem_ek = [0u8; MLKEM1024_EK_LEN];
        mlkem_ek.copy_from_slice(&buf[33..33 + MLKEM1024_EK_LEN]);
        Ok(Self {
            x25519_pub,
            mlkem_ek,
        })
    }
}

/// The responder's response, passed back to the initiator.
pub struct ResponderResponse {
    /// The responder's ephemeral X25519 public key.
    pub x25519_pub: [u8; 32],
    /// ML-KEM-1024 ciphertext encapsulated to the initiator's `mlkem_ek`.
    pub mlkem_ct: [u8; MLKEM1024_CT_LEN],
}

impl ResponderResponse {
    /// A-S4b: serialization into the fixed wire format
    /// `[version(1) | x25519_pub(32) | mlkem_ct(1568)]`.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQXDH_RESPONSE_WIRE_LEN);
        out.push(PQXDH_WIRE_VERSION);
        out.extend_from_slice(&self.x25519_pub);
        out.extend_from_slice(&self.mlkem_ct);
        out
    }

    /// A-S4b: deserialization. Rejects an unknown version and an unsuitable length.
    pub fn from_wire_bytes(buf: &[u8]) -> Result<Self, RatchetError> {
        if buf.len() != PQXDH_RESPONSE_WIRE_LEN {
            return Err(RatchetError::Codec(format!(
                "ResponderResponse: length {} ≠ {}",
                buf.len(),
                PQXDH_RESPONSE_WIRE_LEN
            )));
        }
        if buf[0] != PQXDH_WIRE_VERSION {
            return Err(RatchetError::Codec(format!(
                "ResponderResponse: unknown wire version 0x{:02X}",
                buf[0]
            )));
        }
        let mut x25519_pub = [0u8; 32];
        x25519_pub.copy_from_slice(&buf[1..33]);
        let mut mlkem_ct = [0u8; MLKEM1024_CT_LEN];
        mlkem_ct.copy_from_slice(&buf[33..33 + MLKEM1024_CT_LEN]);
        Ok(Self {
            x25519_pub,
            mlkem_ct,
        })
    }
}

/// Step 1 (initiator): generates the ephemeral X25519/ML-KEM pairs and public
/// material to send to the responder.
pub fn initiator_start() -> (InitiatorEphemeral, InitiatorBundle) {
    let mut rng = UnwrapErr(SysRng);
    let (dk, ek) = MlKem1024::generate_keypair_from_rng(&mut rng);
    let mut x_seed = [0u8; 32];
    rng.try_fill_bytes(&mut x_seed)
        .expect("OsRng does not fail");
    // SEC-zeroize: X25519Secret::from copies a Copy array; zero the local seed.
    let x_priv = X25519Secret::from(x_seed);
    x_seed.zeroize();
    let x_pub = X25519Pub::from(&x_priv).to_bytes();
    let ek_bytes = ek.to_bytes();
    let mut ek_arr = [0u8; MLKEM1024_EK_LEN];
    ek_arr.copy_from_slice(ek_bytes.as_slice());
    (
        InitiatorEphemeral {
            x25519_priv: x_priv,
            mlkem_dk: dk,
        },
        InitiatorBundle {
            x25519_pub: x_pub,
            mlkem_ek: ek_arr,
        },
    )
}

/// Step 2 (responder): parses the initiator's bundle, performs the X25519 DH and
/// ML-KEM encapsulation, returns the hybrid secret and the material to send to
/// the initiator. `context` is mixed into the ikm as a domain separator for a specific
/// session (group_id, transcript hash, etc.) — both sides must pass an
/// identical context.
pub fn responder_complete(
    bundle: &InitiatorBundle,
    context: &[u8],
) -> Result<(Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>, ResponderResponse), RatchetError> {
    let ek_arr = <Key<MlkemEk>>::try_from(&bundle.mlkem_ek[..])
        .map_err(|_| RatchetError::Library("ml-kem ek length is not 1568".into()))?;
    let ek = <MlkemEk as TryKeyInit>::new(&ek_arr)
        .map_err(|e| RatchetError::Library(format!("ml-kem ek decode: {e:?}")))?;
    let mut rng = UnwrapErr(SysRng);
    let (mlkem_ct, mlkem_ss) = ek.encapsulate_with_rng(&mut rng);

    let mut x_seed = [0u8; 32];
    rng.try_fill_bytes(&mut x_seed)
        .expect("OsRng does not fail");
    // SEC-zeroize: X25519Secret::from copies a Copy array; zero the local seed.
    let x_priv = X25519Secret::from(x_seed);
    x_seed.zeroize();
    let x_pub = X25519Pub::from(&x_priv).to_bytes();
    let init_x_pub = X25519Pub::from(bundle.x25519_pub);
    let x_ss = x_priv.diffie_hellman(&init_x_pub);
    // `X25519-LOW-ORDER-UNCHECKED`: the initiator's point came in the bundle from the wire.
    if !min_identity::x25519_shared_is_contributory(x_ss.as_bytes()) {
        return Err(RatchetError::DegenerateX25519);
    }

    let secret = hkdf_combine(x_ss.as_bytes(), mlkem_ss.as_slice(), context, PQXDH_INFO);

    let mut ct_arr = [0u8; MLKEM1024_CT_LEN];
    ct_arr.copy_from_slice(mlkem_ct.as_slice());
    Ok((
        secret,
        ResponderResponse {
            x25519_pub: x_pub,
            mlkem_ct: ct_arr,
        },
    ))
}

/// Step 3 (initiator): receives the responder's response, performs the X25519 DH and
/// ML-KEM decapsulation, restores the same hybrid secret. `context`
/// must match what the responder supplied to `responder_complete`.
pub fn initiator_finish(
    eph: InitiatorEphemeral,
    response: &ResponderResponse,
    context: &[u8],
) -> Result<Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>, RatchetError> {
    let ct: MlkemCt =
        <Array<u8, <MlKem1024 as Kem>::CiphertextSize>>::try_from(&response.mlkem_ct[..])
            .map_err(|_| RatchetError::Library("ml-kem ct length is not 1568".into()))?;
    let mlkem_ss = eph.mlkem_dk.decapsulate(&ct);

    let resp_x_pub = X25519Pub::from(response.x25519_pub);
    let x_ss = eph.x25519_priv.diffie_hellman(&resp_x_pub);
    // `X25519-LOW-ORDER-UNCHECKED`: the responder's point came in the response from the
    // wire.
    if !min_identity::x25519_shared_is_contributory(x_ss.as_bytes()) {
        return Err(RatchetError::DegenerateX25519);
    }

    Ok(hkdf_combine(
        x_ss.as_bytes(),
        mlkem_ss.as_slice(),
        context,
        PQXDH_INFO,
    ))
}

/// Length of the transcript-bound context of the PQ-Link handshake:
/// `link_id(16) ‖ suite_tag(1) ‖ sha256(lr_wire)(32)`.
pub const LINK_HANDSHAKE_CONTEXT_LEN: usize = 16 + 1 + 32;

/// S6-A3/R4 transcript binding: builds the `context` for the PQ-Link handshake,
/// cryptographically binding the KEM exchange to THIS Link (no splicing onto a foreign
/// Link). `lr_wire` — the byte-exact wire image of the LinkRequest (X25519-eph ‖
/// ML-KEM EK ‖ link fields); it is hashed with SHA256. Integrity of the RESPONSE CT
/// is covered by the Ed25519 signature of the LinkProof over the CT (A4), so the CT is not
/// part of the context — it is the output of `responder_complete` (chicken-egg). Both sides
/// pass an identical result into `responder_complete`/`initiator_finish`.
pub fn link_handshake_context(link_id: &[u8; 16], suite_tag: u8, lr_wire: &[u8]) -> Vec<u8> {
    let lr_hash = <Sha256 as sha2::Digest>::digest(lr_wire);
    let mut ctx = Vec::with_capacity(LINK_HANDSHAKE_CONTEXT_LEN);
    ctx.extend_from_slice(link_id);
    ctx.push(suite_tag);
    ctx.extend_from_slice(&lr_hash);
    ctx
}

// ─────────────────────────────────────────────────────────────────────────────
// PQ-BODY-1 P3-A: one-shot offline seal (sealed sender without round-trip).
//
// Inverted PQXDH: the recipient publishes a STATIC ML-KEM ek (+ static
// X25519 pub) as a pre-key; the sender encapsulates to it without a reply
// message (the recipient is offline). It yields a 32-byte hybrid key for the AEAD wrapper
// of the offline envelope (the wrapper is built by P3-B in min-crypto/min-node; this layer is
// purely KEM+HKDF, no AEAD, so as not to add a new crate edge).
//
// Threat model (see plan §Threat-model):
// #2 separate key: the pre-key is STATIC and separate from the EPHEMERAL ML-KEM
// Link handshake ⇒ the private keys of the protocols do not intersect.
// #3 domain sep: OFFLINE_SEAL_INFO ≠ PQXDH_INFO ⇒ the same ct under the Link context
// gives a different key (defense-in-depth on top of #2).
// Integrity of ct: tamper ⇒ ML-KEM FO implicit-reject ⇒ a different mlkem_ss ⇒
// a different key ⇒ AEAD-open (P3-B) does not match.
// ─────────────────────────────────────────────────────────────────────────────

/// HKDF `info` domain separator for the offline seal (`min-offline-seal-v1`).
/// MUST differ from [`PQXDH_INFO`] (isolation from the Link handshake).
pub const OFFLINE_SEAL_INFO: &[u8] = b"min-offline-seal-v1";

/// The recipient's static ML-KEM-1024 decapsulation key (private, at rest).
pub type OfflineDecapKey = MlkemDk;

/// Result of the sender's side of the offline seal: the derived AEAD key +
/// wire material that the recipient puts into the envelope to restore the key.
pub struct OfflineSealSender {
    /// 32-byte hybrid key (X25519∧ML-KEM) for the AEAD of the offline envelope.
    pub key: Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>,
    /// The sender's ephemeral X25519 pub (into the envelope).
    pub eph_x25519_pub: [u8; 32],
    /// ML-KEM ciphertext to the recipient's static ek (into the envelope, 1568B).
    pub mlkem_ct: [u8; MLKEM1024_CT_LEN],
}

/// Domain context for the offline seal: the recipient's `dest_hash` (binding to the addressee,
/// mirrors salt=dest_hash of the classic envelope). Combined with the trailing tag
/// [`OFFLINE_SEAL_INFO`] inside HKDF.
pub fn offline_seal_context(dest_hash: &[u8; min_identity::ADDRESS_LEN]) -> Vec<u8> {
    dest_hash.to_vec()
}

/// Sender: seal to the recipient's static pre-keys (no round-trip).
/// `recipient_mlkem_ek` — the 1568B public ek from the pre-key; `recipient_x25519_pub`
/// — the 32B static X25519 pub. `context` = [`offline_seal_context`].
pub fn offline_seal_derive(
    recipient_x25519_pub: &[u8; 32],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    context: &[u8],
) -> Result<OfflineSealSender, RatchetError> {
    let ek_arr = <Key<MlkemEk>>::try_from(&recipient_mlkem_ek[..])
        .map_err(|_| RatchetError::Library("offline-seal: ek length is not 1568".into()))?;
    let ek = <MlkemEk as TryKeyInit>::new(&ek_arr)
        .map_err(|e| RatchetError::Library(format!("offline-seal: ek decode: {e:?}")))?;
    let mut rng = UnwrapErr(SysRng);
    let (mlkem_ct, mlkem_ss) = ek.encapsulate_with_rng(&mut rng);

    let mut x_seed = [0u8; 32];
    rng.try_fill_bytes(&mut x_seed)
        .expect("OsRng does not fail");
    // SEC-zeroize: the local seed copy is zeroed after consume.
    let eph_priv = X25519Secret::from(x_seed);
    x_seed.zeroize();
    let eph_pub = X25519Pub::from(&eph_priv).to_bytes();
    let peer = X25519Pub::from(*recipient_x25519_pub);
    let x_ss = eph_priv.diffie_hellman(&peer);
    // `X25519-LOW-ORDER-UNCHECKED`: the recipient key comes as raw bytes, not via
    // `PublicIdentity`.
    if !min_identity::x25519_shared_is_contributory(x_ss.as_bytes()) {
        return Err(RatchetError::DegenerateX25519);
    }

    let key = hkdf_combine(
        x_ss.as_bytes(),
        mlkem_ss.as_slice(),
        context,
        OFFLINE_SEAL_INFO,
    );
    let mut ct_arr = [0u8; MLKEM1024_CT_LEN];
    ct_arr.copy_from_slice(mlkem_ct.as_slice());
    Ok(OfflineSealSender {
        key,
        eph_x25519_pub: eph_pub,
        mlkem_ct: ct_arr,
    })
}

/// Recipient: restore the same 32-byte key from the envelope's wire material,
/// using the STATIC private keys (`mlkem_dk` + `x25519_priv`). `context`
/// must match the sender's. Tamper of `mlkem_ct` ⇒ FO implicit-reject ⇒
/// a different key (not a panic).
pub fn offline_seal_recover(
    recipient_mlkem_dk: &OfflineDecapKey,
    recipient_x25519_priv: &X25519Secret,
    eph_x25519_pub: &[u8; 32],
    mlkem_ct: &[u8; MLKEM1024_CT_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>, RatchetError> {
    let eph = X25519Pub::from(*eph_x25519_pub);
    let x_ss = recipient_x25519_priv.diffie_hellman(&eph);
    // `X25519-LOW-ORDER-UNCHECKED`: the sender's ephemeral point came from the wire.
    if !min_identity::x25519_shared_is_contributory(x_ss.as_bytes()) {
        return Err(RatchetError::DegenerateX25519);
    }
    offline_seal_recover_from_dh(recipient_mlkem_dk, x_ss.as_bytes(), mlkem_ct, context)
}

/// Like [`offline_seal_recover`], but the X25519 half is supplied already computed as the
/// shared secret `x_ss` (`X25519(recipient_static, eph_pub)`). Needed when the
/// private X25519 lives inside `min_identity::PrivateIdentity` and is reachable only
/// via `diffie_hellman()` (the recipient's long-term enc key), not as a raw
/// `StaticSecret` — so the offline envelope reuses the same X25519
/// identity as the offline envelope (`crate::offline_envelope`).
pub fn offline_seal_recover_from_dh(
    recipient_mlkem_dk: &OfflineDecapKey,
    x_ss: &[u8; 32],
    mlkem_ct: &[u8; MLKEM1024_CT_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]>, RatchetError> {
    let ct: MlkemCt = <Array<u8, <MlKem1024 as Kem>::CiphertextSize>>::try_from(&mlkem_ct[..])
        .map_err(|_| RatchetError::Library("offline-seal: ct length is not 1568".into()))?;
    let mlkem_ss = recipient_mlkem_dk.decapsulate(&ct);
    Ok(hkdf_combine(
        x_ss,
        mlkem_ss.as_slice(),
        context,
        OFFLINE_SEAL_INFO,
    ))
}

/// HKDF `info` for the deterministic derivation of the d‖z ML-KEM keygen seed from a
/// 32-byte identity seed. It differs from [`OFFLINE_SEAL_INFO`] (this is the KDF of
/// key material, not keygen) and from the identity-layer `MLKEM_SEED_INFO`.
pub const OFFLINE_MLKEM_KEYGEN_INFO: &[u8] = b"min/mlkem1024/keygen/v1";

/// PQ-BODY-1 P3-B.1: deterministically derive a STATIC ML-KEM-1024
/// keypair from a 32-byte identity seed. The same seed ⇒ the same keypair, so
/// the offline pre-key is recreated after a restart WITHOUT storing new key material
/// (zero blast radius for identity-at-rest/recovery — mirrors the ML-DSA derivation
/// in `min-identity`).
///
/// FIPS-203 keygen takes a 64-byte seed `d ‖ z`. We derive it with full
/// HKDF-SHA256 — extract with no salt (`ikm=seed`), then expand with
/// `info=OFFLINE_MLKEM_KEYGEN_INFO, L=64` — and
/// hand it to ml-kem through the public `FromSeed` (`from_seed` internally does
/// `seed.split()` → `d=[..32]`, `z=[32..]`). The result is deterministic, RNG does not
/// take part.
///
/// Returns `(decap_key, ek_bytes)`: `decap_key` is private (at rest, threat
/// model #2: separate from the ephemeral Link ML-KEM), `ek_bytes` (1568B) —
/// the public pre-key for distribution (announce app_data).
pub fn derive_static_mlkem_from_seed(seed: &[u8; 32]) -> (OfflineDecapKey, [u8; MLKEM1024_EK_LEN]) {
    let mut seed64 = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(OFFLINE_MLKEM_KEYGEN_INFO, seed64.as_mut())
        .expect("HKDF-SHA256 expand 64B must not fail");
    let seed_arr = Seed::try_from(&seed64[..]).expect("exactly 64 bytes → ml_kem::Seed");
    let (dk, ek) = MlKem1024::from_seed(&seed_arr);
    let mut ek_arr = [0u8; MLKEM1024_EK_LEN];
    ek_arr.copy_from_slice(ek.to_bytes().as_slice());
    (dk, ek_arr)
}

fn hkdf_combine(
    x_ss: &[u8],
    mlkem_ss: &[u8],
    context: &[u8],
    info_tag: &[u8],
) -> Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]> {
    // WIRE-CRYPTO-2 S6-A3/R3: `context` (public transcript/binding data)
    // goes into HKDF **info**, NOT into ikm. ikm = ONLY the secrets `x_ss ‖ mlkem_ss`
    // (both fixed 32B ⇒ the boundary cannot be ambiguous). This is exactly
    // NIST SP800-56C two-step (FixedInfo in Expand-info, not in IKM); the former
    // scheme (context-in-ikm, salt=None) did not fulfil the citation. AND composition
    // of the secrets is preserved: compromise of one half does not reveal the output.
    let mut ikm = Vec::with_capacity(x_ss.len() + mlkem_ss.len());
    ikm.extend_from_slice(x_ss);
    ikm.extend_from_slice(mlkem_ss);
    let h = Hkdf::<Sha256>::new(None, &ikm);
    // SEC-zeroize: ikm accumulates the X25519/ML-KEM secrets; zero it after
    // HKDF-Extract (the PRK is already inside `h`). The output does not change.
    ikm.zeroize();
    // info = context ‖ info_tag (a domain-separation constant at the end). `info_tag`
    // separates protocols: Link handshake → PQXDH_INFO, offline seal →
    // OFFLINE_SEAL_INFO ⇒ the same KEM ct under different protocols gives
    // different keys (threat model #3, defense in depth on top of separate keys).
    let mut info = Vec::with_capacity(context.len() + info_tag.len());
    info.extend_from_slice(context);
    info.extend_from_slice(info_tag);
    let mut out = Zeroizing::new([0u8; PQXDH_HYBRID_SECRET_LEN]);
    h.expand(&info, out.as_mut())
        .expect("HKDF-SHA256 expand 32 bytes must not fail");
    out
}

// Test hooks after the production code: `test_only_api_stays_test_only.rs`
// reads a file only up to its first test-gated item.

/// Test hook for `link_upgrade` U13: the two halves the initiator derives from
/// a response, so a test can replay the combiner with one half replaced.
#[cfg(test)]
pub(crate) fn initiator_halves_for_test(
    eph: &InitiatorEphemeral,
    response: &ResponderResponse,
) -> ([u8; 32], [u8; 32]) {
    let ct: MlkemCt =
        <Array<u8, <MlKem1024 as Kem>::CiphertextSize>>::try_from(&response.mlkem_ct[..])
            .expect("ct is MLKEM1024_CT_LEN by type");
    let mlkem_ss = eph.mlkem_dk.decapsulate(&ct);
    let x_ss = eph
        .x25519_priv
        .diffie_hellman(&X25519Pub::from(response.x25519_pub));
    let mut mlkem = [0u8; 32];
    mlkem.copy_from_slice(mlkem_ss.as_slice());
    (*x_ss.as_bytes(), mlkem)
}

/// Test hook for `link_upgrade` U13: the PQXDH combiner under [`PQXDH_INFO`].
#[cfg(test)]
pub(crate) fn combine_for_test(
    x_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    context: &[u8],
) -> Zeroizing<[u8; PQXDH_HYBRID_SECRET_LEN]> {
    hkdf_combine(x_ss, mlkem_ss, context, PQXDH_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::ADDRESS_LEN;

    #[test]
    fn handshake_produces_matching_secret() {
        let (eph, bundle) = initiator_start();
        let context = b"test-session";
        let (resp_secret, response) =
            responder_complete(&bundle, context).expect("responder complete");
        let init_secret = initiator_finish(eph, &response, context).expect("initiator finish");
        assert_eq!(resp_secret, init_secret);
        assert_eq!(init_secret.len(), PQXDH_HYBRID_SECRET_LEN);
    }

    #[test]
    fn different_context_produces_different_secret() {
        let (eph, bundle) = initiator_start();
        let (resp_secret, response) = responder_complete(&bundle, b"context-A").expect("responder");
        let init_secret = initiator_finish(eph, &response, b"context-B").expect("initiator finish");
        // Contexts mismatch ⇒ both sides got different HKDF-OKM.
        assert_ne!(resp_secret, init_secret);
    }

    #[test]
    fn bundle_wire_roundtrip() {
        // A-S4b: serialization → deserialization → byte for byte.
        let (_eph, bundle) = initiator_start();
        let wire = bundle.to_wire_bytes();
        assert_eq!(wire.len(), PQXDH_BUNDLE_WIRE_LEN);
        assert_eq!(wire[0], PQXDH_WIRE_VERSION);
        let decoded = InitiatorBundle::from_wire_bytes(&wire).expect("decode bundle");
        assert_eq!(decoded.x25519_pub, bundle.x25519_pub);
        assert_eq!(decoded.mlkem_ek, bundle.mlkem_ek);
    }

    #[test]
    fn response_wire_roundtrip() {
        let (_eph, bundle) = initiator_start();
        let (_secret, response) = responder_complete(&bundle, b"ctx").expect("responder");
        let wire = response.to_wire_bytes();
        assert_eq!(wire.len(), PQXDH_RESPONSE_WIRE_LEN);
        assert_eq!(wire[0], PQXDH_WIRE_VERSION);
        let decoded = ResponderResponse::from_wire_bytes(&wire).expect("decode response");
        assert_eq!(decoded.x25519_pub, response.x25519_pub);
        assert_eq!(decoded.mlkem_ct, response.mlkem_ct);
    }

    #[test]
    fn bundle_rejects_wrong_version() {
        let (_eph, bundle) = initiator_start();
        let mut wire = bundle.to_wire_bytes();
        wire[0] = 0xFF;
        assert!(InitiatorBundle::from_wire_bytes(&wire).is_err());
    }

    #[test]
    fn bundle_rejects_truncated() {
        let (_eph, bundle) = initiator_start();
        let wire = bundle.to_wire_bytes();
        assert!(InitiatorBundle::from_wire_bytes(&wire[..wire.len() - 1]).is_err());
        assert!(InitiatorBundle::from_wire_bytes(&[]).is_err());
    }

    #[test]
    fn full_handshake_via_wire_bytes() {
        // Empirical proof: the handshake sides
        // can exchange only wire bytes and still obtain
        // the same 32-byte hybrid secret.
        let (eph, bundle) = initiator_start();
        let bundle_wire = bundle.to_wire_bytes();

        // Pass only bytes — the responder reconstructs the structure and works.
        let bundle_decoded = InitiatorBundle::from_wire_bytes(&bundle_wire).expect("decode");
        let (resp_secret, response) =
            responder_complete(&bundle_decoded, b"wire-ctx").expect("responder");
        let response_wire = response.to_wire_bytes();

        // The initiator gets only the bytes of the response.
        let response_decoded = ResponderResponse::from_wire_bytes(&response_wire).expect("decode");
        let init_secret =
            initiator_finish(eph, &response_decoded, b"wire-ctx").expect("initiator finish");

        assert_eq!(
            resp_secret, init_secret,
            "wire handshake yields the same secret"
        );
    }

    #[test]
    fn link_context_is_deterministic_and_sized() {
        let link_id = [0x11u8; 16];
        let lr = b"linkrequest-wire-image";
        let c1 = link_handshake_context(&link_id, 0x02, lr);
        let c2 = link_handshake_context(&link_id, 0x02, lr);
        assert_eq!(c1, c2);
        assert_eq!(c1.len(), LINK_HANDSHAKE_CONTEXT_LEN);
        // prefix = link_id ‖ suite_tag (transcript hash in the tail).
        assert_eq!(&c1[..16], &link_id);
        assert_eq!(c1[16], 0x02);
    }

    #[test]
    fn link_context_differs_on_binding_change() {
        let lr = b"lr";
        let base = link_handshake_context(&[0x11; 16], 0x02, lr);
        // a different link_id
        assert_ne!(base, link_handshake_context(&[0x22; 16], 0x02, lr));
        // a different suite_tag (anti-downgrade)
        assert_ne!(base, link_handshake_context(&[0x11; 16], 0x01, lr));
        // a different transcript
        assert_ne!(base, link_handshake_context(&[0x11; 16], 0x02, b"lr2"));
    }

    #[test]
    fn spliced_link_context_breaks_handshake() {
        // The KEM exchange under the Link-A context cannot be «glued» onto Link-B: a
        // different
        // context ⇒ a different hybrid secret ⇒ the MLS-PSK does not match.
        let (eph, bundle) = initiator_start();
        let ctx_a = link_handshake_context(&[0xAA; 16], 0x02, b"lr-A");
        let ctx_b = link_handshake_context(&[0xBB; 16], 0x02, b"lr-B");
        let (resp_secret, response) = responder_complete(&bundle, &ctx_a).expect("responder");
        let init_secret = initiator_finish(eph, &response, &ctx_b).expect("initiator");
        assert_ne!(resp_secret, init_secret);
    }

    #[test]
    fn corrupted_mlkem_ciphertext_changes_secret() {
        // Tampering with the ML-KEM ciphertext does not fail in decapsulate (the FO
        // transform
        // gives implicit rejection — the derived "shared" under a spoiled ct ≠
        // the original), but the initiator gets a DIFFERENT secret ⇒ the MLS-PSK does
        // not match
        // ⇒ the join from the welcome fails. This is an honest boundary: integrity for
        // us is at
        // the level of the external Token wrapper (HMAC), not the KEM-FO.
        let (eph, bundle) = initiator_start();
        let context = b"corrupt-test";
        let (resp_secret, mut response) = responder_complete(&bundle, context).expect("responder");
        response.mlkem_ct[0] ^= 0xFF;
        let init_secret = initiator_finish(eph, &response, context).expect("decap does not fail");
        assert_ne!(resp_secret, init_secret);
    }

    // ─── PQ-BODY-1 P3-A: offline-seal (sealed-sender) ───

    /// Static recipient: (dk, ek-bytes, x25519-priv, x25519-pub).
    fn static_recipient() -> (
        OfflineDecapKey,
        [u8; MLKEM1024_EK_LEN],
        X25519Secret,
        [u8; 32],
    ) {
        let mut rng = UnwrapErr(SysRng);
        let (dk, ek) = MlKem1024::generate_keypair_from_rng(&mut rng);
        let mut ek_arr = [0u8; MLKEM1024_EK_LEN];
        ek_arr.copy_from_slice(ek.to_bytes().as_slice());
        let mut seed = [0u8; 32];
        rng.try_fill_bytes(&mut seed).expect("rng");
        let x_priv = X25519Secret::from(seed);
        let x_pub = X25519Pub::from(&x_priv).to_bytes();
        (dk, ek_arr, x_priv, x_pub)
    }

    #[test]
    fn offline_seal_roundtrip_matches() {
        let (dk, ek, x_priv, x_pub) = static_recipient();
        let ctx = offline_seal_context(&[0xAB; ADDRESS_LEN]);
        let sender = offline_seal_derive(&x_pub, &ek, &ctx).expect("derive");
        let recovered =
            offline_seal_recover(&dk, &x_priv, &sender.eph_x25519_pub, &sender.mlkem_ct, &ctx)
                .expect("recover");
        assert_eq!(*sender.key, *recovered, "sealed-sender key must match");
    }

    #[test]
    fn offline_seal_cross_context_reject() {
        // The same ct/eph, but another context (another dest_hash) ⇒ another key.
        let (dk, ek, x_priv, x_pub) = static_recipient();
        let sender = offline_seal_derive(&x_pub, &ek, &offline_seal_context(&[0x11; ADDRESS_LEN]))
            .expect("derive");
        let recovered = offline_seal_recover(
            &dk,
            &x_priv,
            &sender.eph_x25519_pub,
            &sender.mlkem_ct,
            &offline_seal_context(&[0x22; ADDRESS_LEN]),
        )
        .expect("recover does not fail");
        assert_ne!(*sender.key, *recovered);
    }

    #[test]
    fn offline_seal_tampered_ct_changes_key() {
        // FO implicit reject: spoiling ct does not panic, but gives another mlkem_ss ⇒
        // another key ⇒ AEAD-open (P3-B) fails.
        let (dk, ek, x_priv, x_pub) = static_recipient();
        let ctx = offline_seal_context(&[0x33; ADDRESS_LEN]);
        let sender = offline_seal_derive(&x_pub, &ek, &ctx).expect("derive");
        let mut ct = sender.mlkem_ct;
        ct[0] ^= 0xFF;
        let recovered = offline_seal_recover(&dk, &x_priv, &sender.eph_x25519_pub, &ct, &ctx)
            .expect("decap does not panic");
        assert_ne!(*sender.key, *recovered);
    }

    #[test]
    fn offline_seal_wrong_recipient_key_differs() {
        // A foreign recipient (another dk/x_priv) will not restore the sender's key.
        let (_dk, ek, _x_priv, x_pub) = static_recipient();
        let (other_dk, _ek2, other_x_priv, _x_pub2) = static_recipient();
        let ctx = offline_seal_context(&[0x44; ADDRESS_LEN]);
        let sender = offline_seal_derive(&x_pub, &ek, &ctx).expect("derive");
        let recovered = offline_seal_recover(
            &other_dk,
            &other_x_priv,
            &sender.eph_x25519_pub,
            &sender.mlkem_ct,
            &ctx,
        )
        .expect("decap does not panic");
        assert_ne!(*sender.key, *recovered);
    }

    #[test]
    fn offline_seal_info_domain_separated_from_pqxdh() {
        // Threat model #3: the same (x_ss, mlkem_ss, context), but offline tag ≠
        // Link tag ⇒ different keys. A direct call to the private hkdf_combine.
        let x = [7u8; 32];
        let m = [9u8; 32];
        let ctx = b"same-context";
        let offline = hkdf_combine(&x, &m, ctx, OFFLINE_SEAL_INFO);
        let link = hkdf_combine(&x, &m, ctx, PQXDH_INFO);
        assert_ne!(
            *offline, *link,
            "offline-seal and Link domains must not coincide"
        );
    }

    // ─── PQ-BODY-1 P3-B.1: deterministic static ML-KEM derivation ───

    #[test]
    fn static_mlkem_derivation_is_deterministic() {
        let seed = [0x5Au8; 32];
        let (_dk1, ek1) = derive_static_mlkem_from_seed(&seed);
        let (_dk2, ek2) = derive_static_mlkem_from_seed(&seed);
        assert_eq!(ek1.len(), MLKEM1024_EK_LEN);
        assert_eq!(ek1, ek2, "same seed ⇒ same ek (determinism)");
        // Another seed ⇒ another pre-key.
        let (_dk3, ek3) = derive_static_mlkem_from_seed(&[0x5Bu8; 32]);
        assert_ne!(ek1, ek3, "different seed ⇒ different ek");
    }

    #[test]
    fn derived_static_keypair_is_valid_for_offline_seal() {
        // The derived (dk, ek) is a valid pair: seal under ek ⇒ recover via dk
        // gives a matching key. Proves that the HKDF→from_seed keygen is correct.
        let (dk, ek) = derive_static_mlkem_from_seed(&[0x77u8; 32]);
        let x_priv = X25519Secret::from([0x11u8; 32]);
        let x_pub = X25519Pub::from(&x_priv).to_bytes();
        let ctx = offline_seal_context(&[0xC0; ADDRESS_LEN]);
        let sender = offline_seal_derive(&x_pub, &ek, &ctx).expect("derive");
        let recovered =
            offline_seal_recover(&dk, &x_priv, &sender.eph_x25519_pub, &sender.mlkem_ct, &ctx)
                .expect("recover");
        assert_eq!(*sender.key, *recovered, "derived keypair closes the seal");
    }
    /// The canonical low-order point of Curve25519 (order 8) — the same
    /// list as in libsodium. X25519 with it gives 32 zeros for ANY secret.
    const LOW_ORDER_X25519: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];

    /// `X25519-LOW-ORDER-UNCHECKED` (responder): the initiator's bundle comes from the
    /// wire,
    /// and its X25519 half is checked by no one but this gate.
    /// Silently accepting it would reduce the hybrid to ML-KEM-only in the responder.
    #[test]
    fn responder_refuses_a_degenerate_initiator_point() {
        let (_eph, mut bundle) = initiator_start();
        // A control arm in the same scene: an honest bundle passes.
        assert!(
            responder_complete(&bundle, b"ctx").is_ok(),
            "honest bundle must pass"
        );

        bundle.x25519_pub = LOW_ORDER_X25519;
        // `ResponderResponse` is not Debug ⇒ `unwrap_err` does not apply; parse
        // by hand.
        match responder_complete(&bundle, b"ctx") {
            Err(RatchetError::DegenerateX25519) => {}
            Err(other) => panic!("expected DegenerateX25519, got {other:?}"),
            Ok(_) => panic!("initiator's degenerate point was accepted"),
        }
    }

    /// The same gate from the other side: the responder's response also comes from the
    /// wire.
    #[test]
    fn initiator_refuses_a_degenerate_responder_point() {
        let (eph, bundle) = initiator_start();
        let (_secret, mut response) = responder_complete(&bundle, b"ctx").expect("responder");
        response.x25519_pub = LOW_ORDER_X25519;
        let err = initiator_finish(eph, &response, b"ctx").unwrap_err();
        assert!(
            matches!(err, RatchetError::DegenerateX25519),
            "expected DegenerateX25519, got {err:?}"
        );
    }

    /// `offline_seal_recover`: the sender's ephemeral point — from the wire.
    #[test]
    fn offline_seal_recover_refuses_a_degenerate_ephemeral() {
        let id = min_identity::PrivateIdentity::from_seeds([0x31u8; 32], [0x32u8; 32]);
        let seed = id.mlkem_derivation_seed();
        let (dk, _ek) = derive_static_mlkem_from_seed(&seed);
        let x_priv = X25519Secret::from([0x33u8; 32]);
        let err = offline_seal_recover(&dk, &x_priv, &LOW_ORDER_X25519, &[0u8; 1568], b"ctx")
            .unwrap_err();
        assert!(
            matches!(err, RatchetError::DegenerateX25519),
            "expected DegenerateX25519, got {err:?}"
        );
    }
}
