// SPDX-License-Identifier: Apache-2.0
//! PQ-BODY-1 P3-B.4: post-quantum offline envelope (ver=3) for store-and-forward
//! delivery of a private 1-1 body when the recipient is offline (no live secure Link).
//!
//! Built on top of the P3-A one-shot offline seal (hybrid X25519∧ML-KEM-1024,
//! [`crate::pqxdh::offline_seal_derive`]) + wire-AEAD (XChaCha20-Poly1305,
//! `min_crypto::aead`). **Anti-harvest-now-decrypt-later**: an attacker must
//! break BOTH X25519 AND ML-KEM-1024 to recover the key. This is the only
//! live offline envelope — the classical X25519-only `ver=2` was removed (`PKT-F18`).
//!
//! Wire format:
//! ```text
//! 0xC0 || ver=3 || dest_hash(ADDRESS_LEN) || eph_x25519_pub(32) || mlkem_ct(1568) || aead_wire
//! ```
//! where `aead_wire = aead::seal(XChaChaPqHybrid, key32, aad = eph_pub ‖ mlkem_ct, body)`
//! (`suite_tag(1) ‖ nonce(24) ‖ ct ‖ poly1305_tag(16)`), and
//! `key32 = HKDF(X25519(eph, static_x) ‖ ML-KEM.decap, info = dest_hash ‖ "min-offline-seal-v1")`.
//!
//! **Prefix and version — single source `min_crypto::propagation`**: the propagation
//! node routes by the outer header (`parse_envelope_outer`); the envelope stays
//! opaque to it (it has neither the X25519 priv nor the ML-KEM dk).
//! `mlkem_ct` and `eph_pub` are woven into the AEAD AAD ⇒ tampering with either breaks the tag.

use min_crypto::aead::{self, AeadError, AEAD_MIN_WIRE_LEN};
use min_crypto::propagation::{
    mailbox_delete_commit, mailbox_delete_key, ENVELOPE_STAMP_LEN, MAILBOX_DELETE_COMMIT_LEN,
    MAILBOX_DELETE_KEY_LEN, PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_MAILBOX,
    PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED, PROPAGATION_ENVELOPE_VER_PQ,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_crypto::suite::CryptoSuite;
use min_identity::PrivateIdentity;

use crate::pqxdh::{
    offline_seal_context, offline_seal_derive, offline_seal_recover, offline_seal_recover_from_dh,
    OfflineDecapKey, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN,
};
use crate::RatchetError;
use x25519_dalek::StaticSecret as X25519Secret;

/// Version of the offline PQ envelope = the version of the propagation envelope on the wire
/// (single source `min_crypto::propagation`, so the number lives in one place).
pub const OFFLINE_ENVELOPE_VER: u8 = PROPAGATION_ENVELOPE_VER_PQ;
/// The same body + a 32-byte stamp PoW in the tail (`PKT-F10b`).
pub const OFFLINE_ENVELOPE_VER_STAMPED: u8 = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;

/// TASK-594: the same body filed under a pair's mailbox address
/// (`min_crypto::rendezvous::mailbox_addr`) instead of the recipient's.
pub const OFFLINE_ENVELOPE_VER_MAILBOX: u8 = PROPAGATION_ENVELOPE_VER_MAILBOX;
/// [`OFFLINE_ENVELOPE_VER_MAILBOX`] with a stamp in the tail.
pub const OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED: u8 = PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED;

/// The version byte belongs to the live offline envelope (`3` without a stamp or `4`
/// with a stamp, and their mailbox twins `7` and `8`). A cheap check BEFORE [`open_offline_envelope`] — it lives
/// here so that "which versions are alive" does not multiply across call sites: exactly
/// this is where `PKT-F18` broke (burnt `1`/`2` lived in three places).
pub fn is_offline_envelope_version(ver: u8) -> bool {
    matches!(
        ver,
        OFFLINE_ENVELOPE_VER
            | OFFLINE_ENVELOPE_VER_STAMPED
            | OFFLINE_ENVELOPE_VER_MAILBOX
            | OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED
    )
}

/// TASK-594: `ver` is an envelope whose address field holds a pair's mailbox
/// address, not the recipient's.
pub fn is_mailbox_version(ver: u8) -> bool {
    matches!(
        ver,
        OFFLINE_ENVELOPE_VER_MAILBOX | OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED
    )
}

/// The version carries a stamp in its tail.
fn is_stamped_version(ver: u8) -> bool {
    ver == OFFLINE_ENVELOPE_VER_STAMPED || ver == OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED
}

/// Width of `dest_hash` in the offline envelope = the width of the address
/// ([`min_identity::ADDRESS_LEN`]).
const DEST_HASH_LEN: usize = min_identity::ADDRESS_LEN;
const EPH_PUB_LEN: usize = 32;
/// Length of the fixed header: prefix(1) + ver(1) + dest_hash(ADDRESS_LEN = 24) + eph_pub(32).
pub const OFFLINE_ENVELOPE_HEADER_LEN: usize = 1 + 1 + DEST_HASH_LEN + EPH_PUB_LEN;
/// Minimum length of a valid envelope: header + ML-KEM ct + minimum AEAD wire.
pub const OFFLINE_ENVELOPE_MIN_LEN: usize =
    OFFLINE_ENVELOPE_HEADER_LEN + MLKEM1024_CT_LEN + AEAD_MIN_WIRE_LEN;

/// Suite of the offline envelope (max-security cutover, the same as all wire after S3).
const SUITE: CryptoSuite = CryptoSuite::XChaChaPqHybrid;

/// AAD of the offline AEAD: `eph_x25519_pub(32) ‖ mlkem_ct(1568)`. It weaves both KEM
/// materials into the Poly1305 tag ⇒ substituting either makes open fail
/// on top of the FO implicit-reject of ML-KEM itself.
fn build_aad(eph_pub: &[u8; EPH_PUB_LEN], mlkem_ct: &[u8; MLKEM1024_CT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(EPH_PUB_LEN + MLKEM1024_CT_LEN);
    aad.extend_from_slice(eph_pub);
    aad.extend_from_slice(mlkem_ct);
    aad
}

/// Seal `body` for an offline recipient under his STATIC pre-keys
/// (`recipient_x25519_pub` + `recipient_mlkem_ek`, from his announce). `body` is
/// the already serialized and sender-signed LXMF body (sender auth =
/// the signature inside the body, not this layer's job). A round trip is not required —
/// the recipient is offline.
pub fn seal_offline_envelope(
    recipient_dest_hash: &[u8; DEST_HASH_LEN],
    recipient_x25519_pub: &[u8; EPH_PUB_LEN],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    body: &[u8],
) -> Result<Vec<u8>, RatchetError> {
    seal_with_version(
        OFFLINE_ENVELOPE_VER,
        recipient_dest_hash,
        recipient_x25519_pub,
        recipient_mlkem_ek,
        body,
    )
}

/// `PKT-F10b`: the **body** of a stamped envelope (`ver=4`) — everything except the
/// 32-byte stamp. It is assembled by a separate call, because the stamp
/// is computed OVER THESE BYTES (`material = SHA-256(body)`, see
/// `min_node::stamp::envelope_stamp_material`): first the body, then the work,
/// then append the tail. The body's version is `4` ⇒ the stamp commits to it too, and
/// it cannot be moved onto an unpaid `ver=3`.
pub fn seal_offline_envelope_stamped_body(
    recipient_dest_hash: &[u8; DEST_HASH_LEN],
    recipient_x25519_pub: &[u8; EPH_PUB_LEN],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    body: &[u8],
) -> Result<Vec<u8>, RatchetError> {
    seal_with_version(
        OFFLINE_ENVELOPE_VER_STAMPED,
        recipient_dest_hash,
        recipient_x25519_pub,
        recipient_mlkem_ek,
        body,
    )
}

/// TASK-594: seal `body` under the recipient's prekey and file it under
/// `mailbox`, a pair's mailbox address, so the storage node does not learn
/// whose it is. `stamped` gives the body of the stamped version, as
/// [`seal_offline_envelope_stamped_body`] does for an addressed one. The
/// recipient opens it as any other envelope: the field only enters the key
/// derivation, whatever it names.
pub fn seal_mailbox_envelope(
    mailbox: &[u8; DEST_HASH_LEN],
    recipient_x25519_pub: &[u8; EPH_PUB_LEN],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    body: &[u8],
    stamped: bool,
) -> Result<Vec<u8>, RatchetError> {
    let version = if stamped {
        OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED
    } else {
        OFFLINE_ENVELOPE_VER_MAILBOX
    };
    seal_with_version(
        version,
        mailbox,
        recipient_x25519_pub,
        recipient_mlkem_ek,
        body,
    )
}

/// TASK-170 §3.1: the stamped body (`ver=4`) of an envelope already sealed
/// as `ver=3`, so it can go to a storage node that charges a stamp without
/// being sealed again. The version byte is outside the AEAD (the AAD is the
/// ephemeral key and the ML-KEM ciphertext), so the recipient opens the
/// result as it would the original. A mailbox envelope (`ver=7`) becomes
/// its own stamped twin (`ver=8`). `None` for anything but an unstamped
/// envelope.
pub fn stamped_body_of(envelope: &[u8]) -> Option<Vec<u8>> {
    if envelope.first() != Some(&PROPAGATION_ENVELOPE_PREFIX) {
        return None;
    }
    let stamped = match *envelope.get(1)? {
        OFFLINE_ENVELOPE_VER => OFFLINE_ENVELOPE_VER_STAMPED,
        OFFLINE_ENVELOPE_VER_MAILBOX => OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED,
        _ => return None,
    };
    let mut body = envelope.to_vec();
    body[1] = stamped;
    Some(body)
}

fn seal_with_version(
    version: u8,
    recipient_dest_hash: &[u8; DEST_HASH_LEN],
    recipient_x25519_pub: &[u8; EPH_PUB_LEN],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    body: &[u8],
) -> Result<Vec<u8>, RatchetError> {
    // context = dest_hash (binding to the addressee; domain tag "min-offline-seal-v1"
    // is added inside offline_seal_derive).
    let ctx = offline_seal_context(recipient_dest_hash);
    let sender = offline_seal_derive(recipient_x25519_pub, recipient_mlkem_ek, &ctx)?;

    let aad = build_aad(&sender.eph_x25519_pub, &sender.mlkem_ct);
    let aead_wire = aead::seal(SUITE, &sender.key, &aad, body);

    let mut out = Vec::with_capacity(
        OFFLINE_ENVELOPE_HEADER_LEN
            + MLKEM1024_CT_LEN
            + aead_wire.len()
            + MAILBOX_DELETE_COMMIT_LEN,
    );
    out.push(PROPAGATION_ENVELOPE_PREFIX);
    out.push(version);
    out.extend_from_slice(recipient_dest_hash);
    out.extend_from_slice(&sender.eph_x25519_pub);
    out.extend_from_slice(&sender.mlkem_ct);
    out.extend_from_slice(&aead_wire);
    // TASK-618: outside the AEAD on purpose. A node that swaps it costs the
    // recipient only the early erase, never the message.
    if is_mailbox_version(version) {
        out.extend_from_slice(&mailbox_delete_commit(&mailbox_delete_key(&sender.key[..])));
    }
    Ok(out)
}

/// Parsed outer layer of the envelope (borrowed from the source bytes). Node-side routes by
/// `dest_hash`; `mlkem_ct`/`aead_wire` — recipient-side.
pub struct OfflineEnvelopeOuter<'a> {
    /// Address of the recipient the envelope is sealed for.
    pub dest_hash: [u8; DEST_HASH_LEN],
    /// The sender's one-shot X25519 public key for this envelope.
    pub eph_x25519_pub: [u8; EPH_PUB_LEN],
    /// ML-KEM-1024 ciphertext encapsulated to the recipient's pre-key.
    pub mlkem_ct: [u8; MLKEM1024_CT_LEN],
    /// The AEAD wire (`suite_tag ‖ nonce ‖ ct ‖ tag`), without the stamp of a
    /// `ver=4` envelope and without a mailbox envelope's delete commitment.
    pub aead_wire: &'a [u8],
    /// The envelope's version byte.
    pub version: u8,
}

/// Parse the envelope WITHOUT cryptography (validation of prefix/ver/length +
/// splitting of fields). Fail-closed: unknown prefix/version or a short buffer ⇒ Err.
///
/// `ver=4` is parsed the same as `ver=3`, except that `aead_wire` does NOT include the
/// trailing 32 bytes of the stamp: the recipient does not need the stamp (the node checked it),
/// but it cannot be eaten into the AEAD tail — the tag would not match.
pub fn parse_offline_envelope(bytes: &[u8]) -> Result<OfflineEnvelopeOuter<'_>, RatchetError> {
    let stamped = bytes.get(1).copied().is_some_and(is_stamped_version);
    let commit = if bytes.get(1).copied().is_some_and(is_mailbox_version) {
        MAILBOX_DELETE_COMMIT_LEN
    } else {
        0
    };
    let stamp_tail = if stamped { ENVELOPE_STAMP_LEN } else { 0 } + commit;
    if bytes.len() < OFFLINE_ENVELOPE_MIN_LEN + stamp_tail {
        return Err(RatchetError::OfflineEnvelope(format!(
            "too short: {} < {}",
            bytes.len(),
            OFFLINE_ENVELOPE_MIN_LEN + stamp_tail
        )));
    }
    if bytes[0] != PROPAGATION_ENVELOPE_PREFIX {
        return Err(RatchetError::OfflineEnvelope(format!(
            "unknown prefix 0x{:02X}",
            bytes[0]
        )));
    }
    if !is_offline_envelope_version(bytes[1]) {
        return Err(RatchetError::OfflineEnvelope(format!(
            "unsupported version {} (expected {} or {})",
            bytes[1], OFFLINE_ENVELOPE_VER, OFFLINE_ENVELOPE_VER_STAMPED
        )));
    }
    let mut dest_hash = [0u8; DEST_HASH_LEN];
    dest_hash.copy_from_slice(&bytes[2..2 + DEST_HASH_LEN]);
    let eph_off = 2 + DEST_HASH_LEN;
    let mut eph_x25519_pub = [0u8; EPH_PUB_LEN];
    eph_x25519_pub.copy_from_slice(&bytes[eph_off..eph_off + EPH_PUB_LEN]);
    let ct_off = eph_off + EPH_PUB_LEN;
    let mut mlkem_ct = [0u8; MLKEM1024_CT_LEN];
    mlkem_ct.copy_from_slice(&bytes[ct_off..ct_off + MLKEM1024_CT_LEN]);
    let aead_wire = &bytes[ct_off + MLKEM1024_CT_LEN..bytes.len() - stamp_tail];
    Ok(OfflineEnvelopeOuter {
        dest_hash,
        eph_x25519_pub,
        mlkem_ct,
        aead_wire,
        version: bytes[1],
    })
}

/// An opened envelope: its address field, its body, and for a mailbox
/// envelope the key that has the storage node erase it (TASK-618).
pub struct OpenedEnvelope {
    /// The address field: the recipient's, or a pair's mailbox address.
    pub dest_hash: [u8; DEST_HASH_LEN],
    /// The opened body.
    pub body: Vec<u8>,
    /// TASK-618: the delete key of a mailbox envelope; `None` for an
    /// addressed one.
    pub delete_key: Option<[u8; MAILBOX_DELETE_KEY_LEN]>,
}

fn opened(outer: &OfflineEnvelopeOuter<'_>, key: &[u8], body: Vec<u8>) -> OpenedEnvelope {
    OpenedEnvelope {
        dest_hash: outer.dest_hash,
        body,
        delete_key: is_mailbox_version(outer.version).then(|| mailbox_delete_key(key)),
    }
}

/// Recipient side: restore the key and decrypt. The X25519 half is taken from the
/// long-term enc key of `me` (`PrivateIdentity::diffie_hellman`, the same
/// key that is published in the announce `public_key`);
/// the ML-KEM half — from the static `recipient_mlkem_dk`
/// ([`crate::pqxdh::derive_static_mlkem_from_seed`] over `me.mlkem_derivation_seed()`).
/// Returns `(dest_hash, body)`. AEAD tag mismatch (tamper / wrong key /
/// wrong pre-key) ⇒ `Err(OfflineEnvelope)`.
pub fn open_offline_envelope(
    me: &PrivateIdentity,
    recipient_mlkem_dk: &OfflineDecapKey,
    bytes: &[u8],
) -> Result<([u8; DEST_HASH_LEN], Vec<u8>), RatchetError> {
    open_offline_envelope_keyed(me, recipient_mlkem_dk, bytes).map(|o| (o.dest_hash, o.body))
}

/// [`open_offline_envelope`] with the delete key of a mailbox envelope.
pub fn open_offline_envelope_keyed(
    me: &PrivateIdentity,
    recipient_mlkem_dk: &OfflineDecapKey,
    bytes: &[u8],
) -> Result<OpenedEnvelope, RatchetError> {
    let outer = parse_offline_envelope(bytes)?;
    let ctx = offline_seal_context(&outer.dest_hash);
    let x_ss = me.diffie_hellman(&outer.eph_x25519_pub);
    // `X25519-LOW-ORDER-UNCHECKED`: the sender's ephemeral point came from
    // the wire together with the envelope.
    if !min_identity::x25519_shared_is_contributory(&x_ss) {
        return Err(RatchetError::DegenerateX25519);
    }
    let key = offline_seal_recover_from_dh(recipient_mlkem_dk, &x_ss, &outer.mlkem_ct, &ctx)?;
    let aad = build_aad(&outer.eph_x25519_pub, &outer.mlkem_ct);
    let body = aead::open(&key, &aad, outer.aead_wire)
        .map_err(|e: AeadError| RatchetError::OfflineEnvelope(format!("aead open: {e}")))?;
    Ok(opened(&outer, &key[..], body))
}

/// `PREKEY-ROTATION` S1: the same opening, but BOTH private halves are passed
/// explicitly — from the rotated slot ([`crate::prekey_rotation`]), not from the identity.
///
/// The difference from [`open_offline_envelope`] is exactly one and it is principled: there the
/// X25519 half is taken from `PrivateIdentity` (the long-term enc key, the same
/// as in the address equation), so it cannot rotate. Here
/// X25519 is the slot's key, and after the slot is erased both halves of the hybrid disappear
/// together. Rotating only the ML-KEM half would have left forward secrecy
/// hanging on a single primitive.
///
/// The function is **a probe**: the caller iterates over the live slots, and "not this slot"
/// here is the normal outcome, not an incident.
pub fn open_offline_envelope_with_keys(
    recipient_x25519_priv: &X25519Secret,
    recipient_mlkem_dk: &OfflineDecapKey,
    bytes: &[u8],
) -> Result<([u8; DEST_HASH_LEN], Vec<u8>), RatchetError> {
    open_offline_envelope_with_keys_keyed(recipient_x25519_priv, recipient_mlkem_dk, bytes)
        .map(|o| (o.dest_hash, o.body))
}

/// [`open_offline_envelope_with_keys`] with the delete key of a mailbox
/// envelope.
pub fn open_offline_envelope_with_keys_keyed(
    recipient_x25519_priv: &X25519Secret,
    recipient_mlkem_dk: &OfflineDecapKey,
    bytes: &[u8],
) -> Result<OpenedEnvelope, RatchetError> {
    let outer = parse_offline_envelope(bytes)?;
    let ctx = offline_seal_context(&outer.dest_hash);
    // The low-order check of the ephemeral point lives inside `offline_seal_recover`.
    let key = offline_seal_recover(
        recipient_mlkem_dk,
        recipient_x25519_priv,
        &outer.eph_x25519_pub,
        &outer.mlkem_ct,
        &ctx,
    )?;
    let aad = build_aad(&outer.eph_x25519_pub, &outer.mlkem_ct);
    let body = aead::open(&key, &aad, outer.aead_wire)
        .map_err(|e: AeadError| RatchetError::OfflineEnvelope(format!("aead open: {e}")))?;
    Ok(opened(&outer, &key[..], body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqxdh::derive_static_mlkem_from_seed;
    use min_identity::ADDRESS_LEN;

    /// The real recipient: one `PrivateIdentity` gives both the long-term X25519
    /// (enc key) and the deterministic static ML-KEM pre-key.
    fn recipient() -> (
        PrivateIdentity,
        OfflineDecapKey,
        [u8; MLKEM1024_EK_LEN],
        [u8; 32],
        [u8; DEST_HASH_LEN],
    ) {
        let id = PrivateIdentity::from_seeds([0x11u8; 32], [0x22u8; 32]);
        let seed = id.mlkem_derivation_seed();
        let (dk, ek) = derive_static_mlkem_from_seed(&seed);
        let x_pub = id.public().encryption_pub_bytes();
        (id, dk, ek, x_pub, [0xAB; ADDRESS_LEN])
    }

    /// TASK-594: an envelope filed under a mailbox address opens for the
    /// recipient like an addressed one, stamped or not, and its stamped twin
    /// is the same body under the next version.
    #[test]
    fn a_mailbox_envelope_opens_for_the_recipient() {
        let (id, dk, ek, x_pub, _) = recipient();
        let mailbox = [0x7C; ADDRESS_LEN];
        for stamped in [false, true] {
            let mut env =
                seal_mailbox_envelope(&mailbox, &x_pub, &ek, b"in a mailbox", stamped).unwrap();
            if stamped {
                env.extend_from_slice(&[0xEE; ENVELOPE_STAMP_LEN]);
            }
            let outer = min_crypto::propagation::parse_envelope_outer(&env).unwrap();
            assert!(outer.mailbox);
            assert_eq!(outer.dest_hash, mailbox);
            assert!(is_offline_envelope_version(env[1]));
            let (filed_under, plain) = open_offline_envelope(&id, &dk, &env).expect("open");
            assert_eq!(filed_under, mailbox);
            assert_eq!(plain, b"in a mailbox");
        }
        let plain = seal_mailbox_envelope(&mailbox, &x_pub, &ek, b"x", false).unwrap();
        let twin = stamped_body_of(&plain).expect("a mailbox envelope has a stamped twin");
        assert_eq!(twin[1], OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED);
        assert_eq!(twin[2..], plain[2..]);
        assert!(stamped_body_of(&twin).is_none());
    }

    /// TASK-618: the recipient who opens a mailbox envelope holds the key
    /// whose commitment the storage node reads from it, stamped or not. A
    /// stranger's envelope gives another key; an addressed one gives none.
    #[test]
    fn the_recipient_holds_the_key_the_node_reads_the_commitment_of() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let mailbox = [0x7C; ADDRESS_LEN];
        let mut keys = Vec::new();
        for stamped in [false, true] {
            let mut env = seal_mailbox_envelope(&mailbox, &x_pub, &ek, b"m", stamped).unwrap();
            if stamped {
                env.extend_from_slice(&[0xEE; ENVELOPE_STAMP_LEN]);
            }
            let outer = min_crypto::propagation::parse_envelope_outer(&env).unwrap();
            let opened = open_offline_envelope_keyed(&id, &dk, &env).expect("open");
            assert_eq!(opened.body, b"m");
            let key = opened
                .delete_key
                .expect("a mailbox envelope has a delete key");
            assert_eq!(
                outer.delete_commit,
                Some(mailbox_delete_commit(&key)),
                "stamped={stamped}"
            );
            keys.push(key);
        }
        assert_ne!(keys[0], keys[1], "each envelope its own key");
        let addressed = seal_offline_envelope(&dh, &x_pub, &ek, b"a").unwrap();
        let opened = open_offline_envelope_keyed(&id, &dk, &addressed).expect("open");
        assert!(opened.delete_key.is_none());
    }

    #[test]
    fn seal_open_roundtrip() {
        let (id, dk, ek, x_pub, dh) = recipient();
        for body in [b"".as_ref(), b"hi".as_ref(), &[0x5Au8; 3000]] {
            let env = seal_offline_envelope(&dh, &x_pub, &ek, body).expect("seal");
            let (got_dh, plain) = open_offline_envelope(&id, &dk, &env).expect("open");
            assert_eq!(got_dh, dh);
            assert_eq!(plain, body);
        }
    }

    /// TASK-170 §3.1: an envelope sealed once for the direct leg goes to the
    /// storage node as a stamped body without being sealed again; the stamp
    /// is paid over the converted bytes and the recipient opens them.
    #[test]
    fn a_sealed_envelope_converts_to_a_stamped_body() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let env = seal_offline_envelope(&dh, &x_pub, &ek, b"carried").expect("seal");
        let mut stamped = stamped_body_of(&env).expect("a ver=3 envelope converts");
        assert_eq!(stamped[1], OFFLINE_ENVELOPE_VER_STAMPED);
        assert_eq!(stamped[2..], env[2..]);
        stamped.extend_from_slice(&[0x77; ENVELOPE_STAMP_LEN]);
        let (got_dh, plain) = open_offline_envelope(&id, &dk, &stamped).expect("open");
        assert_eq!((got_dh, plain.as_slice()), (dh, b"carried".as_ref()));
        assert!(
            stamped_body_of(&stamped).is_none(),
            "a stamped one does not"
        );
        assert!(stamped_body_of(&[PROPAGATION_ENVELOPE_PREFIX]).is_none());
    }

    #[test]
    fn wire_layout_offsets() {
        let (_id, _dk, ek, x_pub, dh) = recipient();
        let env = seal_offline_envelope(&dh, &x_pub, &ek, b"x").expect("seal");
        assert_eq!(env[0], PROPAGATION_ENVELOPE_PREFIX);
        assert_eq!(env[1], OFFLINE_ENVELOPE_VER);
        assert_eq!(&env[2..2 + DEST_HASH_LEN], &dh);
        // eph_pub right after dest_hash, then mlkem_ct, then aead_wire.
        let ct_at = OFFLINE_ENVELOPE_HEADER_LEN;
        assert_eq!(env[ct_at..ct_at + MLKEM1024_CT_LEN].len(), MLKEM1024_CT_LEN);
        assert_eq!(
            env.len(),
            OFFLINE_ENVELOPE_HEADER_LEN + MLKEM1024_CT_LEN + (1 + 24 + 1 + 16)
        );
    }

    #[test]
    fn wrong_recipient_cannot_open() {
        let (_id, _dk, ek, x_pub, dh) = recipient();
        let env = seal_offline_envelope(&dh, &x_pub, &ek, b"secret").expect("seal");
        // A foreign recipient (another identity ⇒ another X25519 AND another ML-KEM dk).
        let other = PrivateIdentity::from_seeds([0x99u8; 32], [0x88u8; 32]);
        let (other_dk, _ek2) = derive_static_mlkem_from_seed(&other.mlkem_derivation_seed());
        let err = open_offline_envelope(&other, &other_dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn tampered_mlkem_ct_breaks_open() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"binding").expect("seal");
        // Corrupting the first byte of the ML-KEM ct (offset 50).
        env[50] ^= 0xFF;
        let err = open_offline_envelope(&id, &dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn tampered_eph_pub_breaks_open() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"eph").expect("seal");
        env[18] ^= 0x01; //         env[18] ^= 0x01; // the first byte of eph_pub
        let err = open_offline_envelope(&id, &dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn tampered_aead_ct_breaks_open() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"aead").expect("seal");
        let n = env.len();
        env[n - 1] ^= 0x01; //         env[n - 1] ^= 0x01; // the last byte of the poly1305 tag
        let err = open_offline_envelope(&id, &dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn tampered_dest_hash_breaks_open() {
        // dest_hash is part of the HKDF context ⇒ a substitution gives another key ⇒ AEAD fail.
        let (id, dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"ctx-bind").expect("seal");
        env[2] ^= 0x01;
        let err = open_offline_envelope(&id, &dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn wrong_prefix_and_version_rejected() {
        let (_id, _dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"v").expect("seal");
        let mut bad_prefix = env.clone();
        bad_prefix[0] = 0xAA;
        assert!(matches!(
            parse_offline_envelope(&bad_prefix),
            Err(RatchetError::OfflineEnvelope(_))
        ));
        env[1] = 2; //         env[1] = 2; // burnt ver=2 (`PKT-F18`) — not accepted
        assert!(matches!(
            parse_offline_envelope(&env),
            Err(RatchetError::OfflineEnvelope(_))
        ));
    }

    #[test]
    fn too_short_rejected() {
        assert!(matches!(
            parse_offline_envelope(&[PROPAGATION_ENVELOPE_PREFIX, OFFLINE_ENVELOPE_VER, 0, 0]),
            Err(RatchetError::OfflineEnvelope(_))
        ));
    }
    /// The canonical low-order point of Curve25519 (order 8) — the same
    /// list as in libsodium. X25519 with it gives 32 zeros for ANY secret.
    const LOW_ORDER_X25519: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];

    /// `X25519-LOW-ORDER-UNCHECKED`: the ephemeral point of the envelope is replaced with a
    /// low-order one ⇒ the X25519 half of the hybrid degenerates to zeros, and its
    /// contribution vanishes. We reject BEFORE key derivation, with its own error,
    /// not as a "tag mismatch": the cause is different, and the two must be told apart.
    #[test]
    fn degenerate_ephemeral_point_is_refused() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let env = seal_offline_envelope(&dh, &x_pub, &ek, b"secret").expect("seal");
        // Control arm: an untouched envelope in this same scene opens.
        open_offline_envelope(&id, &dk, &env).expect("honest envelope must open");

        let mut forged = env.clone();
        let eph_at = OFFLINE_ENVELOPE_HEADER_LEN - 32;
        forged[eph_at..eph_at + 32].copy_from_slice(&LOW_ORDER_X25519);
        // Evidence of execution: the scene is that one — the recipient's DH really is zero.
        assert_eq!(
            id.diffie_hellman(&LOW_ORDER_X25519),
            [0u8; 32],
            "point does not degenerate the DH — the test measures the wrong thing"
        );

        let err = open_offline_envelope(&id, &dk, &forged).unwrap_err();
        assert!(
            matches!(err, RatchetError::DegenerateX25519),
            "expected DegenerateX25519, got {err:?}"
        );
    }
}
