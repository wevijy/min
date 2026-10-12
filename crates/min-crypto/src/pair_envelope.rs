// SPDX-License-Identifier: Apache-2.0
//! Hybrid single-packet envelope keyed by a per-pair PQ secret
//! (`plans/pq-pair-envelope.md` §4, TASK-170 stage 1).
//!
//! Wire layout:
//! ```text
//! eph_x25519_pub(32) || hint(8) || suite_tag(1) || nonce(24) || ciphertext || poly1305_tag(16)
//! ```
//! The tail from `suite_tag` is [`crate::aead::seal`] output with
//! `aad_context = eph_x25519_pub || hint`.
//!
//! Key schedule:
//! ```text
//! x_ss     = X25519(eph, recipient identity x25519)
//! hint     = pair_id XOR HKDF(x_ss, info = "min-pair-hint-v1", L = 8)
//! pair_key = HKDF(pair_seed, info = "min-pair-key-v1", L = 32)
//! key      = HKDF(x_ss || pair_key, salt = recipient identity hash,
//!                 info = "min-pair-envelope-v1" || pair_id, L = 32)
//! ```
//! The key needs both halves: a fresh X25519 exchange per envelope and the
//! pair seed, which travelled once under ML-KEM-1024. Breaking X25519 alone
//! yields `x_ss` but not `pair_key`.

use min_identity::{PrivateIdentity, PublicIdentity};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, AeadError, AEAD_MIN_WIRE_LEN, AEAD_NONCE_LEN};
use crate::hkdf_kdf::derive_array;
use crate::suite::CryptoSuite;

/// Length of the secret a sender hands to one recipient.
pub const PAIR_SEED_LEN: usize = 32;
/// Length of the public pair identifier, and of the masked hint on the wire.
pub const PAIR_ID_LEN: usize = 8;
const EPHEMERAL_PUB_LEN: usize = min_identity::X25519_PUB_LEN;
const HEADER_LEN: usize = EPHEMERAL_PUB_LEN + PAIR_ID_LEN;
/// Bytes the envelope adds on top of the plaintext.
pub const PAIR_ENVELOPE_OVERHEAD: usize = HEADER_LEN + AEAD_MIN_WIRE_LEN;
const SUITE: CryptoSuite = CryptoSuite::XChaChaPqHybrid;
const PAIR_ID_INFO: &[u8] = b"min-pair-id-v1";
const HINT_MASK_INFO: &[u8] = b"min-pair-hint-v1";
const PAIR_KEY_INFO: &[u8] = b"min-pair-key-v1";
const ENVELOPE_KEY_INFO: &[u8] = b"min-pair-envelope-v1";
const PAIR_ACK_INFO: &[u8] = b"min-pair-ack-v1";
const PAIR_ALIVE_INFO: &[u8] = b"min-pair-alive-v1";

/// Why [`open`] rejected an envelope.
#[derive(Debug, Error)]
pub enum PairEnvelopeError {
    /// The envelope is shorter than [`PAIR_ENVELOPE_OVERHEAD`].
    #[error("pair envelope too short: {got} bytes (minimum {min})")]
    TooShort {
        /// Length of the envelope received, in bytes.
        got: usize,
        /// Smallest valid envelope length, in bytes.
        min: usize,
    },
    /// The sender's ephemeral point is low-order, so the exchange yields a
    /// secret any observer can compute. Refused before any key is derived.
    #[error("X25519 exchange is non-contributory")]
    NonContributoryDh,
    /// The unmasked hint names no pair the receiver holds.
    #[error("no pair with id {}", hex::encode(pair_id))]
    UnknownPair {
        /// The unmasked pair id from the hint.
        pair_id: [u8; PAIR_ID_LEN],
    },
    /// The inner AEAD wire did not open: wrong pair key, tampering, or a
    /// rejected suite tag.
    #[error("aead open failed: {0}")]
    Aead(#[from] AeadError),
}

/// An opened envelope: which pair it came under, and its plaintext.
#[derive(Debug)]
pub struct OpenedPairEnvelope {
    /// Id of the pair whose seed opened the envelope, see [`pair_id`].
    pub pair_id: [u8; PAIR_ID_LEN],
    /// The decrypted payload.
    pub plaintext: Vec<u8>,
}

/// Public identifier of the pair keyed by `pair_seed`.
pub fn pair_id(pair_seed: &[u8; PAIR_SEED_LEN]) -> [u8; PAIR_ID_LEN] {
    *derive_array::<PAIR_ID_LEN>(pair_seed, None, PAIR_ID_INFO)
}

/// Seal `plaintext` to `recipient` under the pair keyed by `pair_seed`.
pub fn seal(
    recipient: &PublicIdentity,
    pair_seed: &[u8; PAIR_SEED_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut seed = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut seed);
    let ephemeral_priv = StaticSecret::from(seed);
    seed.zeroize();
    let eph = *X25519Pub::from(&ephemeral_priv).as_bytes();

    let peer_pub = X25519Pub::from(recipient.encryption_pub_bytes());
    let x_ss = Zeroizing::new(*ephemeral_priv.diffie_hellman(&peer_pub).as_bytes());

    let id = pair_id(pair_seed);
    let mut header = [0u8; HEADER_LEN];
    header[..EPHEMERAL_PUB_LEN].copy_from_slice(&eph);
    header[EPHEMERAL_PUB_LEN..].copy_from_slice(&mask_hint(&x_ss, &id));

    let key = envelope_key(&x_ss, pair_seed, &id, &recipient.hash());
    let wire = aead::seal(SUITE, &key, &header, plaintext);

    let mut out = Vec::with_capacity(HEADER_LEN + wire.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&wire);
    out
}

/// Open an envelope addressed to `my_identity`. `seed_for` maps the unmasked
/// pair id to the stored seed; it is called at most once, and only after the
/// exchange proved contributory.
pub fn open<F>(
    my_identity: &PrivateIdentity,
    envelope: &[u8],
    seed_for: F,
) -> Result<OpenedPairEnvelope, PairEnvelopeError>
where
    F: FnOnce(&[u8; PAIR_ID_LEN]) -> Option<Zeroizing<[u8; PAIR_SEED_LEN]>>,
{
    if envelope.len() < PAIR_ENVELOPE_OVERHEAD {
        return Err(PairEnvelopeError::TooShort {
            got: envelope.len(),
            min: PAIR_ENVELOPE_OVERHEAD,
        });
    }
    let (header, wire) = envelope.split_at(HEADER_LEN);
    let mut eph = [0u8; EPHEMERAL_PUB_LEN];
    eph.copy_from_slice(&header[..EPHEMERAL_PUB_LEN]);

    let x_ss = Zeroizing::new(my_identity.diffie_hellman(&eph));
    // The eph point comes off the wire; a low-order one makes x_ss public.
    if !min_identity::x25519_shared_is_contributory(&x_ss) {
        return Err(PairEnvelopeError::NonContributoryDh);
    }

    let mut hint = [0u8; PAIR_ID_LEN];
    hint.copy_from_slice(&header[EPHEMERAL_PUB_LEN..]);
    // XOR with the same mask both hides and reveals the id.
    let id = mask_hint(&x_ss, &hint);
    let pair_seed = seed_for(&id).ok_or(PairEnvelopeError::UnknownPair { pair_id: id })?;

    let key = envelope_key(&x_ss, &pair_seed, &id, &my_identity.hash());
    let plaintext = aead::open(&key, header, wire)?;
    Ok(OpenedPairEnvelope {
        pair_id: id,
        plaintext,
    })
}

/// Length of a pair acknowledgement: `pair_id(8) || tag(16)`.
pub const PAIR_ACK_LEN: usize = PAIR_ID_LEN + PAIR_ACK_TAG_LEN;
const PAIR_ACK_TAG_LEN: usize = 16;

/// The acknowledgement the recipient sends once it holds the pair: the pair
/// id and a MAC under the seed. It carries no secret, and cannot be forged
/// without the seed.
pub fn pair_ack(pair_seed: &[u8; PAIR_SEED_LEN]) -> [u8; PAIR_ACK_LEN] {
    let tag = derive_array::<PAIR_ACK_TAG_LEN>(pair_seed, None, PAIR_ACK_INFO);
    let mut ack = [0u8; PAIR_ACK_LEN];
    ack[..PAIR_ID_LEN].copy_from_slice(&pair_id(pair_seed));
    ack[PAIR_ID_LEN..].copy_from_slice(&tag[..]);
    ack
}

/// Whether `ack` acknowledges the pair keyed by `pair_seed`, in constant time.
pub fn pair_ack_matches(ack: &[u8], pair_seed: &[u8; PAIR_SEED_LEN]) -> bool {
    // Length is public; only the content comparison needs constant time.
    ack.len() == PAIR_ACK_LEN && bool::from(ack.ct_eq(&pair_ack(pair_seed)))
}

/// TASK-236: the receipt a recipient sends when it opened a transfer on
/// its SPK `spk` but cannot take the pair yet — it cannot check the sender,
/// or refused the pair. It says the SPK lives and confirms no pair: the
/// pair id and a MAC under the seed, salted with `spk`, as long as an ack
/// so a relay cannot tell the two apart.
pub fn pair_alive(pair_seed: &[u8; PAIR_SEED_LEN], spk: &[u8; 32]) -> [u8; PAIR_ACK_LEN] {
    let tag = derive_array::<PAIR_ACK_TAG_LEN>(pair_seed, Some(spk), PAIR_ALIVE_INFO);
    let mut receipt = [0u8; PAIR_ACK_LEN];
    receipt[..PAIR_ID_LEN].copy_from_slice(&pair_id(pair_seed));
    receipt[PAIR_ID_LEN..].copy_from_slice(&tag[..]);
    receipt
}

/// Whether `receipt` says the transfer under `pair_seed` opened on `spk`,
/// in constant time.
pub fn pair_alive_matches(receipt: &[u8], pair_seed: &[u8; PAIR_SEED_LEN], spk: &[u8; 32]) -> bool {
    receipt.len() == PAIR_ACK_LEN && bool::from(receipt.ct_eq(&pair_alive(pair_seed, spk)))
}

/// Seed equality in constant time: a repeated transfer under a known pair id
/// is a re-ack only if the seed matches.
pub fn pair_seeds_equal(a: &[u8; PAIR_SEED_LEN], b: &[u8; PAIR_SEED_LEN]) -> bool {
    bool::from(a.ct_eq(b))
}

/// The 24-byte AEAD nonce of an envelope, without opening it: the replay
/// cache keys on it. `None` if the buffer is too short to hold one.
pub fn pair_nonce_of(envelope: &[u8]) -> Option<[u8; AEAD_NONCE_LEN]> {
    aead::nonce_of(envelope.get(HEADER_LEN..)?)
}

/// The sender's ephemeral X25519 point of an envelope, fresh per envelope and
/// bound into its AEAD: the pair's record of what it opened keys on it
/// (TASK-224). `None` if the buffer is too short to hold one.
pub fn pair_ephemeral_of(envelope: &[u8]) -> Option<[u8; EPHEMERAL_PUB_LEN]> {
    envelope.get(..EPHEMERAL_PUB_LEN)?.try_into().ok()
}

/// `value XOR HKDF(x_ss, "min-pair-hint-v1")`: masks a pair id into a hint,
/// and unmasks a hint back into the id.
fn mask_hint(x_ss: &[u8; 32], value: &[u8; PAIR_ID_LEN]) -> [u8; PAIR_ID_LEN] {
    let mask = derive_array::<PAIR_ID_LEN>(x_ss, None, HINT_MASK_INFO);
    let mut out = *value;
    out.iter_mut().zip(mask.iter()).for_each(|(b, m)| *b ^= m);
    out
}

fn envelope_key(
    x_ss: &[u8; 32],
    pair_seed: &[u8; PAIR_SEED_LEN],
    pair_id: &[u8; PAIR_ID_LEN],
    recipient_hash: &[u8],
) -> Zeroizing<[u8; 32]> {
    let pair_key = derive_array::<32>(pair_seed, None, PAIR_KEY_INFO);
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x_ss);
    ikm[32..].copy_from_slice(&pair_key[..]);
    let mut info = [0u8; ENVELOPE_KEY_INFO.len() + PAIR_ID_LEN];
    info[..ENVELOPE_KEY_INFO.len()].copy_from_slice(ENVELOPE_KEY_INFO);
    info[ENVELOPE_KEY_INFO.len()..].copy_from_slice(pair_id);
    derive_array::<32>(&ikm[..], Some(recipient_hash), &info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead;
    use crate::hkdf_kdf::derive_array;

    const SEED: [u8; PAIR_SEED_LEN] = [0x5A; PAIR_SEED_LEN];
    const OTHER_SEED: [u8; PAIR_SEED_LEN] = [0xA5; PAIR_SEED_LEN];

    /// A receiver that holds exactly one pair.
    fn holding(
        seed: [u8; PAIR_SEED_LEN],
    ) -> impl FnOnce(&[u8; PAIR_ID_LEN]) -> Option<Zeroizing<[u8; PAIR_SEED_LEN]>> {
        move |id| (*id == pair_id(&seed)).then(|| Zeroizing::new(seed))
    }

    /// A receiver that hands out `seed` whatever the id: isolates the AEAD
    /// binding from the pair lookup.
    fn permissive(
        seed: [u8; PAIR_SEED_LEN],
    ) -> impl FnOnce(&[u8; PAIR_ID_LEN]) -> Option<Zeroizing<[u8; PAIR_SEED_LEN]>> {
        move |_| Some(Zeroizing::new(seed))
    }

    #[test]
    fn roundtrip_names_the_pair() {
        let bob = PrivateIdentity::generate();
        for plain in [b"".as_ref(), b"a".as_ref(), &[0xABu8; 300]] {
            let envelope = seal(&bob.public(), &SEED, plain);
            let opened = open(&bob, &envelope, holding(SEED)).unwrap();
            assert_eq!(opened.plaintext, plain);
            assert_eq!(opened.pair_id, pair_id(&SEED));
        }
    }

    #[test]
    fn overhead_is_81_bytes() {
        assert_eq!(PAIR_ENVELOPE_OVERHEAD, 81);
        let bob = PrivateIdentity::generate();
        for len in [0usize, 1, 55, 300] {
            let envelope = seal(&bob.public(), &SEED, &vec![7u8; len]);
            assert_eq!(envelope.len(), PAIR_ENVELOPE_OVERHEAD + len);
        }
    }

    /// Conformance with the spec formula, recomputed here from the HKDF
    /// primitive rather than through the module's own helpers.
    #[test]
    fn wire_matches_the_spec_key_schedule() {
        let bob = PrivateIdentity::generate();
        let envelope = seal(&bob.public(), &SEED, b"spec");

        let mut eph = [0u8; 32];
        eph.copy_from_slice(&envelope[..32]);
        let x_ss = bob.diffie_hellman(&eph);

        let id = derive_array::<8>(&SEED, None, b"min-pair-id-v1");
        let mask = derive_array::<8>(&x_ss, None, b"min-pair-hint-v1");
        let hint: Vec<u8> = id.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect();
        assert_eq!(&envelope[32..40], &hint[..], "hint = pair_id XOR mask");

        let pair_key = derive_array::<32>(&SEED, None, b"min-pair-key-v1");
        let mut ikm = x_ss.to_vec();
        ikm.extend_from_slice(&pair_key[..]);
        let mut info = b"min-pair-envelope-v1".to_vec();
        info.extend_from_slice(&id[..]);
        let key = derive_array::<32>(&ikm, Some(&bob.hash()), &info);

        let aad_context = &envelope[..40];
        let plain = aead::open(&key, aad_context, &envelope[40..]).unwrap();
        assert_eq!(plain, b"spec");
        assert_eq!(pair_id(&SEED), *id);
    }

    #[test]
    fn hint_is_fresh_per_envelope() {
        let bob = PrivateIdentity::generate();
        let a = seal(&bob.public(), &SEED, b"same");
        let b = seal(&bob.public(), &SEED, b"same");
        assert_ne!(&a[32..40], &b[32..40]);
        assert_ne!(&a[32..40], &pair_id(&SEED)[..], "the id is never in clear");
    }

    #[test]
    fn a_flipped_hint_bit_is_refused() {
        let bob = PrivateIdentity::generate();
        let mut envelope = seal(&bob.public(), &SEED, b"x");
        envelope[35] ^= 0x01;
        assert!(matches!(
            open(&bob, &envelope, holding(SEED)),
            Err(PairEnvelopeError::UnknownPair { .. })
        ));
        // The hint is bound into the key even if the lookup ignores the id.
        assert!(matches!(
            open(&bob, &envelope, permissive(SEED)),
            Err(PairEnvelopeError::Aead(AeadError::Decrypt))
        ));
    }

    #[test]
    fn a_flipped_eph_bit_is_refused() {
        let bob = PrivateIdentity::generate();
        let mut envelope = seal(&bob.public(), &SEED, b"x");
        envelope[3] ^= 0x01;
        assert!(open(&bob, &envelope, holding(SEED)).is_err());
        assert!(matches!(
            open(&bob, &envelope, permissive(SEED)),
            Err(PairEnvelopeError::Aead(_)) | Err(PairEnvelopeError::NonContributoryDh)
        ));
    }

    #[test]
    fn a_flipped_tag_bit_is_refused() {
        let bob = PrivateIdentity::generate();
        let mut envelope = seal(&bob.public(), &SEED, b"x");
        let last = envelope.len() - 1;
        envelope[last] ^= 0x01;
        assert!(matches!(
            open(&bob, &envelope, holding(SEED)),
            Err(PairEnvelopeError::Aead(AeadError::Decrypt))
        ));
    }

    /// The recipient's own X25519 secret is not enough: without the pair
    /// seed the envelope stays shut. This is the post-quantum half.
    #[test]
    fn the_right_exchange_with_a_wrong_seed_is_refused() {
        let bob = PrivateIdentity::generate();
        let envelope = seal(&bob.public(), &SEED, b"x");
        assert!(matches!(
            open(&bob, &envelope, permissive(OTHER_SEED)),
            Err(PairEnvelopeError::Aead(AeadError::Decrypt))
        ));
    }

    #[test]
    fn another_recipient_finds_no_pair() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let envelope = seal(&alice.public(), &SEED, b"x");
        assert!(matches!(
            open(&bob, &envelope, holding(SEED)),
            Err(PairEnvelopeError::UnknownPair { .. })
        ));
    }

    #[test]
    fn a_low_order_point_is_refused_before_the_lookup() {
        // Order 8, canonical point (same list as libsodium).
        const LOW_ORDER: [u8; 32] = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        let bob = PrivateIdentity::generate();
        assert_eq!(
            bob.diffie_hellman(&LOW_ORDER),
            [0u8; 32],
            "scene: DH degenerates"
        );
        let mut envelope = seal(&bob.public(), &SEED, b"x");
        envelope[..32].copy_from_slice(&LOW_ORDER);
        let mut looked_up = false;
        let err = open(&bob, &envelope, |_| {
            looked_up = true;
            Some(Zeroizing::new(SEED))
        })
        .unwrap_err();
        assert!(
            matches!(err, PairEnvelopeError::NonContributoryDh),
            "{err:?}"
        );
        assert!(!looked_up, "no lookup on a degenerate exchange");
    }

    #[test]
    fn a_short_envelope_is_refused() {
        let bob = PrivateIdentity::generate();
        let err = open(&bob, &[0u8; PAIR_ENVELOPE_OVERHEAD - 1], holding(SEED)).unwrap_err();
        assert!(matches!(err, PairEnvelopeError::TooShort { .. }), "{err:?}");
    }

    #[test]
    fn pair_ids_differ_per_seed_and_repeat_per_seed() {
        assert_eq!(pair_id(&SEED), pair_id(&SEED));
        assert_ne!(pair_id(&SEED), pair_id(&OTHER_SEED));
    }

    /// The nonce offset is checked by behaviour: corrupting the bytes at
    /// the returned offset must break the envelope, and the slice must be
    /// what sits after `eph || hint || suite_tag`.
    #[test]
    fn pair_nonce_points_at_the_real_nonce() {
        let bob = PrivateIdentity::generate();
        let mut envelope = seal(&bob.public(), &SEED, b"payload");
        let again = seal(&bob.public(), &SEED, b"payload");
        let nonce = pair_nonce_of(&envelope).expect("nonce");
        assert_eq!(pair_nonce_of(&envelope), Some(nonce), "stable per envelope");
        assert_ne!(pair_nonce_of(&again), Some(nonce), "unique per seal");

        let start = HEADER_LEN + 1;
        assert_eq!(&envelope[start..start + AEAD_NONCE_LEN], &nonce[..]);
        envelope[start] ^= 0x01;
        assert!(open(&bob, &envelope, holding(SEED)).is_err());
    }

    #[test]
    fn pair_nonce_of_a_short_buffer_is_none() {
        assert!(pair_nonce_of(&[]).is_none());
        assert!(pair_nonce_of(&[0u8; HEADER_LEN + AEAD_NONCE_LEN]).is_none());
        assert!(pair_nonce_of(&[0u8; HEADER_LEN + 1 + AEAD_NONCE_LEN]).is_some());
    }

    #[test]
    fn ack_names_the_pair_and_matches_only_its_seed() {
        let ack = pair_ack(&SEED);
        assert_eq!(ack.len(), 24);
        assert_eq!(&ack[..PAIR_ID_LEN], &pair_id(&SEED)[..]);
        assert!(pair_ack_matches(&ack, &SEED));
        assert!(!pair_ack_matches(&ack, &OTHER_SEED));
        let tag = derive_array::<16>(&SEED, None, b"min-pair-ack-v1");
        assert_eq!(&ack[PAIR_ID_LEN..], &tag[..], "tag = HKDF(seed, ack info)");
    }

    #[test]
    fn a_tampered_or_truncated_ack_does_not_match() {
        let ack = pair_ack(&SEED);
        for i in 0..ack.len() {
            let mut bad = ack;
            bad[i] ^= 0x01;
            assert!(!pair_ack_matches(&bad, &SEED), "byte {i}");
        }
        assert!(!pair_ack_matches(&ack[..PAIR_ACK_LEN - 1], &SEED));
        let mut long = ack.to_vec();
        long.push(0);
        assert!(!pair_ack_matches(&long, &SEED));
    }

    /// TASK-236: the receipt names the pair and the SPK that opened it, and
    /// is never an ack: same length, its own tag.
    #[test]
    fn a_receipt_names_the_pair_and_its_spk_and_is_no_ack() {
        const SPK: [u8; 32] = [0x51; 32];
        let receipt = pair_alive(&SEED, &SPK);
        assert_eq!(receipt.len(), PAIR_ACK_LEN);
        assert_eq!(&receipt[..PAIR_ID_LEN], &pair_id(&SEED)[..]);
        let tag = derive_array::<16>(&SEED, Some(&SPK), b"min-pair-alive-v1");
        assert_eq!(
            &receipt[PAIR_ID_LEN..],
            &tag[..],
            "tag = HKDF(seed, spk, alive info)"
        );
        assert!(pair_alive_matches(&receipt, &SEED, &SPK));
        assert!(
            !pair_alive_matches(&receipt, &SEED, &[0x52; 32]),
            "another SPK"
        );
        assert!(!pair_alive_matches(&receipt, &OTHER_SEED, &SPK));
        assert!(
            !pair_ack_matches(&receipt, &SEED),
            "a receipt confirms nothing"
        );
        assert!(!pair_alive_matches(&pair_ack(&SEED), &SEED, &SPK));
        assert!(!pair_alive_matches(
            &receipt[..PAIR_ACK_LEN - 1],
            &SEED,
            &SPK
        ));
    }

    #[test]
    fn seeds_compare_by_value() {
        assert!(pair_seeds_equal(&SEED, &SEED.clone()));
        assert!(!pair_seeds_equal(&SEED, &OTHER_SEED));
    }
}
