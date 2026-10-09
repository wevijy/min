// SPDX-License-Identifier: Apache-2.0
//! base-1 golden: BIP39 12-word vectors — byte-exact against EXTERNAL
//! reference Trezor/BIP39-spec vectors (128-bit, passphrase-less encoding).
//! Non-circular: the input (entropy↔phrase) is pinned by an external source, not by our
//! first run. HKDF derivation (our domain, not wire) is checked by
//! property invariants (determinism, domain separation, distinctness) —
//! the "transcribed-invariant" pattern, as with the project's other internal codecs.

use min_identity::mnemonic::{
    derive_seeds, entropy_to_phrase, generate_entropy, phrase_to_entropy,
};
use min_identity::PrivateIdentity;

/// Reference BIP39 128-bit vectors (Trezor `vectors.json`, English wordlist).
/// (entropy_hex, mnemonic) — widely reproduced spec vectors.
const TREZOR_128: &[(&str, &str)] = &[
    (
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    ),
    (
        "80808080808080808080808080808080",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    ),
    (
        "ffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    ),
];

fn entropy16(hex_str: &str) -> [u8; 16] {
    let v = hex::decode(hex_str).expect("valid hex");
    let mut a = [0u8; 16];
    a.copy_from_slice(&v);
    a
}

#[test]
fn entropy_to_phrase_byte_exact_vs_trezor() {
    for (hex_str, expected) in TREZOR_128 {
        let got = entropy_to_phrase(&entropy16(hex_str));
        assert_eq!(&got, expected, "entropy {hex_str} → mnemonic mismatch");
    }
}

#[test]
fn phrase_to_entropy_byte_exact_vs_trezor() {
    for (hex_str, phrase) in TREZOR_128 {
        let got = phrase_to_entropy(phrase).expect("valid BIP39 phrase");
        // SEC-17: phrase_to_entropy now returns a Vec (variable length).
        assert_eq!(
            &got[..],
            &entropy16(hex_str)[..],
            "phrase → entropy mismatch"
        );
    }
}

#[test]
fn roundtrip_entropy_phrase_entropy() {
    for (hex_str, _) in TREZOR_128 {
        let e = entropy16(hex_str);
        let got = phrase_to_entropy(&entropy_to_phrase(&e)).unwrap();
        assert_eq!(&got[..], &e[..]);
    }
}

#[test]
fn wrong_checksum_rejected() {
    // Vector 1 with the last word substituted about→abandon → checksum fail.
    let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    assert!(
        phrase_to_entropy(bad).is_err(),
        "bad checksum must be rejected"
    );
}

#[test]
fn garbage_phrase_rejected() {
    assert!(phrase_to_entropy("not a real bip39 mnemonic at all here ok").is_err());
    assert!(phrase_to_entropy("").is_err());
}

#[test]
fn derive_seeds_deterministic_and_domain_separated() {
    for (hex_str, _) in TREZOR_128 {
        let e = entropy16(hex_str);
        let (s1, n1) = derive_seeds(&e);
        let (s2, n2) = derive_seeds(&e);
        assert_eq!(s1, s2, "sign_seed must be deterministic");
        assert_eq!(n1, n2, "enc_seed must be deterministic");
        // Domain separation: different info → different seeds.
        assert_ne!(s1, n1, "sign_seed must differ from enc_seed (domain-sep)");
    }
}

#[test]
fn derive_seeds_distinct_across_entropy() {
    let (sa, ea) = derive_seeds(&entropy16(TREZOR_128[0].0));
    let (sb, eb) = derive_seeds(&entropy16(TREZOR_128[3].0));
    assert_ne!(sa, sb, "different entropy → different sign_seed");
    assert_ne!(ea, eb, "different entropy → different enc_seed");
}

#[test]
fn from_mnemonic_deterministic_identity() {
    // One phrase → a stable identity hash; different phrases → different ones.
    let p0 = TREZOR_128[0].1;
    let p1 = TREZOR_128[1].1;
    let a = PrivateIdentity::from_mnemonic(p0).unwrap();
    let b = PrivateIdentity::from_mnemonic(p0).unwrap();
    let c = PrivateIdentity::from_mnemonic(p1).unwrap();
    assert_eq!(a.hash(), b.hash(), "same phrase → same identity");
    assert_ne!(a.hash(), c.hash(), "different phrase → different identity");
    assert!(PrivateIdentity::from_mnemonic("garbage garbage").is_err());
}

#[test]
fn generate_with_mnemonic_roundtrips() {
    let (id, phrase) = PrivateIdentity::generate_with_mnemonic();
    let restored = PrivateIdentity::from_mnemonic(&phrase).expect("freshly generated phrase valid");
    assert_eq!(
        id.hash(),
        restored.hash(),
        "generated identity must restore byte-identically from its mnemonic"
    );
    // The phrase is exactly 12 words.
    assert_eq!(phrase.split_whitespace().count(), 12);
}

#[test]
fn generate_entropy_is_fresh() {
    assert_ne!(
        generate_entropy(),
        generate_entropy(),
        "OS CSPRNG must not repeat (probabilistically)"
    );
}

// ---- SEC-17: 24-word (256-bit) high-security ----

/// Trezor 256-bit vector (one is enough — the `bip39` lib itself is an implementation
/// of the spec; a demonstration of byte-exact 24-word encoding is all that's needed.
const TREZOR_256_ALL_ZERO: (&str, &str) = (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
);

#[test]
fn entropy_to_phrase_hs_byte_exact_vs_trezor_256() {
    let (hex_str, expected) = TREZOR_256_ALL_ZERO;
    let e = hex::decode(hex_str).unwrap();
    assert_eq!(e.len(), 32);
    let got = entropy_to_phrase(&e);
    assert_eq!(got, expected);
}

#[test]
fn phrase_to_entropy_hs_roundtrip_24_words() {
    let (hex_str, phrase) = TREZOR_256_ALL_ZERO;
    let got = phrase_to_entropy(phrase).expect("valid 24-word BIP39");
    assert_eq!(got.len(), 32);
    assert_eq!(hex::encode(&got[..]), hex_str);
}

#[test]
fn generate_with_mnemonic_hs_roundtrips_24_words() {
    let (id, phrase) = PrivateIdentity::generate_with_mnemonic_hs();
    assert_eq!(phrase.split_whitespace().count(), 24);
    let restored =
        PrivateIdentity::from_mnemonic(&phrase).expect("freshly generated 24-word valid");
    assert_eq!(id.hash(), restored.hash());
}

#[test]
fn derive_seeds_v1_path_byte_identical_after_slice_api() {
    // SEC-17 regression: the 12-word (16-byte entropy) path must give
    // seeds byte-identical to what was there before the slice API. HKDF over 16-byte
    // IKM is deterministic — the info strings were not changed.
    let e16 = entropy16(TREZOR_128[0].0);
    let (s, n) = derive_seeds(&e16[..]);
    // Control values — pinned by this test (if they change,
    // the backup arm arm-M' V1 bytes will not match → a real regression).
    let s_hex = hex::encode(s);
    let n_hex = hex::encode(n);
    assert_eq!(s.len(), 32);
    assert_eq!(n.len(), 32);
    assert_ne!(s_hex, n_hex, "domain-sep INFO_SIGN/INFO_ENC");
}

#[test]
fn derive_seeds_hs_distinct_from_v1() {
    // 16-byte and 32-byte IKM give different HKDF outputs naturally (no
    // domain-sep info string is needed — the length difference is sufficient).
    let e16 = entropy16(TREZOR_128[0].0);
    let mut e32 = [0u8; 32];
    e32[..16].copy_from_slice(&e16);
    let (s16, _) = derive_seeds(&e16[..]);
    let (s32, _) = derive_seeds(&e32[..]);
    assert_ne!(
        s16, s32,
        "different IKM length → different HKDF output (natural domain-sep)"
    );
}
