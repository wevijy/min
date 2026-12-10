// SPDX-License-Identifier: Apache-2.0
//! base-1 golden: BIP39 24-word vectors — byte-exact against EXTERNAL
//! reference Trezor/BIP39-spec vectors (256-bit, passphrase-less encoding).
//! Non-circular: the input (entropy↔phrase) is pinned by an external source, not by our
//! first run. HKDF derivation (our domain, not wire) is checked by
//! property invariants (determinism, domain separation, distinctness) —
//! the "transcribed-invariant" pattern, as with the project's other internal codecs.
//! TASK-689: the derived keys are pinned as hex in `identity_derivation_golden.rs`.
//!
//! TASK-390: the recovery phrase is 24 words only. A valid 12-word BIP39
//! phrase is refused with a word-count error, never decoded.

use min_identity::mnemonic::{
    derive_seeds, entropy_to_phrase, generate_entropy, phrase_to_entropy, MnemonicError,
    PHRASE_ENTROPY_LEN, PHRASE_WORDS,
};
use min_identity::PrivateIdentity;

/// Reference BIP39 256-bit vectors (Trezor `vectors.json`, English wordlist).
/// (entropy_hex, mnemonic) — widely reproduced spec vectors.
const TREZOR_256: &[(&str, &str)] = &[
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
    ),
    (
        "8080808080808080808080808080808080808080808080808080808080808080",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
    ),
];

/// Valid 12-word (128-bit) Trezor vectors. They pass the BIP39 checksum,
/// so a refusal of these is a refusal by length, not by garbage.
const TREZOR_128: &[&str] = &[
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
];

fn entropy32(hex_str: &str) -> [u8; PHRASE_ENTROPY_LEN] {
    let v = hex::decode(hex_str).expect("valid hex");
    let mut a = [0u8; PHRASE_ENTROPY_LEN];
    a.copy_from_slice(&v);
    a
}

#[test]
fn phrase_shape_is_24_words_of_256_bits() {
    assert_eq!(PHRASE_ENTROPY_LEN, 32);
    assert_eq!(PHRASE_WORDS, 24);
}

#[test]
fn entropy_to_phrase_byte_exact_vs_trezor() {
    for (hex_str, expected) in TREZOR_256 {
        let got = entropy_to_phrase(&entropy32(hex_str));
        assert_eq!(&got, expected, "entropy {hex_str} → mnemonic mismatch");
    }
}

#[test]
fn phrase_to_entropy_byte_exact_vs_trezor() {
    for (hex_str, phrase) in TREZOR_256 {
        let got = phrase_to_entropy(phrase).expect("valid BIP39 phrase");
        assert_eq!(*got, entropy32(hex_str), "phrase → entropy mismatch");
    }
}

#[test]
fn roundtrip_entropy_phrase_entropy() {
    for (hex_str, _) in TREZOR_256 {
        let e = entropy32(hex_str);
        let got = phrase_to_entropy(&entropy_to_phrase(&e)).unwrap();
        assert_eq!(*got, e);
    }
}

#[test]
fn twelve_word_phrase_is_refused_by_word_count() {
    for phrase in TREZOR_128 {
        match phrase_to_entropy(phrase) {
            Err(MnemonicError::WrongWordCount(12)) => {}
            other => panic!("12-word phrase must be refused by count, got {other:?}"),
        }
        let Err(err) = PrivateIdentity::from_mnemonic(phrase) else {
            panic!("12-word phrase must not restore an identity");
        };
        let text = err.to_string();
        assert!(
            text.contains("24") && text.contains("12"),
            "error must name both lengths: {text}"
        );
    }
}

#[test]
fn other_word_counts_are_refused_by_count() {
    let words: Vec<&str> = TREZOR_256[0].1.split_whitespace().collect();
    for n in [1usize, 18, 23, 25] {
        let phrase = (0..n)
            .map(|i| words[i % words.len()])
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            matches!(phrase_to_entropy(&phrase), Err(MnemonicError::WrongWordCount(c)) if c == n),
            "{n} words must be refused by count"
        );
    }
}

#[test]
fn wrong_checksum_rejected() {
    // Vector 1 with the last word substituted art→abandon → checksum fail.
    let bad = [["abandon"; 23].join(" "), "abandon".to_string()].join(" ");
    assert!(
        matches!(phrase_to_entropy(&bad), Err(MnemonicError::Invalid(_))),
        "bad checksum must be rejected"
    );
}

#[test]
fn garbage_phrase_rejected() {
    assert!(phrase_to_entropy("not a real bip39 mnemonic at all here ok").is_err());
    assert!(phrase_to_entropy("").is_err());
    let unknown_word = [["abandon"; 23].join(" "), "notaword".to_string()].join(" ");
    assert!(matches!(
        phrase_to_entropy(&unknown_word),
        Err(MnemonicError::Invalid(_))
    ));
}

#[test]
fn derive_seeds_deterministic_and_domain_separated() {
    for (hex_str, _) in TREZOR_256 {
        let e = entropy32(hex_str);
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
    let (sa, ea) = derive_seeds(&entropy32(TREZOR_256[0].0));
    let (sb, eb) = derive_seeds(&entropy32(TREZOR_256[3].0));
    assert_ne!(sa, sb, "different entropy → different sign_seed");
    assert_ne!(ea, eb, "different entropy → different enc_seed");
}

#[test]
fn from_mnemonic_deterministic_identity() {
    // One phrase → a stable identity hash; different phrases → different ones.
    let p0 = TREZOR_256[0].1;
    let p1 = TREZOR_256[1].1;
    let a = PrivateIdentity::from_mnemonic(p0).unwrap();
    let b = PrivateIdentity::from_mnemonic(p0).unwrap();
    let c = PrivateIdentity::from_mnemonic(p1).unwrap();
    assert_eq!(a.hash(), b.hash(), "same phrase → same identity");
    assert_ne!(a.hash(), c.hash(), "different phrase → different identity");
    assert!(PrivateIdentity::from_mnemonic("garbage garbage").is_err());
}

#[test]
fn generate_with_mnemonic_roundtrips_24_words() {
    let (id, phrase) = PrivateIdentity::generate_with_mnemonic();
    assert_eq!(phrase.split_whitespace().count(), PHRASE_WORDS);
    let restored = PrivateIdentity::from_mnemonic(&phrase).expect("freshly generated phrase valid");
    assert_eq!(
        id.hash(),
        restored.hash(),
        "generated identity must restore byte-identically from its mnemonic"
    );
}

#[test]
fn generate_entropy_is_fresh() {
    assert_ne!(
        generate_entropy(),
        generate_entropy(),
        "OS CSPRNG must not repeat (probabilistically)"
    );
}
