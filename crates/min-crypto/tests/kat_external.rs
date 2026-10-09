// SPDX-License-Identifier: Apache-2.0
//! Known-answer tests against references that share no code with this crate.
//!
//! Sources of the expected bytes:
//! - HKDF-SHA256: RFC 5869 Appendix A.1 and A.3, and `RNS.Cryptography.hkdf`
//!   from python-rns 1.2.5 (which also reproduces both RFC cases).
//! - Version 1 at-rest blob: `RNS.Cryptography.Token` from python-rns 1.2.5
//!   with a fixed IV, keyed by python-rns `hkdf(64, dek, salt=domain)`.
//! - XChaCha20-Poly1305: draft-irtf-cfrg-xchacha-03 Appendix A.3.1, and the
//!   Min AEAD wire built in Python from HChaCha20 (checked against the
//!   draft's section 2.2.1 vector) plus `cryptography`'s ChaCha20Poly1305.
//!
//! A change in any of these bytes means the construction drifted from the
//! reference, not that the test needs regenerating.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use min_crypto::{aead, at_rest, hkdf_kdf};

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in a KAT literal")
}

fn range(from: u8, to_exclusive: u8) -> Vec<u8> {
    (from..to_exclusive).collect()
}

#[test]
fn hkdf_rfc5869_a1() {
    let okm = hkdf_kdf::derive(
        &[0x0b; 22],
        Some(&range(0x00, 0x0d)),
        &range(0xf0, 0xfa),
        42,
    );
    assert_eq!(
        okm,
        unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
}

#[test]
fn hkdf_rfc5869_a3_absent_and_empty_salt() {
    let expected = unhex(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    );
    assert_eq!(hkdf_kdf::derive(&[0x0b; 22], None, &[], 42), expected);
    assert_eq!(hkdf_kdf::derive(&[0x0b; 22], Some(&[]), &[], 42), expected);
}

#[test]
fn hkdf_python_rns_two_blocks() {
    let okm = hkdf_kdf::derive(&range(0, 32), Some(&range(100, 116)), &[], 64);
    assert_eq!(
        okm,
        unhex(
            "ba6a73af036e4a4141bc8d294f907b5e997744ab00aaa47c9d1a07478cab45f0\
             5b5ad1a84dc838f84c88b41a85013d591766dfbdb1cc45a0cee02562bed21985"
        )
    );
}

const V1_PLAINTEXT: &[u8] = b"Min at-rest KAT: python-rns Token reference";
const V1_DEK: [u8; 32] = [0x5a; 32];
const V1_DOMAIN: &[u8] = b"min-store-blob-v1";
const V1_BLOB: &str = "4d4e4b3101a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0232cb814a2bdfa03ca578590ff42d\
                       2311ffb272bd2309e384e5e79a213ddd7569d714f1d19fc9dcfe501f15b86f162551ec9c\
                       d0fe5c378f86138bca334b0ea6fd99d29e1f57fbb3210b68681c52e2d1";

#[test]
fn at_rest_v1_opens_python_rns_token() {
    let blob = unhex(V1_BLOB);
    assert!(at_rest::is_legacy_v1(&blob));
    let opened =
        at_rest::unseal_legacy_v1(&blob, &V1_DEK, V1_DOMAIN).expect("python-rns blob opens");
    assert_eq!(opened, V1_PLAINTEXT);
}

#[test]
fn at_rest_v1_rejects_flipped_python_rns_token() {
    // Counter-arm: the same blob with one ciphertext bit flipped must fail
    // the HMAC, so the positive arm above is not vacuous.
    let mut blob = unhex(V1_BLOB);
    blob[30] ^= 0x01;
    assert!(at_rest::unseal_legacy_v1(&blob, &V1_DEK, V1_DOMAIN).is_err());
}

#[test]
fn xchacha20poly1305_draft_a31() {
    let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip \
                for the future, sunscreen would be it.";
    let key = range(0x80, 0xa0);
    let nonce = range(0x40, 0x58);
    let cipher = XChaCha20Poly1305::new(key.as_slice().try_into().expect("32-byte key"));
    let ct = cipher
        .encrypt(
            &XNonce::try_from(nonce.as_slice()).expect("24-byte nonce"),
            Payload {
                msg,
                aad: &unhex("50515253c0c1c2c3c4c5c6c7"),
            },
        )
        .expect("encrypt");
    assert_eq!(
        ct,
        unhex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
        )
    );
}

const AEAD_KEY: [u8; 32] = [0x42; 32];
const AEAD_CONTEXT: &[u8] = b"min-aead-kat";
const AEAD_WIRE: &str = "02101112131415161718191a1b1c1d1e1f2021222324252627\
                         3e806047711d708892b10acfe0b44501e0436fb750bd820c";

#[test]
fn aead_open_reference_wire() {
    let opened =
        aead::open(&AEAD_KEY, AEAD_CONTEXT, &unhex(AEAD_WIRE)).expect("reference wire opens");
    assert_eq!(opened, b"wire KAT");
}

#[test]
fn aead_reference_wire_binds_context() {
    // Counter-arm: the reference AAD includes the context, so a different
    // context must fail; otherwise the positive arm would not pin the AAD layout.
    assert!(aead::open(&AEAD_KEY, b"min-aead-kaT", &unhex(AEAD_WIRE)).is_err());
}
