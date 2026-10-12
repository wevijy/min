// SPDX-License-Identifier: Apache-2.0
//! Known-answer tests against references that share no code with this crate.
//!
//! Sources of the expected bytes:
//! - HKDF-SHA256: RFC 5869 Appendix A.1 and A.3, and `RNS.Cryptography.hkdf`
//!   from python-rns 1.2.5 (which also reproduces both RFC cases).
//! - XChaCha20-Poly1305: draft-irtf-cfrg-xchacha-03 Appendix A.3.1, and the
//!   Min AEAD wire built in Python from HChaCha20 (checked against the
//!   draft's section 2.2.1 vector) plus `cryptography`'s ChaCha20Poly1305.
//!
//! A change in any of these bytes means the construction drifted from the
//! reference, not that the test needs regenerating.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use min_crypto::{aead, hkdf_kdf};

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
