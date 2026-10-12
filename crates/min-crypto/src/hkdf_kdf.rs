// SPDX-License-Identifier: Apache-2.0
//! HKDF-SHA256, equivalent to `RNS/Cryptography/HKDF.py` in semantics.
//!
//! - `salt = None | empty` → 32 zero bytes.
//! - `context = None` → empty info; RNS hkdf treats it the same as `b""`
//!   (checked by a round-trip test: None vs b"" → identical output).

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Derive `length` bytes from `input_keying_material` with HKDF-SHA256;
/// `salt` and `info` follow the RNS semantics described in the module doc.
pub fn derive(
    input_keying_material: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    length: usize,
) -> Vec<u8> {
    // Emulate the RNS hkdf semantics: an empty salt → 32 zero bytes.
    let zero_salt = [0u8; 32];
    let salt_slice: &[u8] = match salt {
        Some(s) if !s.is_empty() => s,
        _ => &zero_salt,
    };
    let hk = Hkdf::<Sha256>::new(Some(salt_slice), input_keying_material);
    let mut out = vec![0u8; length];
    hk.expand(info, &mut out).expect("HKDF expand length valid");
    out
}

/// [`derive`] with a length known at compile time: the result goes immediately
/// into a fixed array in [`Zeroizing`], without an intermediate `Vec`.
///
/// Before this, six call sites repeated the dance "derive → Vec → copy_from_slice →
/// (sometimes) zeroize", and wiping depended on the author's attention at every
/// site. Here it is a property of the type.
pub fn derive_array<const N: usize>(
    input_keying_material: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
) -> Zeroizing<[u8; N]> {
    let zero_salt = [0u8; 32];
    let salt_slice: &[u8] = match salt {
        Some(s) if !s.is_empty() => s,
        _ => &zero_salt,
    };
    let hk = Hkdf::<Sha256>::new(Some(salt_slice), input_keying_material);
    let mut out = Zeroizing::new([0u8; N]);
    hk.expand(info, &mut out[..])
        .expect("HKDF expand length valid");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_info_works() {
        let out = derive(&[0u8; 32], Some(&[1u8; 16]), &[], 64);
        assert_eq!(out.len(), 64);
    }

    #[test]
    fn deterministic_for_same_inputs() {
        let a = derive(&[1u8; 32], Some(&[2u8; 16]), b"", 64);
        let b = derive(&[1u8; 32], Some(&[2u8; 16]), b"", 64);
        assert_eq!(a, b);
    }

    #[test]
    fn different_salt_gives_different_output() {
        let a = derive(&[1u8; 32], Some(&[2u8; 16]), b"", 64);
        let b = derive(&[1u8; 32], Some(&[3u8; 16]), b"", 64);
        assert_ne!(a, b);
    }

    #[test]
    fn derive_array_matches_derive() {
        let a = derive_array::<32>(&[1u8; 32], Some(&[2u8; 16]), b"info");
        let b = derive(&[1u8; 32], Some(&[2u8; 16]), b"info", 32);
        assert_eq!(&a[..], &b[..]);
    }

    #[test]
    fn no_salt_equals_zero_salt() {
        let a = derive(&[1u8; 32], None, b"", 64);
        let b = derive(&[1u8; 32], Some(&[0u8; 32]), b"", 64);
        assert_eq!(a, b);
    }
}
