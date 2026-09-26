// SPDX-License-Identifier: Apache-2.0
//! HKDF-SHA256, эквивалентный `RNS/Cryptography/HKDF.py` по семантике.
//!
//! - `salt = None | empty` → 32 байта нулей.
//! - `context = None` → пустой info, RNS hkdf трактует одинаково с `b""`
//!   (проверено round-trip-тестом None vs b"" → identical output).

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub fn derive(
    input_keying_material: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    length: usize,
) -> Vec<u8> {
    // Эмулируем семантику RNS hkdf: пустой salt → 32 нулевых байта.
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

/// [`derive`] с длиной, известной на этапе компиляции: результат сразу
/// фиксированным массивом в [`Zeroizing`], без промежуточного `Vec`.
///
/// До этого шесть сайтов повторяли танец «derive → Vec → copy_from_slice →
/// (иногда) zeroize», и зануление держалось вниманием автора на каждом
/// сайте. Здесь оно — свойство типа.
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
