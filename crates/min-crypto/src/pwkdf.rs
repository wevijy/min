// SPDX-License-Identifier: Apache-2.0
//! Password-based KDF — Argon2id with the OWASP mobile minimum parameters.
//!
//! The single declaration of the parameters and the single implementation of the derivation.
//! Before this, the block was copied into [`crate::backup`] and [`crate::recovery`]
//! byte for byte, and the invariant "the parameters must match" was held
//! by a comment. Changing the parameters ⇒ a new blob format version (`MNR2`/`MNB2`),
//! see the doc of the corresponding module.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::at_rest::DEK_LEN;

/// OWASP Password Storage Cheat Sheet — Argon2id mobile minimum:
/// m=19456 KiB (~19 MiB), t=2, p=1.
const ARGON2_M_COST: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

/// Length of the cryptographic salt, fresh for each `wrap` call.
pub(crate) const SALT_LEN: usize = 16;

/// TASK-683/697: whether `blob` starts with a later marker than `ours`:
/// the same first three bytes and a digit past ours in the fourth
/// (`MNB2` after `MNB1`, `MNR2` after `MNR1`), the bump the parameters
/// above take. A newer Min wrote such a blob; any other marker is foreign.
pub(crate) fn is_later_marker(ours: &[u8; 4], blob: &[u8]) -> bool {
    let last = ours.len() - 1;
    blob.len() >= ours.len()
        && blob[..last] == ours[..last]
        && blob[last].is_ascii_digit()
        && blob[last] > ours[last]
}

/// `Argon2id(password, salt)` → a 32-byte KEK in [`Zeroizing`] (wiped
/// when it goes out of scope).
///
/// The error is returned as a string: the caller wraps it in its own
/// variant (`BackupError::Kdf` / `RecoveryError::Kdf`).
pub(crate) fn argon2id_kek(
    password: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; DEK_LEN]>, String> {
    let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(DEK_LEN))
        .map_err(|e| e.to_string())?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    a2.hash_password_into(password, salt, &mut kek[..])
        .map_err(|e| e.to_string())?;
    Ok(kek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kek_is_deterministic_and_salt_sensitive() {
        let a = argon2id_kek(b"pw", &[7u8; SALT_LEN]).unwrap();
        let b = argon2id_kek(b"pw", &[7u8; SALT_LEN]).unwrap();
        let c = argon2id_kek(b"pw", &[8u8; SALT_LEN]).unwrap();
        assert_eq!(a[..], b[..]);
        assert_ne!(a[..], c[..]);
    }
}
