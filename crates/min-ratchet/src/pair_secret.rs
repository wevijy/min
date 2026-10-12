// SPDX-License-Identifier: Apache-2.0
//! Pair transfer: the body that carries a pair seed inside an offline
//! envelope (`plans/pq-pair-envelope.md` §3.1–3.2, TASK-170 stage 1).
//!
//! ```text
//! pair_body = 0xC8 || ver = 1 || established_at(8, u64 BE) || pair_seed(32)
//!           || bind_sig(64) || lxmf_wire
//! bind_sig  = Ed25519_sender("min-pair-bind-v1" || recipient_dest
//!                            || established_at || SHA-256(pair_seed))
//! ```
//!
//! An ordinary offline body is LXMF wire, which starts with the recipient's
//! destination; the AEAD binds that destination to the envelope header. A
//! pair body starts with [`PAIR_BODY_MAGIC`] instead, and its LXMF part must
//! start with the destination too. Anything else is refused.
//!
//! The envelope crypto itself (the pair id, the single-packet envelope, the
//! acknowledgement) lives in `min_crypto::pair_envelope`.

use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN, ED25519_SIG_LEN};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::pair_registry::PAIR_EXPIRY_MARGIN_SECS;
use crate::prekey_rotation::{PREKEY_GRACE_SECS, PREKEY_ROTATION_PERIOD_SECS};
use min_crypto::pair_envelope::{PAIR_ID_LEN, PAIR_SEED_LEN};

/// First byte of a pair body. Free among the Resource prefixes
/// (`0xC0`..=`0xC7` are taken).
pub const PAIR_BODY_MAGIC: u8 = 0xC8;
/// Pair body version.
pub const PAIR_BODY_VER: u8 = 1;
const ESTABLISHED_AT_LEN: usize = 8;
const BIND_DOMAIN: &[u8] = b"min-pair-bind-v1";
const SEED_AT: usize = 2 + ESTABLISHED_AT_LEN;
const SIG_AT: usize = SEED_AT + PAIR_SEED_LEN;
/// Everything in a pair body before the LXMF wire.
pub const PAIR_BODY_HEADER_LEN: usize =
    1 + 1 + ESTABLISHED_AT_LEN + PAIR_SEED_LEN + ED25519_SIG_LEN;
/// How far ahead of the receiver's clock a transfer may be dated.
pub const PAIR_CLOCK_SKEW_SECS: u64 = 24 * 60 * 60;
/// The longest a pair can live: a prekey's validity plus its grace.
pub const PAIR_LIFETIME_SECS: u64 = PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS;

/// Why an offline body or a pair transfer was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PairSecretError {
    /// Neither an ordinary LXMF body for this destination nor a pair body.
    #[error("offline body is neither LXMF for this destination nor a pair transfer")]
    UnrecognisedBody,
    /// The transfer is dated [`PAIR_LIFETIME_SECS`] or more before `now`.
    #[error("pair transfer dated {established_at}, older than its lifetime at {now}")]
    TooOld {
        /// The transfer's date, Unix seconds.
        established_at: u64,
        /// The receiver's clock, Unix seconds.
        now: u64,
    },
    /// The transfer is dated more than [`PAIR_CLOCK_SKEW_SECS`] after `now`.
    #[error("pair transfer dated {established_at}, ahead of {now} beyond the allowed skew")]
    InFuture {
        /// The transfer's date, Unix seconds.
        established_at: u64,
        /// The receiver's clock, Unix seconds.
        now: u64,
    },
}

/// A pair seed as it arrived, with the sender's binding signature.
pub struct PairTransfer {
    /// When the sender established the pair, Unix seconds; covered by the
    /// binding signature.
    pub established_at: u64,
    /// The transferred pair seed.
    pub pair_seed: Zeroizing<[u8; PAIR_SEED_LEN]>,
    bind_sig: [u8; ED25519_SIG_LEN],
}

impl std::fmt::Debug for PairTransfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairTransfer")
            .field("established_at", &self.established_at)
            .field("pair_id", &self.pair_id())
            .finish_non_exhaustive()
    }
}

impl PairTransfer {
    /// Public id of the transferred pair.
    pub fn pair_id(&self) -> [u8; PAIR_ID_LEN] {
        min_crypto::pair_envelope::pair_id(&self.pair_seed)
    }

    /// Whether `sender` bound this seed to `recipient_dest` at
    /// `established_at`. `sender` is the LXMF source of the same body.
    pub fn verify_binding(
        &self,
        sender: &PublicIdentity,
        recipient_dest: &[u8; ADDRESS_LEN],
    ) -> bool {
        let message = bind_message(recipient_dest, self.established_at, &self.pair_seed);
        sender.verify(&message, &self.bind_sig)
    }
}

fn bind_message(
    recipient_dest: &[u8; ADDRESS_LEN],
    established_at: u64,
    pair_seed: &[u8; PAIR_SEED_LEN],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        BIND_DOMAIN.len() + ADDRESS_LEN + ESTABLISHED_AT_LEN + <Sha256 as Digest>::output_size(),
    );
    message.extend_from_slice(BIND_DOMAIN);
    message.extend_from_slice(recipient_dest);
    message.extend_from_slice(&established_at.to_be_bytes());
    message.extend_from_slice(&Sha256::digest(pair_seed));
    message
}

/// What an opened offline envelope carried.
#[derive(Debug)]
pub enum OfflineBody<'a> {
    /// Ordinary LXMF wire.
    Plain(&'a [u8]),
    /// A pair transfer and the LXMF message that rode along.
    Pair {
        /// The seed and its binding signature, not yet verified.
        transfer: PairTransfer,
        /// The LXMF wire after the pair header; it starts with the
        /// recipient's destination.
        lxmf_wire: &'a [u8],
    },
}

/// Build a pair body: the sender binds `pair_seed` to `recipient_dest`.
pub fn encode_pair_body(
    sender: &PrivateIdentity,
    recipient_dest: &[u8; ADDRESS_LEN],
    established_at: u64,
    pair_seed: &[u8; PAIR_SEED_LEN],
    lxmf_wire: &[u8],
) -> Vec<u8> {
    let bind_sig = sender.sign(&bind_message(recipient_dest, established_at, pair_seed));
    let mut body = Vec::with_capacity(PAIR_BODY_HEADER_LEN + lxmf_wire.len());
    body.push(PAIR_BODY_MAGIC);
    body.push(PAIR_BODY_VER);
    body.extend_from_slice(&established_at.to_be_bytes());
    body.extend_from_slice(pair_seed);
    body.extend_from_slice(&bind_sig);
    body.extend_from_slice(lxmf_wire);
    body
}

/// Tell an ordinary body from a pair body, by the rule in the module doc.
pub fn classify_offline_body<'a>(
    dest: &[u8; ADDRESS_LEN],
    body: &'a [u8],
) -> Result<OfflineBody<'a>, PairSecretError> {
    let addressed_to_me = |wire: &[u8]| wire.get(..ADDRESS_LEN) == Some(&dest[..]);
    if addressed_to_me(body) {
        return Ok(OfflineBody::Plain(body));
    }
    let Some((header, lxmf_wire)) = body.split_at_checked(PAIR_BODY_HEADER_LEN) else {
        return Err(PairSecretError::UnrecognisedBody);
    };
    if header[..2] != [PAIR_BODY_MAGIC, PAIR_BODY_VER] || !addressed_to_me(lxmf_wire) {
        return Err(PairSecretError::UnrecognisedBody);
    }
    let mut at = [0u8; ESTABLISHED_AT_LEN];
    at.copy_from_slice(&header[2..SEED_AT]);
    let mut pair_seed = Zeroizing::new([0u8; PAIR_SEED_LEN]);
    pair_seed.copy_from_slice(&header[SEED_AT..SIG_AT]);
    let mut bind_sig = [0u8; ED25519_SIG_LEN];
    bind_sig.copy_from_slice(&header[SIG_AT..]);
    Ok(OfflineBody::Pair {
        transfer: PairTransfer {
            established_at: u64::from_be_bytes(at),
            pair_seed,
            bind_sig,
        },
        lxmf_wire,
    })
}

/// The acceptance window for a transfer's date:
/// `now − PAIR_LIFETIME_SECS < established_at ≤ now + PAIR_CLOCK_SKEW_SECS`.
pub fn check_established_at(established_at: u64, now: u64) -> Result<(), PairSecretError> {
    if established_at > now.saturating_add(PAIR_CLOCK_SKEW_SECS) {
        return Err(PairSecretError::InFuture {
            established_at,
            now,
        });
    }
    if PAIR_LIFETIME_SECS <= now && established_at <= now - PAIR_LIFETIME_SECS {
        return Err(PairSecretError::TooOld {
            established_at,
            now,
        });
    }
    Ok(())
}

/// When a pair expires: its lifetime from `established_at`, cut to the
/// `accept_until` of the prekey slot that opened the transfer.
pub fn pair_expires_at(established_at: u64, slot_accept_until: u64) -> u64 {
    established_at
        .saturating_add(PAIR_LIFETIME_SECS)
        .min(slot_accept_until)
}

/// The least usable life a new pair must get from the prekey it rides on.
pub const PAIR_MIN_LIFE_SECS: u64 = 24 * 60 * 60;

/// The slot behind a prekey valid until `valid_until` opens until then plus
/// the grace, as [`crate::prekey_rotation`] keeps it.
pub fn prekey_accept_until(valid_until: u64) -> u64 {
    valid_until.saturating_add(PREKEY_GRACE_SECS)
}

/// Whether a prekey valid until `valid_until` may carry a new pair at `now`
/// (§3.1): `now + PAIR_MIN_LIFE < valid_until + G − PAIR_EXPIRY_MARGIN`.
pub fn prekey_fits_pair(valid_until: u64, now: u64) -> bool {
    now.saturating_add(PAIR_MIN_LIFE_SECS)
        < prekey_accept_until(valid_until).saturating_sub(PAIR_EXPIRY_MARGIN_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const SEED: [u8; PAIR_SEED_LEN] = [0x5A; PAIR_SEED_LEN];
    const AT: u64 = 1_800_000_000;

    fn lxmf_for(dest: &[u8; ADDRESS_LEN]) -> Vec<u8> {
        let mut wire = dest.to_vec();
        wire.extend_from_slice(b"source, signature and payload");
        wire
    }

    fn pair_body(alice: &PrivateIdentity, dest: &[u8; ADDRESS_LEN]) -> Vec<u8> {
        encode_pair_body(alice, dest, AT, &SEED, &lxmf_for(dest))
    }

    fn transfer_of(dest: &[u8; ADDRESS_LEN], body: &[u8]) -> PairTransfer {
        match classify_offline_body(dest, body).unwrap() {
            OfflineBody::Pair { transfer, .. } => transfer,
            OfflineBody::Plain(_) => panic!("expected a pair body"),
        }
    }

    #[test]
    fn header_is_106_bytes_and_body_is_header_plus_lxmf() {
        assert_eq!(PAIR_BODY_HEADER_LEN, 106);
        let alice = PrivateIdentity::generate();
        let dest = [0x11; ADDRESS_LEN];
        let lxmf = lxmf_for(&dest);
        let body = encode_pair_body(&alice, &dest, AT, &SEED, &lxmf);
        assert_eq!(body.len(), PAIR_BODY_HEADER_LEN + lxmf.len());
        assert_eq!(&body[..2], &[PAIR_BODY_MAGIC, PAIR_BODY_VER]);
    }

    #[test]
    fn pair_body_roundtrips_and_binds() {
        let alice = PrivateIdentity::generate();
        let dest = [0x11; ADDRESS_LEN];
        let body = pair_body(&alice, &dest);
        match classify_offline_body(&dest, &body).unwrap() {
            OfflineBody::Pair {
                transfer,
                lxmf_wire,
            } => {
                assert_eq!(transfer.established_at, AT);
                assert_eq!(*transfer.pair_seed, SEED);
                assert_eq!(
                    transfer.pair_id(),
                    min_crypto::pair_envelope::pair_id(&SEED)
                );
                assert_eq!(lxmf_wire, &lxmf_for(&dest)[..]);
                assert!(transfer.verify_binding(&alice.public(), &dest));
            }
            OfflineBody::Plain(_) => panic!("pair body read as plain"),
        }
    }

    /// Spec conformance: the signed message, rebuilt here by hand.
    #[test]
    fn bind_sig_signs_the_spec_message() {
        let alice = PrivateIdentity::generate();
        let dest = [0x11; ADDRESS_LEN];
        let body = pair_body(&alice, &dest);
        let mut msg = b"min-pair-bind-v1".to_vec();
        msg.extend_from_slice(&dest);
        msg.extend_from_slice(&AT.to_be_bytes());
        msg.extend_from_slice(&Sha256::digest(SEED));
        let mut sig = [0u8; ED25519_SIG_LEN];
        sig.copy_from_slice(&body[42..PAIR_BODY_HEADER_LEN]);
        assert!(alice.public().verify(&msg, &sig));
        assert_eq!(&body[2..10], &AT.to_be_bytes());
        assert_eq!(&body[10..42], &SEED);
    }

    #[test]
    fn binding_fails_on_every_tampered_field() {
        let alice = PrivateIdentity::generate();
        let mallory = PrivateIdentity::generate();
        let dest = [0x11; ADDRESS_LEN];
        let body = pair_body(&alice, &dest);

        assert!(
            !transfer_of(&dest, &body).verify_binding(&mallory.public(), &dest),
            "sender"
        );
        assert!(
            !transfer_of(&dest, &body).verify_binding(&alice.public(), &[0x22; ADDRESS_LEN]),
            "recipient"
        );
        // established_at, pair_seed, bind_sig: one flipped bit in each.
        for (field, at) in [("established_at", 5), ("pair_seed", 20), ("bind_sig", 70)] {
            let mut bad = body.clone();
            bad[at] ^= 0x01;
            assert!(
                !transfer_of(&dest, &bad).verify_binding(&alice.public(), &dest),
                "{field}"
            );
        }
    }

    #[test]
    fn plain_lxmf_is_plain_even_when_the_address_looks_like_the_magic() {
        let mut dest = [0x33; ADDRESS_LEN];
        dest[0] = PAIR_BODY_MAGIC;
        dest[1] = PAIR_BODY_VER;
        let lxmf = lxmf_for(&dest);
        match classify_offline_body(&dest, &lxmf).unwrap() {
            OfflineBody::Plain(wire) => assert_eq!(wire, &lxmf[..]),
            OfflineBody::Pair { .. } => panic!("plain body read as pair"),
        }
        // And a real pair body to that address still reads as a pair.
        let alice = PrivateIdentity::generate();
        let body = pair_body(&alice, &dest);
        assert!(matches!(
            classify_offline_body(&dest, &body),
            Ok(OfflineBody::Pair { .. })
        ));
    }

    #[test]
    fn foreign_bodies_are_refused() {
        let alice = PrivateIdentity::generate();
        let dest = [0x11; ADDRESS_LEN];
        let other = [0x22; ADDRESS_LEN];
        // Arbitrary bytes, as the test-only callers of seal_offline_envelope send.
        for body in [&b""[..], b"hello offline envelope", &[0u8; 200]] {
            assert_eq!(
                classify_offline_body(&dest, body).unwrap_err(),
                PairSecretError::UnrecognisedBody
            );
        }
        // LXMF for somebody else, plain or inside a pair body.
        assert!(classify_offline_body(&dest, &lxmf_for(&other)).is_err());
        let smuggled = encode_pair_body(&alice, &dest, AT, &SEED, &lxmf_for(&other));
        assert!(classify_offline_body(&dest, &smuggled).is_err());
        // Pair header with no LXMF, and a wrong version.
        let body = pair_body(&alice, &dest);
        assert!(classify_offline_body(&dest, &body[..PAIR_BODY_HEADER_LEN]).is_err());
        let mut v2 = body.clone();
        v2[1] = 2;
        assert!(classify_offline_body(&dest, &v2).is_err());
    }

    #[test]
    fn established_at_window() {
        let now = AT;
        assert!(check_established_at(now, now).is_ok());
        assert!(check_established_at(now + PAIR_CLOCK_SKEW_SECS, now).is_ok());
        assert_eq!(
            check_established_at(now + PAIR_CLOCK_SKEW_SECS + 1, now),
            Err(PairSecretError::InFuture {
                established_at: now + PAIR_CLOCK_SKEW_SECS + 1,
                now
            })
        );
        assert!(check_established_at(now - PAIR_LIFETIME_SECS + 1, now).is_ok());
        assert_eq!(
            check_established_at(now - PAIR_LIFETIME_SECS, now),
            Err(PairSecretError::TooOld {
                established_at: now - PAIR_LIFETIME_SECS,
                now
            })
        );
        // A clock near the epoch does not underflow.
        assert!(check_established_at(0, 10).is_ok());
    }

    #[test]
    fn expiry_is_the_lifetime_cut_to_the_slot() {
        assert_eq!(PAIR_LIFETIME_SECS, 21 * 24 * 60 * 60);
        assert_eq!(pair_expires_at(AT, u64::MAX), AT + PAIR_LIFETIME_SECS);
        assert_eq!(pair_expires_at(AT, AT + 5), AT + 5);
        assert_eq!(pair_expires_at(u64::MAX - 1, u64::MAX), u64::MAX);
    }

    #[test]
    fn a_prekey_fits_a_pair_while_a_day_of_use_is_left_before_the_margin() {
        // The last fitting prekey: its slot opens until exactly one second
        // past `now + PAIR_MIN_LIFE + PAIR_EXPIRY_MARGIN`.
        let last_fit = AT + PAIR_MIN_LIFE_SECS + PAIR_EXPIRY_MARGIN_SECS + 1 - PREKEY_GRACE_SECS;
        assert!(prekey_fits_pair(last_fit, AT));
        assert!(!prekey_fits_pair(last_fit - 1, AT));
        // A slot issued T + G − margin − min life = 19 days ago is refused (§3.1).
        let issued = AT - 19 * 24 * 60 * 60;
        assert!(!prekey_fits_pair(issued + PREKEY_ROTATION_PERIOD_SECS, AT));
        assert!(prekey_fits_pair(
            issued + 1 + PREKEY_ROTATION_PERIOD_SECS,
            AT
        ));
        assert!(!prekey_fits_pair(0, AT));
        assert!(prekey_fits_pair(
            u64::MAX,
            u64::MAX - PAIR_MIN_LIFE_SECS - PAIR_EXPIRY_MARGIN_SECS - 1
        ));
    }
}
