// SPDX-License-Identifier: Apache-2.0
//! Rendezvous addresses of a contact pair (`plans/unlinkable-addresses.md`
//! §3.1, §3.5; TASK-590).
//!
//! Two contacts share a rendezvous secret. From it each derives, per period,
//! the address the other listens on and the mailbox address the other
//! collects by. Without the secret the outputs of different periods, directions and
//! pairs are unrelated, and none is derivable from a contact card.
//!
//! The derivation is HKDF-SHA256 only, so the hybrid baseline holds: the
//! secret itself is born and replaced under the hybrid key agreement, never
//! here.
//!
//! TASK-600: a rendezvous address is the hash of the key it answers with
//! ([`rendezvous_addr_of_key`]), so a relay that sees a path answer checks
//! it against the address without the secret, and nobody else can answer
//! for it.

use min_identity::{PrivateIdentity, ADDRESS_LEN, CORE_PUBLIC_LEN};
use zeroize::Zeroizing;

use crate::hkdf_kdf::derive_array;

/// Width of a pair's rendezvous secret.
pub const RENDEZVOUS_SECRET_LEN: usize = 32;

/// How long one rendezvous address lives, seconds. A working value
/// (`plans/unlinkable-addresses.md` §0): confirmed by the scene that rotates
/// the address on the wire (TASK-591).
pub const RENDEZVOUS_PERIOD_SECS: u64 = 3600;

/// How long one mailbox address lives, seconds.
pub const MAILBOX_PERIOD_SECS: u64 = 86_400;

/// Width of a mailbox address: that of the recipient field of a propagation
/// envelope, which it fills (TASK-594).
pub const MAILBOX_ADDR_LEN: usize = ADDRESS_LEN;

/// How much of a mailbox address a propagation node shows to whoever asks
/// what arrived. The rest stays between the pair and the node: taking an
/// envelope needs the whole address, so a visitor that only read the list
/// can neither take nor delete another's mail.
pub const MAILBOX_PREFIX_LEN: usize = 8;

/// SHA-256 prefix of a rendezvous address over its key. v2 (TASK-600): the
/// address commits to the key; v1 was an HKDF output beside it.
const ADDR_LABEL: &[u8] = b"min/rendezvous/addr/v2";

/// HKDF info prefix of a mailbox address.
const MAILBOX_LABEL: &[u8] = b"min/rendezvous/mailbox/v2";

/// HKDF info prefix of the key a rendezvous address answers with.
const KEY_LABEL: &[u8] = b"min/rendezvous/key/v1";

/// Width of [`rendezvous_key_seed`]: an Ed25519 seed, then an X25519 one.
pub const RENDEZVOUS_KEY_SEED_LEN: usize = 64;

/// A pair's rendezvous secret; wiped on drop.
pub type RendezvousSecret = Zeroizing<[u8; RENDEZVOUS_SECRET_LEN]>;

/// Domain of [`rendezvous_link_psk`].
const LINK_PSK_LABEL: &[u8] = b"min/rendezvous/link-psk/v1";

/// HKDF info prefix of [`rendezvous_rekey`].
const REKEY_LABEL: &[u8] = b"min/rendezvous/rekey/v1";

/// HKDF info prefix of [`nearby_tag`].
const NEARBY_LABEL: &[u8] = b"min/rendezvous/nearby/v1";

/// Width of the random number each side of a direct connection draws for
/// [`nearby_tag`] (TASK-593).
pub const NEARBY_NONCE_LEN: usize = 16;

/// Width of one [`nearby_tag`]. A neighbour's set holds a few hundred tags
/// and a node checks its contacts against it, so a false match per
/// connection is about `contacts × set / 2^32`: 1.5·10⁻⁵ at 256 × 258.
pub const NEARBY_TAG_LEN: usize = 4;

/// HKDF info prefix of [`nearby_clock_key`].
const NEARBY_CLOCK_LABEL: &[u8] = b"min/rendezvous/nearby-clock/v1";

/// TASK-871: the period of the address a contact card's secret also answers
/// on, whatever the hour: two people who never met cannot know that their
/// clocks differ, and the hourly address would then never bring them
/// together. No clock reaches it. Only a card's secret has this address; a
/// pair on a secret of its own never speaks it.
pub const FIRST_CONTACT_PERIOD: u64 = u64::MAX;

/// HKDF info prefix of [`card_commitment`]. v2 (TASK-584): the card's name
/// follows it, so the owner signs the name as well as the secret.
const CARD_COMMITMENT_LABEL: &[u8] = b"min/rendezvous/card-commit/v2";

/// Width of [`card_commitment`]: the freshness field of a contact card's
/// signed part B.
pub const CARD_COMMITMENT_LEN: usize = 10;

/// Width of [`rendezvous_link_psk`].
pub const RENDEZVOUS_LINK_PSK_LEN: usize = 32;

/// What a pair Link mixes into its key; see [`rendezvous_link_psk`].
pub type RendezvousLinkPsk = Zeroizing<[u8; RENDEZVOUS_LINK_PSK_LEN]>;

/// The rendezvous period `unix_secs` falls into.
pub fn rendezvous_period(unix_secs: u64) -> u64 {
    unix_secs / RENDEZVOUS_PERIOD_SECS
}

/// The mailbox period `unix_secs` falls into.
pub fn mailbox_period(unix_secs: u64) -> u64 {
    unix_secs / MAILBOX_PERIOD_SECS
}

/// The periods a node listens on at `unix_secs`: the previous, the current
/// and the next, so two clocks an hour apart still meet.
pub fn listened_periods(unix_secs: u64) -> [u64; 3] {
    let now = rendezvous_period(unix_secs);
    [now.saturating_sub(1), now, now.saturating_add(1)]
}

/// The address `listener` answers on for this pair in `period`. The side
/// that wants to reach `listener` asks for a path to it; `listener` is the
/// identity address of the one being looked for, so the two directions of a
/// pair use different addresses.
///
/// TASK-600: the address of the key [`rendezvous_key`] gives for the same
/// inputs. It costs two base-point multiplications, so a caller that asks
/// for many keeps what it got.
pub fn rendezvous_addr(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    listener: &[u8; ADDRESS_LEN],
    period: u64,
) -> [u8; ADDRESS_LEN] {
    rendezvous_addr_of_key(&rendezvous_key(secret, listener, period).public_bytes())
}

/// TASK-600: the rendezvous address `public_key` answers on:
/// `SHA-256(label ‖ key)` truncated to an address. Whoever holds a path
/// answer can check it: a key that is not the address's gives another
/// address.
pub fn rendezvous_addr_of_key(public_key: &[u8; CORE_PUBLIC_LEN]) -> [u8; ADDRESS_LEN] {
    let digest = min_identity::full_hash_concat(ADDR_LABEL, public_key);
    let mut out = [0u8; ADDRESS_LEN];
    out.copy_from_slice(&digest[..ADDRESS_LEN]);
    out
}

/// The key pair `listener` answers with on [`rendezvous_addr`] of the same
/// `period`, from [`rendezvous_key_seed`].
pub fn rendezvous_key(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    listener: &[u8; ADDRESS_LEN],
    period: u64,
) -> PrivateIdentity {
    let seed = rendezvous_key_seed(secret, listener, period);
    let mut sign = Zeroizing::new([0u8; 32]);
    let mut enc = Zeroizing::new([0u8; 32]);
    sign.copy_from_slice(&seed[..32]);
    enc.copy_from_slice(&seed[32..]);
    PrivateIdentity::from_seeds(*sign, *enc)
}

/// Seed of the key pair `listener` answers with on [`rendezvous_addr`] of the
/// same `period`: the first 32 bytes seed Ed25519, the last 32 X25519.
///
/// Both sides derive it, so the searcher knows the public key before the
/// answer comes and takes no other; to everyone else it is a fresh key. It
/// proves "holds the pair's secret", nothing about the identity — that is
/// proved later, under the Link's post-quantum upgrade. Derived, not drawn:
/// a relay pins the first key it sees for an address, and a listener that
/// restarted inside the period must answer with the same one.
pub fn rendezvous_key_seed(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    listener: &[u8; ADDRESS_LEN],
    period: u64,
) -> Zeroizing<[u8; RENDEZVOUS_KEY_SEED_LEN]> {
    derive_array::<RENDEZVOUS_KEY_SEED_LEN>(secret, None, &info(KEY_LABEL, listener, period))
}

/// TASK-604: what a Link opened on [`rendezvous_addr`] of the same `period`
/// mixes into its key beside the X25519 share
/// ([`crate::derive_pair_session_key`]). Both ends derive it; whoever records
/// the handshake and later breaks X25519 still lacks it.
pub fn rendezvous_link_psk(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    listener: &[u8; ADDRESS_LEN],
    period: u64,
) -> RendezvousLinkPsk {
    derive_array::<RENDEZVOUS_LINK_PSK_LEN>(secret, None, &info(LINK_PSK_LABEL, listener, period))
}

/// TASK-595: the secret a pair moves to from `secret`, on a Link whose
/// upgraded key is `link_key`. A card's secret is known to everyone who saw
/// the card; the Link's key only to its two proved ends, so the result is
/// theirs alone and never travels. `initiator` and `responder` are the
/// identity addresses of the Link's ends.
pub fn rendezvous_rekey(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    link_key: &[u8],
    initiator: &[u8; ADDRESS_LEN],
    responder: &[u8; ADDRESS_LEN],
) -> RendezvousSecret {
    let mut info = Vec::with_capacity(REKEY_LABEL.len() + 2 * ADDRESS_LEN);
    info.extend_from_slice(REKEY_LABEL);
    info.extend_from_slice(initiator);
    info.extend_from_slice(responder);
    derive_array::<RENDEZVOUS_SECRET_LEN>(secret, Some(link_key), &info)
}

/// TASK-595: what a contact card's signed part carries in place of the
/// secret: the card's owner signs it, so nobody can put another secret into
/// a card of that owner. It tells nothing of the secret to one who lacks it.
/// TASK-584: it commits to the card's display `name` too — before, the name
/// trailed the signed parts, and anyone could hand out the owner's real card
/// under a name of their choosing.
/// 80 bits, which is enough only while the forger cannot choose the signed
/// value: the owner signs it under the card's own domain
/// (`PQ_BUNDLE_PART_B_CARD_DOMAIN`), where it signs nothing but its own
/// cards, so forging takes a second preimage. In a field the forger can
/// shape, a match would cost a collision, about 2^40.
pub fn card_commitment(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    name: &[u8],
) -> [u8; CARD_COMMITMENT_LEN] {
    let mut info = Vec::with_capacity(CARD_COMMITMENT_LABEL.len() + name.len());
    info.extend_from_slice(CARD_COMMITMENT_LABEL);
    info.extend_from_slice(name);
    *derive_array::<CARD_COMMITMENT_LEN>(secret, None, &info)
}

/// The address under which mail for `listener` from this pair waits on a
/// propagation node during mailbox period `period`. It stands in the
/// envelope where the recipient's address stood, so the node files and hands
/// out the envelope without learning whose it is.
pub fn mailbox_addr(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    listener: &[u8; ADDRESS_LEN],
    period: u64,
) -> [u8; MAILBOX_ADDR_LEN] {
    *derive_array::<MAILBOX_ADDR_LEN>(secret, None, &info(MAILBOX_LABEL, listener, period))
}

/// TASK-593: the tag by which the side that drew `speaker_nonce` tells the
/// side that drew `listener_nonce`, on one direct connection, "I hold the
/// secret of a pair with you". Without the pair's secret it is a random
/// number; with fresh numbers on each connection, two tags of one pair do not
/// repeat, so whoever records sets cannot follow a person from one meeting to
/// the next. The two directions of a connection use the numbers in opposite
/// order and so differ, and a tag replayed on another connection meets other
/// numbers.
pub fn nearby_tag(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    listener_nonce: &[u8; NEARBY_NONCE_LEN],
    speaker_nonce: &[u8; NEARBY_NONCE_LEN],
) -> [u8; NEARBY_TAG_LEN] {
    let mut info = Vec::with_capacity(NEARBY_LABEL.len() + 2 * NEARBY_NONCE_LEN);
    info.extend_from_slice(NEARBY_LABEL);
    info.extend_from_slice(listener_nonce);
    info.extend_from_slice(speaker_nonce);
    *derive_array::<NEARBY_TAG_LEN>(secret, None, &info)
}

/// TASK-871: the key under which the side that drew `speaker_nonce` tells the
/// contact that drew `listener_nonce` its clock, on one direct connection.
/// The numbers are those of [`nearby_tag`], so a telling replayed on another
/// connection does not open.
pub fn nearby_clock_key(
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
    listener_nonce: &[u8; NEARBY_NONCE_LEN],
    speaker_nonce: &[u8; NEARBY_NONCE_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(NEARBY_CLOCK_LABEL.len() + 2 * NEARBY_NONCE_LEN);
    info.extend_from_slice(NEARBY_CLOCK_LABEL);
    info.extend_from_slice(listener_nonce);
    info.extend_from_slice(speaker_nonce);
    derive_array::<32>(secret, None, &info)
}

/// The part of `addr` a node lists ([`MAILBOX_PREFIX_LEN`]).
pub fn mailbox_prefix(addr: &[u8; MAILBOX_ADDR_LEN]) -> [u8; MAILBOX_PREFIX_LEN] {
    let mut prefix = [0u8; MAILBOX_PREFIX_LEN];
    prefix.copy_from_slice(&addr[..MAILBOX_PREFIX_LEN]);
    prefix
}

/// `label ‖ listener ‖ period`: both tails are fixed-width, so no two
/// inputs share an encoding.
fn info(label: &[u8], listener: &[u8; ADDRESS_LEN], period: u64) -> Vec<u8> {
    let mut info = Vec::with_capacity(label.len() + ADDRESS_LEN + 8);
    info.extend_from_slice(label);
    info.extend_from_slice(listener);
    info.extend_from_slice(&period.to_be_bytes());
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
    const BOB: [u8; ADDRESS_LEN] = [0xB2; ADDRESS_LEN];

    fn secret() -> [u8; RENDEZVOUS_SECRET_LEN] {
        let mut k = [0u8; RENDEZVOUS_SECRET_LEN];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        k
    }

    /// TASK-590 AC#1. Alice listening and Bob searching hold the same secret
    /// and name the same listener, so they compute one address; the next
    /// period, the other direction and another pair each give a different
    /// one.
    #[test]
    fn rendezvous_addr_matches_across_pair() {
        let at_alice = secret();
        let at_bob = secret();
        let t = rendezvous_period(1_769_472_000);
        let listened = rendezvous_addr(&at_alice, &ALICE, t);
        let searched = rendezvous_addr(&at_bob, &ALICE, t);
        assert_eq!(listened, searched);

        assert_ne!(listened, rendezvous_addr(&at_alice, &ALICE, t + 1));
        assert_ne!(listened, rendezvous_addr(&at_alice, &ALICE, t - 1));
        assert_ne!(listened, rendezvous_addr(&at_alice, &BOB, t));
        let mut other_pair = secret();
        other_pair[0] ^= 1;
        assert_ne!(listened, rendezvous_addr(&other_pair, &ALICE, t));
        assert_ne!(listened, ALICE, "the identity address stays off the wire");
    }

    /// Vectors computed outside this crate (Python `hmac`/`hashlib`,
    /// RFC 5869 with a 32-byte zero salt; the keys of TASK-600 addresses by
    /// `cryptography` 50: Ed25519 and X25519 from the seed's halves).
    #[test]
    fn golden_vectors() {
        let k = secret();
        assert_eq!(
            hex::encode(rendezvous_addr_of_key(&[0x11; CORE_PUBLIC_LEN])),
            "faa752bcb62628779a38b74f60607f69531e797b95a14482"
        );
        assert_eq!(
            hex::encode(rendezvous_addr(&k, &ALICE, 0)),
            "386306378202fc77d0bfaf06b0d0e6b169650d2b1dbe4b5a"
        );
        assert_eq!(
            hex::encode(rendezvous_addr(&k, &ALICE, 491_520)),
            "d8af88ec90d8750205b92654dde73c604af06ccfaef77d99"
        );
        assert_eq!(
            hex::encode(rendezvous_addr(&k, &BOB, 491_520)),
            "d06d50ebe8bb90d393eccd89eb56f063452488186516f52f"
        );
        assert_eq!(
            hex::encode(mailbox_addr(&k, &ALICE, 20_480)),
            "4c0e947b2382afe473cf750a6c95899c251943c3df80630a"
        );
    }

    /// TASK-598. The key seed follows the address: one per pair, listener
    /// and period, and unrelated to the address bytes.
    #[test]
    fn the_key_seed_is_one_per_pair_listener_and_period() {
        let k = secret();
        let seed = rendezvous_key_seed(&k, &ALICE, 491_520);
        assert_eq!(
            hex::encode(*seed),
            "a823cdc25d9b93f04b27ac99dfccfb1131f2eff16063da7f41bf2e5661c52099\
             7afafb63424b06c5b8b00a6cc42e35c25bfdf4ad80e39e6474c26f1371c30662"
        );
        assert_eq!(*seed, *rendezvous_key_seed(&k, &ALICE, 491_520));
        assert_ne!(*seed, *rendezvous_key_seed(&k, &ALICE, 491_521));
        assert_ne!(*seed, *rendezvous_key_seed(&k, &BOB, 491_520));
        let mut other_pair = secret();
        other_pair[0] ^= 1;
        assert_ne!(*seed, *rendezvous_key_seed(&other_pair, &ALICE, 491_520));
        assert_ne!(seed[..ADDRESS_LEN], rendezvous_addr(&k, &ALICE, 491_520));
    }

    /// TASK-600. The address is the hash of the key it answers with, and
    /// no other key gives it.
    #[test]
    fn the_address_commits_to_its_key() {
        let k = secret();
        let key = rendezvous_key(&k, &ALICE, 491_520).public_bytes();
        assert_eq!(
            rendezvous_addr(&k, &ALICE, 491_520),
            rendezvous_addr_of_key(&key)
        );
        let other = rendezvous_key(&k, &ALICE, 491_521).public_bytes();
        assert_ne!(
            rendezvous_addr_of_key(&other),
            rendezvous_addr(&k, &ALICE, 491_520)
        );
        let mut flipped = key;
        flipped[CORE_PUBLIC_LEN - 1] ^= 1;
        assert_ne!(
            rendezvous_addr_of_key(&flipped),
            rendezvous_addr(&k, &ALICE, 491_520)
        );
    }

    /// TASK-604. The Link psk is one per pair, listener and period, and is
    /// not the key seed an address answers with.
    #[test]
    fn the_link_psk_is_one_per_pair_listener_and_period() {
        let k = secret();
        let psk = rendezvous_link_psk(&k, &ALICE, 491_520);
        assert_eq!(*psk, *rendezvous_link_psk(&k, &ALICE, 491_520));
        assert_ne!(*psk, *rendezvous_link_psk(&k, &ALICE, 491_521));
        assert_ne!(*psk, *rendezvous_link_psk(&k, &BOB, 491_520));
        let mut other_pair = secret();
        other_pair[0] ^= 1;
        assert_ne!(*psk, *rendezvous_link_psk(&other_pair, &ALICE, 491_520));
        let seed = rendezvous_key_seed(&k, &ALICE, 491_520);
        assert_ne!(psk[..], seed[..RENDEZVOUS_LINK_PSK_LEN]);
        assert_ne!(psk[..], seed[RENDEZVOUS_LINK_PSK_LEN..]);
    }

    #[test]
    fn a_rekeyed_secret_is_one_per_secret_link_and_direction() {
        let (a, b) = ([0x0a; ADDRESS_LEN], [0x0b; ADDRESS_LEN]);
        let link = [0x33u8; 64];
        let next = rendezvous_rekey(&secret(), &link, &a, &b);
        assert_eq!(next, rendezvous_rekey(&secret(), &link, &a, &b));
        assert_ne!(*next, secret(), "the pair moves off the card's secret");
        let mut other_secret = secret();
        other_secret[0] ^= 1;
        assert_ne!(next, rendezvous_rekey(&other_secret, &link, &a, &b));
        // The point of it: the card's secret alone does not give the result.
        assert_ne!(next, rendezvous_rekey(&secret(), &[0x34u8; 64], &a, &b));
        assert_ne!(next, rendezvous_rekey(&secret(), &link, &b, &a));
    }

    #[test]
    fn a_mailbox_address_is_one_per_pair_listener_and_day() {
        let k = secret();
        let mailbox = mailbox_addr(&k, &ALICE, 7);
        assert_eq!(mailbox, mailbox_addr(&k, &ALICE, 7));
        assert_ne!(mailbox, mailbox_addr(&k, &ALICE, 8));
        assert_ne!(mailbox, mailbox_addr(&k, &BOB, 7));
        let mut other_pair = secret();
        other_pair[0] ^= 1;
        assert_ne!(mailbox, mailbox_addr(&other_pair, &ALICE, 7));
        // Nor is it the address the pair meets on.
        assert_ne!(mailbox, rendezvous_addr(&k, &ALICE, 7));
        assert_eq!(mailbox_prefix(&mailbox), mailbox[..MAILBOX_PREFIX_LEN]);
    }

    #[test]
    fn periods_follow_the_clock() {
        assert_eq!(rendezvous_period(0), 0);
        assert_eq!(rendezvous_period(RENDEZVOUS_PERIOD_SECS - 1), 0);
        assert_eq!(rendezvous_period(RENDEZVOUS_PERIOD_SECS), 1);
        assert_eq!(mailbox_period(MAILBOX_PERIOD_SECS * 3 + 5), 3);
        assert_eq!(listened_periods(RENDEZVOUS_PERIOD_SECS * 10), [9, 10, 11]);
        assert_eq!(listened_periods(0), [0, 0, 1]);
    }

    #[test]
    fn nearby_tags_differ_by_connection_direction_and_secret() {
        let k = secret();
        let mut other = secret();
        other[0] ^= 1;
        let (a, b, c) = (
            [1u8; NEARBY_NONCE_LEN],
            [2u8; NEARBY_NONCE_LEN],
            [3u8; NEARBY_NONCE_LEN],
        );
        let tag = nearby_tag(&k, &a, &b);
        assert_eq!(
            tag,
            nearby_tag(&k, &a, &b),
            "both sides derive the same tag"
        );
        assert_ne!(tag, nearby_tag(&k, &b, &a), "the other direction");
        assert_ne!(tag, nearby_tag(&k, &a, &c), "another connection");
        assert_ne!(tag, nearby_tag(&other, &a, &b), "another pair");
    }
}
