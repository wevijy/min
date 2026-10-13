// SPDX-License-Identifier: Apache-2.0
//! `ONBOARD-3` — joining an open channel by a signed invite.
//!
//! Before this module, joining was one-way: `NodeApi::roster_accept`
//! wrote the roster into the joiner's DB, and that was the end of it
//! (`crates/min-ffi/src/lib.rs`), while the post fan-out on the owner's side is built from
//! `roster_list_members` of its OWN DB. Someone who joined via a link never
//! appeared in that list, so they saw the channel but never received posts.
//!
//! Here is the receiving half: the owner verifies the submitted proof and
//! registers the sender as a member. The proof is the owner's signature, cut out of
//! the invite blob: the blob itself need not be returned (the owner knows its contents from
//! its own roster row), and the signature cannot be forged without its private key.
//! The open channel thus remains open — the right to join is given by possession of
//! the link — but possession is verified.

use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_store::roster::RosterRole;
use min_store::roster_invite;
use tracing::warn;

/// TASK-268: members of one open channel at most, the owner included. The
/// same bound as a private channel's: a post goes out one copy per member.
pub const MAX_ROSTER_MEMBERS: usize = crate::channel::member::MAX_MEMBERS;

/// Apply an incoming join request at the roster owner.
///
/// Returns the hybrid identity of the enrolled member, or `None` — on any
/// mismatch. A silent refusal (mirror of the forge protection of `rost_leave`):
/// an attacker must not learn from the node's reaction whether the roster exists and
/// whether the signature matches.
///
/// `invite_sig` reaches here only for a **verified** message: SEC-5
/// (`LxmfOutcome::from_parsed`) zeroes the field for an unverified sender,
/// otherwise a foreign signature could enrol third parties into the channel.
pub fn apply_incoming_roster_join(
    store: &min_store::Store,
    me: &PrivateIdentity,
    source_hash: [u8; ADDRESS_LEN],
    roster_id_hex: &str,
    invite_sig: &[u8; min_lxmf::ROSTER_JOIN_SIG_LEN],
    now_ms: i64,
) -> Option<Vec<u8>> {
    let roster_id = parse_roster_id_hex(roster_id_hex)?;
    let row = match store.roster_get(&roster_id) {
        Ok(Some(r)) => r,
        Ok(None) => return None,
        Err(e) => {
            warn!(error = %e, "roster_get failed (rost_join drop)");
            return None;
        }
    };
    // Am I the owner of R? A member who receives someone else's join request cannot do
    // anything with it: the roster is controlled by the owner. S8c: owner_identity
    // = 2016B hybrid, matched by the core prefix (mirror of `rost_leave`).
    if row.owner_identity.get(..64) != Some(&me.public().to_bytes()[..]) {
        return None;
    }
    // Proof of possession of the link. The owner does not store the issued blob —
    // it rebuilds the signed payload from its own row and verifies it.
    if !roster_invite::verify_invite_sig(me, &row.name, row.policy, row.created_at_ms, invite_sig) {
        warn!(
            roster = %roster_id_hex,
            "rost_join: invite signature mismatch — drop",
        );
        return None;
    }
    // Whom to enrol. `source_hash` is the 16-byte delivery address, while fan-out needs
    // the full public key: `roster_list_members` addresses it through
    // `from_hybrid_bytes`. The only local source is the snapshot of the
    // path table (`known_dest`), populated by announces and the PQ bundle.
    let known = match store.known_dest_get(source_hash) {
        Ok(Some(k)) => k,
        Ok(None) => {
            warn!(
                source = %hex::encode(source_hash),
                "rost_join: sender unknown to the path snapshot — drop",
            );
            return None;
        }
        Err(e) => {
            warn!(error = %e, "known_dest_get failed (rost_join drop)");
            return None;
        }
    };
    // ANNOUNCE-A2: a core-only record is NOT an address — `single_input` on
    // it yields a hash nobody listens on, and such a member would silently receive
    // emptiness instead of posts. Fail-closed: we do not enrol them.
    //
    // A refusal here must not happen on the live path: `verified` on an incoming
    // requires `is_pq_bound` (`handlers.rs`), and SEC-5 zeroes the signature without
    // `verified` before it reaches us. The check stays because the snapshot and the path
    // table are two different stores, and their states agreeing is not proven here.
    if !known.is_pq_bound() {
        warn!(
            source = %hex::encode(source_hash),
            "rost_join: sender known only by a slim card — drop",
        );
        return None;
    }
    let joiner = match PublicIdentity::from_stored_bytes(&known.identity_pub) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "rost_join: snapshot identity invalid — drop");
            return None;
        }
    };
    // Non-circular: we enrol not "some key of the peer" but a key whose
    // delivery address matches the one the request came from. Exactly this
    // address is what post fan-out will recompute from the stored identity.
    if lxmf_dest_hash_of(&joiner) != Some(source_hash) {
        warn!(
            source = %hex::encode(source_hash),
            "rost_join: snapshot identity does not reduce to the sender's address — drop",
        );
        return None;
    }
    // An owner who has blocked the author (D4 moderation) must not get them
    // back by joining through the same link.
    match store.roster_is_blocked(&roster_id, &joiner.sign_pub_bytes()) {
        Ok(true) => {
            warn!(
                roster = %roster_id_hex,
                "rost_join: author blocked in this roster — drop",
            );
            return None;
        }
        Ok(false) => {}
        Err(e) => {
            warn!(error = %e, "roster_is_blocked failed (rost_join drop)");
            return None;
        }
    }
    // A repeated join is idempotent, also at the cap. Identities are free, so
    // without the cap one holder of the link enrols any number of them.
    match store.roster_add_member_capped(
        &roster_id,
        &known.identity_pub,
        RosterRole::Member,
        now_ms,
        MAX_ROSTER_MEMBERS,
    ) {
        Ok(true) => Some(known.identity_pub),
        Ok(false) => {
            warn!(roster = %roster_id_hex, "rost_join: roster full — drop");
            None
        }
        Err(e) => {
            warn!(error = %e, "roster_add_member failed (rost_join drop)");
            None
        }
    }
}

/// Hex → 16B roster_id. `None` = invalid (drop, forward-compat).
fn parse_roster_id_hex(s: &str) -> Option<[u8; 16]> {
    let raw = hex::decode(s).ok()?;
    raw.try_into().ok()
}

/// The LXMF delivery address of this identity. `None` — if the address is not derived
/// (core-only identity); we do not return plausible garbage in place of an address.
fn lxmf_dest_hash_of(pub_id: &PublicIdentity) -> Option<[u8; ADDRESS_LEN]> {
    min_identity::Destination::single_input(pub_id, "lxmf", &["delivery"])
        .ok()
        .map(|d| d.hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_store::known_dest::KnownDest;
    use min_store::roster::RosterPolicy;
    use min_store::Store;

    const CREATED_AT_MS: i64 = 1_700_000_000_000;
    const NAME: &str = "открытый";

    fn owner() -> PrivateIdentity {
        PrivateIdentity::from_seeds([0x31; 32], [0x32; 32])
    }
    fn joiner() -> PrivateIdentity {
        PrivateIdentity::from_seeds([0x41; 32], [0x42; 32])
    }

    fn dest_of(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        lxmf_dest_hash_of(&id.public()).expect("the address is derived")
    }

    /// Scene of the owner: their own roster + an entry for the joiner in the snapshot of the
    /// path table. `slim = true` puts in a core-only card (ANNOUNCE-A5),
    /// `false` — the full hybrid identity (after fetching the PQ bundle).
    fn owner_scene(slim: bool) -> (Store, [u8; 16], [u8; min_lxmf::ROSTER_JOIN_SIG_LEN]) {
        let store = Store::open_in_memory().unwrap();
        let o = owner();
        let rid = store
            .roster_create(
                &o.public_hybrid_bytes(),
                NAME,
                RosterPolicy::Group,
                CREATED_AT_MS,
            )
            .unwrap();
        let j = joiner();
        let identity_pub = if slim {
            j.public().to_bytes().to_vec()
        } else {
            j.public_hybrid_bytes()
        };
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest_of(&j),
                identity_pub,
                next_hop: None,
                hops: 1,
                last_seen_ms: CREATED_AT_MS,
                prekey: None,
            })
            .unwrap();
        let sig = min_store::roster_invite::parse_invite(
            &min_store::roster_invite::sign_invite(&o, NAME, RosterPolicy::Group, CREATED_AT_MS)
                .unwrap(),
        )
        .unwrap()
        .invite_sig;
        (store, rid, sig)
    }

    /// Positive control for both arms below: on the full identity the same
    /// call enrols the member. Without it, "did not enrol" is indistinguishable from "does not
    /// enrol ever".
    #[test]
    fn bound_sender_with_a_valid_signature_is_added() {
        let (store, rid, sig) = owner_scene(false);
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert_eq!(added, Some(joiner().public_hybrid_bytes()));
        assert_eq!(store.roster_list_members(&rid).unwrap().len(), 2);
    }

    /// ANNOUNCE-A2 fail-closed: from a slim card the address is not recomputed,
    /// so the post fan-out will not reach such a member — enrolling them would mean
    /// showing the owner a participant to whom nothing is sent.
    #[test]
    fn slim_only_sender_is_not_added() {
        let (store, rid, sig) = owner_scene(true);
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
        assert_eq!(
            store.roster_list_members(&rid).unwrap().len(),
            1,
            "exactly one owner remains in the roster",
        );
    }

    /// A member who receives someone else's join request does not control the roster.
    /// Scene: the same roster, but in the DB it is stored as joined (`my_role
    /// = member`), and `me` is not the owner.
    #[test]
    fn non_owner_ignores_a_join_request() {
        let store = Store::open_in_memory().unwrap();
        let o = owner();
        let j = joiner();
        let rid = min_store::roster::derive_roster_id(&o.public_hybrid_bytes(), CREATED_AT_MS);
        store
            .roster_join(
                rid,
                &o.public_hybrid_bytes(),
                NAME,
                RosterPolicy::Group,
                CREATED_AT_MS,
                CREATED_AT_MS,
            )
            .unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest_of(&j),
                identity_pub: j.public_hybrid_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: CREATED_AT_MS,
                prekey: None,
            })
            .unwrap();
        let sig = min_store::roster_invite::parse_invite(
            &min_store::roster_invite::sign_invite(&o, NAME, RosterPolicy::Group, CREATED_AT_MS)
                .unwrap(),
        )
        .unwrap()
        .invite_sig;
        // `me` = another participant, not the owner.
        let bystander = PrivateIdentity::from_seeds([0x51; 32], [0x52; 32]);
        let added = apply_incoming_roster_join(
            &store,
            &bystander,
            dest_of(&j),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
        assert_eq!(store.roster_list_members(&rid).unwrap().len(), 1);
    }

    /// A blocked author does not return to the channel via the same link.
    #[test]
    fn blocked_author_is_not_re_admitted() {
        let (store, rid, sig) = owner_scene(false);
        store
            .roster_block_author(&rid, &joiner().public().sign_pub_bytes(), CREATED_AT_MS)
            .unwrap();
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
        assert_eq!(store.roster_list_members(&rid).unwrap().len(), 1);
    }

    /// Fills the owner's roster up to the cap with stand-in members.
    fn fill_to_cap(store: &Store, rid: &[u8; 16]) {
        for i in store.roster_list_members(rid).unwrap().len()..MAX_ROSTER_MEMBERS {
            store
                .roster_add_member(rid, &(i as u64).to_be_bytes(), RosterRole::Member, 0)
                .unwrap();
        }
    }

    /// TASK-268 acceptance: past the cap a join is refused silently and the
    /// roster does not grow.
    #[test]
    fn a_join_past_the_cap_is_refused() {
        let (store, rid, sig) = owner_scene(false);
        fill_to_cap(&store, &rid);
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode(rid),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
        assert_eq!(
            store.roster_list_members(&rid).unwrap().len(),
            MAX_ROSTER_MEMBERS
        );
    }

    /// A member already in a full roster joins again as before.
    #[test]
    fn a_member_repeats_a_join_at_the_cap() {
        let (store, rid, sig) = owner_scene(false);
        let join = || {
            apply_incoming_roster_join(
                &store,
                &owner(),
                dest_of(&joiner()),
                &hex::encode(rid),
                &sig,
                CREATED_AT_MS,
            )
        };
        assert!(join().is_some());
        fill_to_cap(&store, &rid);
        assert_eq!(join(), Some(joiner().public_hybrid_bytes()));
        assert_eq!(
            store.roster_list_members(&rid).unwrap().len(),
            MAX_ROSTER_MEMBERS
        );
    }

    /// An unknown roster — a silent refusal: an attacker must not learn
    /// from the node's reaction whether it is subscribed to the channel.
    #[test]
    fn unknown_roster_is_ignored() {
        let (store, _rid, sig) = owner_scene(false);
        let added = apply_incoming_roster_join(
            &store,
            &owner(),
            dest_of(&joiner()),
            &hex::encode([0xEEu8; 16]),
            &sig,
            CREATED_AT_MS,
        );
        assert!(added.is_none());
    }
}
