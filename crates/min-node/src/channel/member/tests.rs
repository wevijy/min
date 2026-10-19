// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::channel::card::CARD_STAMP_LEN;
use crate::channel::card::{sign_card, verify_card, CardDraft};
use crate::channel::post::{open_post_with_keys, seal_post_with_key, PostError};

const NOW: u64 = 1_790_000_000;

fn private_card(key: &PrivateIdentity, publishers: &[PublicIdentity]) -> ChannelCard {
    verify_card(
        &sign_card(
            key,
            &CardDraft {
                kind: ChannelKind::Private,
                issued_at: NOW,
                name: "Дом",
                description: "",
                content_key: None,
                publishers_version: 1,
                publishers,
                owner: None,
                stamp: [0; CARD_STAMP_LEN],
            },
        )
        .unwrap(),
    )
    .unwrap()
}

fn lxmf(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn invite(key: &PrivateIdentity, card: &ChannelCard, to: &PrivateIdentity) -> Vec<u8> {
    sign_invite(key, card, &lxmf(to), NOW + 3600).unwrap()
}

fn join(
    membership: &mut Membership,
    card: &ChannelCard,
    who: &PrivateIdentity,
    invite: Option<&[u8]>,
) -> Result<Vec<ContentKey>, GrantError> {
    let channel = card.destination().hash;
    let answer = membership.answer(&build_join(who, &channel, invite), card, NOW);
    open_grant(who, &channel, &answer)
}

#[test]
fn an_invited_member_gets_the_key_posts_are_sealed_under() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    let keys = join(
        &mut membership,
        &card,
        &bob,
        Some(&invite(&key, &card, &bob)),
    )
    .unwrap();
    assert_eq!(keys, membership.keys());
    let post = seal_post_with_key(&card, membership.current_key(), &key, 1, NOW, b"hi").unwrap();
    assert_eq!(
        open_post_with_keys(&post, &card, &keys).unwrap().body,
        b"hi"
    );
    assert!(membership.is_member(&lxmf(&bob)));
}

/// Acceptance arm 1, codec half: a forwarded invite admits nobody.
#[test]
fn a_forwarded_invite_is_refused() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    let for_bob = invite(&key, &card, &bob);
    assert_eq!(
        join(&mut membership, &card, &carol, Some(&for_bob)),
        Err(GrantError::Refused(JoinRefusal::NotTheInvitee))
    );
    assert!(!membership.is_member(&lxmf(&carol)));
}

#[test]
fn an_invite_by_a_stranger_or_out_of_date_is_refused() {
    let key = PrivateIdentity::generate();
    let admin = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[admin.public()]);
    let mut membership = Membership::new(NOW);

    let stranger = PrivateIdentity::generate();
    let other_card = private_card(&stranger, &[]);
    let forged = invite(&stranger, &other_card, &bob);
    assert_eq!(
        join(&mut membership, &card, &bob, Some(&forged)),
        Err(GrantError::Refused(JoinRefusal::WrongChannel))
    );
    assert_eq!(
        sign_invite(&stranger, &card, &lxmf(&bob), NOW + 1),
        Err(InviteError::NotAPublisher)
    );

    let expired = sign_invite(&admin, &card, &lxmf(&bob), NOW).unwrap();
    assert_eq!(
        join(&mut membership, &card, &bob, Some(&expired)),
        Err(GrantError::Refused(JoinRefusal::InviteExpired))
    );

    let mut tampered = invite(&admin, &card, &bob);
    let at = INVITE_MAGIC.len() + 2 * ADDRESS_LEN;
    tampered[at] ^= 1;
    assert_eq!(
        join(&mut membership, &card, &bob, Some(&tampered)),
        Err(GrantError::Refused(JoinRefusal::BadInvite))
    );
    assert!(join(
        &mut membership,
        &card,
        &bob,
        Some(&invite(&admin, &card, &bob))
    )
    .is_ok());
}

#[test]
fn a_public_channel_takes_no_invites() {
    let key = PrivateIdentity::generate();
    let card = verify_card(
        &sign_card(
            &key,
            &CardDraft {
                kind: ChannelKind::Public,
                issued_at: NOW,
                name: "news",
                description: "",
                content_key: Some([1; CONTENT_KEY_LEN]),
                publishers_version: 1,
                publishers: &[],
                owner: None,
                stamp: [0; CARD_STAMP_LEN],
            },
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        sign_invite(&key, &card, &[0; ADDRESS_LEN], NOW + 1),
        Err(InviteError::NotPrivate)
    );
}

/// Acceptance arm 2, codec half: removal rotates, and the removed member
/// neither opens new posts nor fetches the keys again.
#[test]
fn a_removed_member_cannot_read_what_follows() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    let bob_keys = join(
        &mut membership,
        &card,
        &bob,
        Some(&invite(&key, &card, &bob)),
    )
    .unwrap();
    join(
        &mut membership,
        &card,
        &dave,
        Some(&invite(&key, &card, &dave)),
    )
    .unwrap();
    let before = seal_post_with_key(&card, membership.current_key(), &key, 1, NOW, b"1").unwrap();

    assert!(membership.remove(&lxmf(&bob), NOW));
    assert!(!membership.remove(&lxmf(&bob), NOW), "removed once");
    let after = seal_post_with_key(&card, membership.current_key(), &key, 2, NOW, b"2").unwrap();

    assert_eq!(
        open_post_with_keys(&before, &card, &bob_keys).unwrap().body,
        b"1"
    );
    assert_eq!(
        open_post_with_keys(&after, &card, &bob_keys),
        Err(PostError::Decrypt)
    );
    assert_eq!(
        join(&mut membership, &card, &bob, None),
        Err(GrantError::Refused(JoinRefusal::NotAMember))
    );
    let dave_keys = join(&mut membership, &card, &dave, None).unwrap();
    assert_eq!(dave_keys.len(), 2);
    for (post, body) in [(&before, b"1"), (&after, b"2")] {
        assert_eq!(
            &open_post_with_keys(post, &card, &dave_keys).unwrap().body,
            body
        );
    }
}

/// TASK-191: an invite admits once. A removed member who still holds the
/// invite he joined with, within its term, is refused; a fresh invite after
/// the removal admits him again.
#[test]
fn a_removed_member_is_not_readmitted_by_his_old_invite() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    let old_invite = invite(&key, &card, &bob);
    join(&mut membership, &card, &bob, Some(&old_invite)).unwrap();
    assert!(membership.remove(&lxmf(&bob), NOW));

    assert_eq!(
        join(&mut membership, &card, &bob, Some(&old_invite)),
        Err(GrantError::Refused(JoinRefusal::InviteUsed))
    );
    assert!(!membership.is_member(&lxmf(&bob)));

    let fresh = sign_invite(&key, &card, &lxmf(&bob), NOW + 7200).unwrap();
    assert_eq!(
        join(&mut membership, &card, &bob, Some(&fresh)).unwrap(),
        membership.keys()
    );
}

/// A member who sends his invite again is still a member: the invite was
/// redeemed by him, and he may have the keys anyway.
#[test]
fn a_member_may_repeat_his_invite() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    let bob_invite = invite(&key, &card, &bob);
    join(&mut membership, &card, &bob, Some(&bob_invite)).unwrap();
    assert_eq!(
        join(&mut membership, &card, &bob, Some(&bob_invite)).unwrap(),
        membership.keys()
    );
}

/// A redeemed invite is forgotten once it expires: past its term it admits
/// nobody anyway.
#[test]
fn a_redeemed_invite_is_forgotten_after_its_term() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    join(
        &mut membership,
        &card,
        &bob,
        Some(&invite(&key, &card, &bob)),
    )
    .unwrap();
    assert_eq!(membership.redeemed_count(), 1);
    let channel = card.destination().hash;
    let later = sign_invite(&key, &card, &lxmf(&dave), NOW + 7 * 3600).unwrap();
    membership.answer(
        &build_join(&dave, &channel, Some(&later)),
        &card,
        NOW + 3600,
    );
    assert_eq!(membership.redeemed_count(), 1, "Bob's expired, Dave's kept");
}

/// Acceptance arm 3: the planned rotation is due after a week, not before.
#[test]
fn the_planned_rotation_is_due_after_a_week() {
    let mut membership = Membership::new(NOW);
    assert!(!membership.rotation_due(NOW + KEY_ROTATION_SECS - 1));
    assert!(membership.rotation_due(NOW + KEY_ROTATION_SECS));
    let old = *membership.current_key();
    membership.rotate(NOW + KEY_ROTATION_SECS);
    assert_ne!(*membership.current_key(), old);
    assert_eq!(membership.keys()[1], old);
    assert!(!membership.rotation_due(NOW + KEY_ROTATION_SECS + 1));
}

#[test]
fn keys_beyond_the_cap_are_dropped_oldest_first() {
    let mut membership = Membership::new(NOW);
    let first = *membership.current_key();
    for _ in 0..MAX_CONTENT_KEYS {
        membership.rotate(NOW);
    }
    assert_eq!(membership.keys().len(), MAX_CONTENT_KEYS);
    assert!(!membership.keys().contains(&first));
}

#[test]
fn a_grant_opens_only_for_its_requester_and_channel() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let channel = card.destination().hash;
    let mut membership = Membership::new(NOW);
    let answer = membership.answer(
        &build_join(&bob, &channel, Some(&invite(&key, &card, &bob))),
        &card,
        NOW,
    );
    assert_eq!(
        open_grant(&carol, &channel, &answer),
        Err(GrantError::NotForMe)
    );
    assert_eq!(
        open_grant(&bob, &[0; ADDRESS_LEN], &answer),
        Err(GrantError::WrongChannel)
    );
}

#[test]
fn a_tampered_join_or_answer_never_panics() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let channel = card.destination().hash;
    let mut membership = Membership::new(NOW);
    let raw = build_join(&bob, &channel, Some(&invite(&key, &card, &bob)));
    for cut in [0, 4, 30, raw.len() / 2, raw.len() - 1] {
        let answer = membership.answer(&raw[..cut], &card, NOW);
        assert!(matches!(
            open_grant(&bob, &channel, &answer),
            Err(GrantError::Refused(
                JoinRefusal::Malformed | JoinRefusal::BadSignature
            ))
        ));
    }
    let mut flipped = raw.clone();
    flipped[JOIN_MAGIC.len() + ADDRESS_LEN + 10] ^= 1;
    assert_eq!(
        open_grant(&bob, &channel, &membership.answer(&flipped, &card, NOW)),
        Err(GrantError::Refused(JoinRefusal::BadSignature))
    );
    for junk in [&b""[..], b"MCN1", b"MCN1\xff", b"MCG1", b"MCG1junk"] {
        assert!(open_grant(&bob, &channel, junk).is_err());
    }
}

#[test]
fn every_refusal_round_trips_its_code() {
    for refusal in JoinRefusal::ALL {
        assert_eq!(JoinRefusal::from_code(refusal.code()), Some(refusal));
    }
}

/// A restored membership keeps its keys, members and
/// rotation time, and still answers a member's join.
#[test]
fn a_membership_survives_its_snapshot() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    join(
        &mut membership,
        &card,
        &bob,
        Some(&invite(&key, &card, &bob)),
    )
    .unwrap();
    membership.rotate(NOW + 1);

    let mut restored = Membership::decode(&membership.encode()).unwrap();
    assert_eq!(restored.keys(), membership.keys());
    assert!(restored.is_member(&lxmf(&bob)));
    assert_eq!(restored.member_count(), 1);
    assert!(!restored.rotation_due(NOW + KEY_ROTATION_SECS));
    assert!(restored.rotation_due(NOW + 1 + KEY_ROTATION_SECS));
    assert_eq!(
        join(&mut restored, &card, &bob, None).unwrap(),
        membership.keys()
    );
}

/// TASK-191: the redeemed invites survive the snapshot, so a restart does
/// not reopen the door for a removed member.
#[test]
fn a_redeemed_invite_survives_the_snapshot() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    let old_invite = invite(&key, &card, &bob);
    join(&mut membership, &card, &bob, Some(&old_invite)).unwrap();
    assert!(membership.remove(&lxmf(&bob), NOW));

    let mut restored = Membership::decode(&membership.encode()).unwrap();
    assert_eq!(restored.redeemed_count(), 1);
    assert_eq!(
        join(&mut restored, &card, &bob, Some(&old_invite)),
        Err(GrantError::Refused(JoinRefusal::InviteUsed))
    );
}

/// TASK-409, open: the host's state rides in `messages.db`, so a restore
/// from a backup taken before a removal brings the removed member back. He
/// is listed again, the keys are granted to him again, and the posts that
/// follow are sealed under the key he already held.
#[test]
#[ignore = "TASK-409 open: a restore undoes a removal; the cure is the user's choice"]
fn a_removed_member_stays_out_after_a_restore_from_before_the_removal() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    let bob_keys = join(
        &mut membership,
        &card,
        &bob,
        Some(&invite(&key, &card, &bob)),
    )
    .unwrap();
    let backup = membership.encode();
    assert!(membership.remove(&lxmf(&bob), NOW));

    let mut restored = Membership::decode(&backup).unwrap();
    let after = seal_post_with_key(&card, restored.current_key(), &key, 2, NOW, b"2").unwrap();
    let readable = open_post_with_keys(&after, &card, &bob_keys).is_ok();
    let listed = restored.is_member(&lxmf(&bob));
    let regranted = join(&mut restored, &card, &bob, None).is_ok();
    assert_eq!(
        (readable, listed, regranted),
        (false, false, false),
        "the removed member reads the next post, is listed, gets the keys"
    );
}

#[test]
fn a_corrupt_membership_snapshot_is_refused() {
    let key = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let card = private_card(&key, &[]);
    let mut membership = Membership::new(NOW);
    join(
        &mut membership,
        &card,
        &bob,
        Some(&invite(&key, &card, &bob)),
    )
    .unwrap();
    let good = membership.encode();
    for len in 0..good.len() {
        assert!(Membership::decode(&good[..len]).is_none(), "cut at {len}");
    }
    let mut longer = good.to_vec();
    longer.push(0);
    assert!(Membership::decode(&longer).is_none(), "trailing byte");
    let mut no_keys = good.to_vec();
    no_keys[8] = 0;
    assert!(Membership::decode(&no_keys).is_none(), "no key");
}
