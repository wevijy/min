// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::channel::card::CARD_STAMP_LEN;
use crate::channel::card::{sign_card, verify_card, CardDraft, ChannelKind, CONTENT_KEY_LEN};
use min_identity::PublicIdentity;

fn card(key: &PrivateIdentity, publishers: &[PublicIdentity]) -> ChannelCard {
    verify_card(
        &sign_card(
            key,
            &CardDraft {
                kind: ChannelKind::Public,
                issued_at: 1_790_000_000,
                name: "Новости района",
                description: "",
                content_key: Some([9; CONTENT_KEY_LEN]),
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

#[test]
fn a_post_round_trips_for_the_channel_key_and_a_listed_publisher() {
    let key = PrivateIdentity::generate();
    let admin = PrivateIdentity::generate();
    let card = card(&key, &[admin.public()]);
    for (signer, seq) in [(&key, 1), (&admin, 7)] {
        let bytes = seal_post(&card, signer, seq, 1_790_000_100, b"hello").unwrap();
        let post = open_post(&bytes, &card).unwrap();
        assert_eq!(post.publisher, signer.hash());
        assert_eq!(post.seq, seq);
        assert_eq!(post.created_at, 1_790_000_100);
        assert_eq!(post.body, b"hello");
        assert_eq!(post_position(&bytes), Some((signer.hash(), seq)));
    }
}

/// Acceptance of S2, codec half: a post signed by a key the reader's card
/// does not list is refused, even though it is well formed and decrypts.
#[test]
fn a_post_from_a_key_outside_the_list_is_refused() {
    let key = PrivateIdentity::generate();
    let admin = PrivateIdentity::generate();
    let with_admin = card(&key, &[admin.public()]);
    let without_admin = card(&key, &[]);
    let bytes = seal_post(&with_admin, &admin, 1, 0, b"hi").unwrap();
    assert_eq!(
        open_post(&bytes, &without_admin),
        Err(PostError::NotAPublisher)
    );
    assert_eq!(
        seal_post(&without_admin, &admin, 1, 0, b"hi"),
        Err(PostError::NotAPublisher),
        "the author refuses it too"
    );
}

#[test]
fn a_flipped_byte_is_refused() {
    let key = PrivateIdentity::generate();
    let card = card(&key, &[]);
    let bytes = seal_post(&card, &key, 1, 0, b"some post").unwrap();
    let mut positions: Vec<usize> = (0..bytes.len()).step_by(29).collect();
    positions.push(bytes.len() - 1);
    for at in &positions {
        let mut bad = bytes.clone();
        bad[*at] ^= 0x01;
        assert!(
            open_post(&bad, &card).is_err(),
            "byte {at} flipped, post accepted"
        );
    }
    assert!(
        positions.len() > 100,
        "proof of execution: {}",
        positions.len()
    );
}

#[test]
fn a_post_of_another_channel_is_refused() {
    let ours = PrivateIdentity::generate();
    let theirs = PrivateIdentity::generate();
    let bytes = seal_post(&card(&theirs, &[]), &theirs, 1, 0, b"x").unwrap();
    assert_eq!(
        open_post(&bytes, &card(&ours, &[])),
        Err(PostError::WrongChannel)
    );
}

#[test]
fn an_overlong_body_is_refused_on_build() {
    let key = PrivateIdentity::generate();
    let body = vec![0; MAX_POST_BODY_BYTES + 1];
    assert_eq!(
        seal_post(&card(&key, &[]), &key, 1, 0, &body),
        Err(PostError::BodyTooLong(MAX_POST_BODY_BYTES + 1))
    );
}

#[test]
fn cursor_round_trips_and_covers() {
    let a = [1; ADDRESS_LEN];
    let b = [2; ADDRESS_LEN];
    let cursor: Cursor = vec![(a, 3), (b, 0)];
    assert_eq!(
        decode_cursor(&encode_cursor(&cursor).unwrap()),
        Some(cursor.clone())
    );
    assert!(cursor_covers(&cursor, &a, 3));
    assert!(!cursor_covers(&cursor, &a, 4));
    assert!(!cursor_covers(&cursor, &b, 1));
    assert!(!cursor_covers(&cursor, &[3; ADDRESS_LEN], 1));
    assert_eq!(decode_cursor(&[]), None);
    assert_eq!(decode_cursor(&[1, 0]), None);
    let too_long: Cursor = (0..=MAX_CURSOR_ENTRIES)
        .map(|i| ([i as u8; ADDRESS_LEN], 1))
        .collect();
    assert_eq!(encode_cursor(&too_long), None);
}

#[test]
fn bundle_round_trips_and_sets_more_at_the_ceiling() {
    let small: Vec<Vec<u8>> = vec![b"one".to_vec(), b"two".to_vec()];
    let bytes = encode_bundle(small.iter().map(Vec::as_slice));
    assert_eq!(decode_bundle(&bytes), Some((small, false)));
    let big = vec![0u8; MAX_BUNDLE_BYTES / 2];
    let posts = [big.as_slice(), big.as_slice(), big.as_slice()];
    let (decoded, more) = decode_bundle(&encode_bundle(posts)).unwrap();
    assert_eq!(
        decoded.len(),
        1,
        "two halves plus headers exceed the ceiling"
    );
    assert!(more);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(decode_bundle(&trailing), None);
    assert_eq!(decode_bundle(&bytes[..bytes.len() - 1]), None);
}

#[test]
fn labels_are_distinct_and_outside_the_upgrade_prefix() {
    assert!(LABEL_POST.starts_with(b"min-channel-post-v1/"));
    assert!(!LABEL_POST.starts_with(b"min-link-pq-upgrade-v1/"));
    assert_ne!(LABEL_POST, crate::channel::card::LABEL_CARD);
    assert_ne!(LABEL_POST, crate::channel::card::LABEL_OWNER);
}

#[test]
fn a_posts_request_carries_the_token_or_none() {
    let channel = [1; ADDRESS_LEN];
    let cursor: Cursor = vec![([2; ADDRESS_LEN], 5)];
    let token = [9; TOKEN_LEN];
    let with = encode_posts_request(&channel, &cursor, Some(&token)).unwrap();
    let decoded = decode_posts_request(&with).unwrap();
    assert_eq!(decoded.channel, channel);
    assert_eq!(decoded.cursor, cursor);
    assert_eq!(decoded.token, Some(token));
    let without = encode_posts_request(&channel, &cursor, None).unwrap();
    assert_eq!(decode_posts_request(&without).unwrap().token, None);
    // A tail that is neither empty nor a token is refused.
    assert!(decode_posts_request(&with[..with.len() - 1]).is_none());
    for len in 0..with.len() {
        let _ = decode_posts_request(&with[..len]);
    }
}
