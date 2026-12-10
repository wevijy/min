// SPDX-License-Identifier: Apache-2.0
use super::*;

fn draft<'a>(owner: Option<&'a PrivateIdentity>) -> CardDraft<'a> {
    CardDraft {
        kind: ChannelKind::Public,
        issued_at: 1_790_000_000,
        name: "Новости района",
        description: "Объявления и встречи",
        content_key: Some([7; CONTENT_KEY_LEN]),
        publishers_version: 1,
        publishers: &[],
        owner,
        stamp: [0; CARD_STAMP_LEN],
    }
}

#[test]
fn card_round_trips_without_owner() {
    let channel_key = PrivateIdentity::generate();
    let bytes = sign_card(&channel_key, &draft(None)).unwrap();
    let card = verify_card(&bytes).unwrap();
    assert_eq!(card.kind, ChannelKind::Public);
    assert_eq!(card.issued_at, 1_790_000_000);
    assert_eq!(card.name, "Новости района");
    assert_eq!(card.description, "Объявления и встречи");
    assert_eq!(card.channel.hash(), channel_key.hash());
    assert!(card.owner.is_none());
}

#[test]
fn card_round_trips_with_owner() {
    let channel_key = PrivateIdentity::generate();
    let owner = PrivateIdentity::generate();
    let mut d = draft(Some(&owner));
    d.kind = ChannelKind::Private;
    d.content_key = None;
    let card = verify_card(&sign_card(&channel_key, &d).unwrap()).unwrap();
    assert_eq!(card.kind, ChannelKind::Private);
    assert_eq!(card.owner.map(|o| o.hash()), Some(owner.hash()));
}

/// Acceptance of S1, codec half: one flipped byte anywhere in the card fails
/// verification. Every 53rd byte plus the first and last, so each field is hit.
#[test]
fn a_flipped_byte_anywhere_is_refused() {
    let channel_key = PrivateIdentity::generate();
    let owner = PrivateIdentity::generate();
    let bytes = sign_card(&channel_key, &draft(Some(&owner))).unwrap();
    let mut positions: Vec<usize> = (0..bytes.len()).step_by(53).collect();
    positions.push(bytes.len() - 1);
    for at in &positions {
        let mut bad = bytes.clone();
        bad[*at] ^= 0x01;
        assert!(
            verify_card(&bad).is_err(),
            "byte {at} of {} flipped, card accepted",
            bytes.len()
        );
    }
    assert!(
        positions.len() > 100,
        "proof of execution: {} positions",
        positions.len()
    );
}

/// Another identity's key in the owner slot: the owner signature is the one
/// that fails, not merely the channel signature over the body.
#[test]
fn a_foreign_owner_is_refused_by_the_owner_signature() {
    let channel_key = PrivateIdentity::generate();
    let owner = PrivateIdentity::generate();
    let mut bytes = sign_card(&channel_key, &draft(Some(&owner))).unwrap();
    let stranger = PrivateIdentity::generate().public_hybrid_bytes();
    let at = bytes
        .windows(HYBRID_PUBLIC_LEN)
        .position(|w| w == owner.public_hybrid_bytes().as_slice())
        .unwrap();
    bytes[at..at + HYBRID_PUBLIC_LEN].copy_from_slice(&stranger);
    assert_eq!(verify_card(&bytes), Err(CardError::BadOwnerSignature));
}

#[test]
fn truncated_and_padded_cards_are_refused() {
    let bytes = sign_card(&PrivateIdentity::generate(), &draft(None)).unwrap();
    assert_eq!(verify_card(&[]), Err(CardError::Malformed));
    assert!(verify_card(&bytes[..bytes.len() - 1]).is_err());
    let mut padded = bytes.clone();
    padded.push(0);
    assert!(verify_card(&padded).is_err());
}

#[test]
fn overlong_fields_are_refused_on_build() {
    let key = PrivateIdentity::generate();
    let long_name = "x".repeat(MAX_NAME_BYTES + 1);
    let mut d = draft(None);
    d.name = &long_name;
    assert_eq!(
        sign_card(&key, &d),
        Err(CardError::NameTooLong(MAX_NAME_BYTES + 1))
    );
    let long_description = "x".repeat(MAX_DESCRIPTION_BYTES + 1);
    let mut d = draft(None);
    d.description = &long_description;
    assert_eq!(
        sign_card(&key, &d),
        Err(CardError::DescriptionTooLong(MAX_DESCRIPTION_BYTES + 1))
    );
}

#[test]
fn the_channel_address_is_min_channel_of_the_channel_key() {
    let key = PrivateIdentity::generate();
    let card = verify_card(&sign_card(&key, &draft(None)).unwrap()).unwrap();
    let expected = Destination::single_input(&key.public(), "min", &["channel"]).unwrap();
    assert_eq!(card.destination().hash, expected.hash);
    let delivery = Destination::single_input(&key.public(), "lxmf", &["delivery"]).unwrap();
    assert_ne!(card.destination().hash, delivery.hash);
}

#[test]
fn pointer_golden_bytes() {
    let key = PrivateIdentity::generate();
    let bytes = sign_card(
        &key,
        &CardDraft {
            name: "min",
            stamp: [9; CARD_STAMP_LEN],
            ..draft(None)
        },
    )
    .unwrap();
    let card = verify_card(&bytes).unwrap();
    assert_eq!(card.stamp, [9; CARD_STAMP_LEN]);
    let pointer = encode_pointer(&card, &bytes);
    let mut expected = vec![0x04, 0x00];
    expected.extend_from_slice(&card_hash(&bytes));
    expected.extend_from_slice(&[9; CARD_STAMP_LEN]);
    expected.extend_from_slice(&[0x00, 0x03, b'm', b'i', b'n']);
    assert_eq!(pointer, expected);
    assert_eq!(
        decode_pointer(&pointer),
        Some(CardPointer {
            kind: ChannelKind::Public,
            card_hash: card_hash(&bytes),
            stamp: [9; CARD_STAMP_LEN],
            name: "min".to_string(),
        })
    );
}

#[test]
fn malformed_pointers_are_refused() {
    let key = PrivateIdentity::generate();
    let bytes = sign_card(&key, &draft(None)).unwrap();
    let pointer = encode_pointer(&verify_card(&bytes).unwrap(), &bytes);
    assert!(decode_pointer(&pointer[..pointer.len() - 1]).is_none());
    // Trailing bytes are accepted: `a_channel_pointer_with_trailing_bytes_decodes`.
    let mut bad_kind = pointer.clone();
    bad_kind[1] = 7;
    assert!(decode_pointer(&bad_kind).is_none());
    assert!(decode_pointer(&[]).is_none());
}

/// TASK-685 (M3): a newer build may append fields after the name; the first
/// build reads the pointer it knows and skips the rest. An unknown tag is not
/// a pointer.
#[test]
fn a_channel_pointer_with_trailing_bytes_decodes() {
    let key = PrivateIdentity::generate();
    let bytes = sign_card(&key, &draft(None)).unwrap();
    let pointer = encode_pointer(&verify_card(&bytes).unwrap(), &bytes);
    let extended = [&pointer[..], &[0xEE, 0x00, 0xFF][..]].concat();
    assert!(decode_pointer(&pointer).is_some(), "control");
    assert_eq!(decode_pointer(&extended), decode_pointer(&pointer));
    let mut unknown_tag = pointer.clone();
    unknown_tag[0] = 0x7F;
    assert!(decode_pointer(&unknown_tag).is_none());
    assert_eq!(
        crate::profile::decode(&extended),
        crate::profile::Profile::default()
    );
}

/// A pointer is neither a profile nor a PN card, and they are not pointers.
#[test]
fn pointer_profile_and_pn_card_are_told_apart() {
    let key = PrivateIdentity::generate();
    let bytes = sign_card(&key, &draft(None)).unwrap();
    let pointer = encode_pointer(&verify_card(&bytes).unwrap(), &bytes);
    let profile = crate::profile::decode(&pointer);
    assert_eq!(profile.name, "", "a channel pointer is not a contact name");
    assert!(crate::pn_announce::decode(&pointer).is_none());
    assert!(decode_pointer(&crate::profile::encode("alice", "hi", None)).is_none());
    assert!(decode_pointer(&crate::pn_announce::encode(true, 1, 10, 0, "node")).is_none());
    assert!(is_channel_app_data(&pointer));
}

/// The pointer rides in one announce next to its signature.
#[test]
fn the_worst_pointer_fits_an_announce() {
    let worst = POINTER_MIN_LEN + MAX_NAME_BYTES;
    assert!(worst <= min_packet::announce::MAX_APP_DATA_LEN);
    assert!(
        min_packet::announce::MIN_ANNOUNCE_LEN_HEADER1 + worst
            <= min_packet::mtu::ORIGINATOR_WIRE_MAX
    );
}

#[test]
fn labels_are_distinct_and_outside_the_upgrade_prefix() {
    assert_ne!(LABEL_CARD, LABEL_OWNER);
    for label in [LABEL_CARD, LABEL_OWNER] {
        assert!(label.starts_with(b"min-channel-card-v1/"));
        assert!(!label.starts_with(b"min-link-pq-upgrade-v1/"));
    }
}

fn expectation(key: &PrivateIdentity, bytes: &[u8]) -> FetchExpectation {
    FetchExpectation {
        channel_hash: channel_destination(&key.public()).hash,
        link_key: key.public().to_bytes(),
        card_hash: card_hash(bytes),
    }
}

#[test]
fn a_fetched_card_is_accepted_when_everything_matches() {
    let key = PrivateIdentity::generate();
    let bytes = sign_card(&key, &draft(None)).unwrap();
    let card = accept_fetched(&bytes, &expectation(&key, &bytes)).unwrap();
    assert_eq!(card.name, "Новости района");
}

/// Acceptance of S1: a card with one byte altered fails the signature check
/// even when the pointer names exactly those bytes (a host serving what it
/// announced, but not what the channel key signed).
#[test]
fn an_altered_card_under_its_own_pointer_fails_the_signature() {
    let key = PrivateIdentity::generate();
    let bytes = sign_card(&key, &draft(None)).unwrap();
    let mut expect = expectation(&key, &bytes);
    // `issued_at` sits right after magic and kind; the last byte is the
    // channel signature itself.
    for at in [CARD_MAGIC.len() + 1, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[at] ^= 0x01;
        expect.card_hash = card_hash(&bad);
        assert_eq!(
            accept_fetched(&bad, &expect),
            Err(FetchError::Card(CardError::BadChannelSignature)),
            "byte {at}"
        );
    }
}

#[test]
fn a_card_other_than_the_pointer_named_is_refused() {
    let key = PrivateIdentity::generate();
    let old = sign_card(&key, &draft(None)).unwrap();
    let new = sign_card(
        &key,
        &CardDraft {
            issued_at: 1_790_000_001,
            ..draft(None)
        },
    )
    .unwrap();
    assert_eq!(
        accept_fetched(&new, &expectation(&key, &old)),
        Err(FetchError::HashMismatch)
    );
}

/// A valid card of another channel: refused by the key that answered the Link,
/// and, if that key is the other channel's too, by the address.
#[test]
fn a_valid_card_of_another_channel_is_refused() {
    let ours = PrivateIdentity::generate();
    let theirs = PrivateIdentity::generate();
    let bytes = sign_card(&theirs, &draft(None)).unwrap();
    let mut expect = expectation(&ours, &bytes);
    assert_eq!(accept_fetched(&bytes, &expect), Err(FetchError::WrongKey));
    expect.link_key = theirs.public().to_bytes();
    assert_eq!(
        accept_fetched(&bytes, &expect),
        Err(FetchError::WrongAddress)
    );
}

#[test]
fn publishers_and_content_key_round_trip() {
    let key = PrivateIdentity::generate();
    let admins = [
        PrivateIdentity::generate().public(),
        PrivateIdentity::generate().public(),
    ];
    let card = verify_card(
        &sign_card(
            &key,
            &CardDraft {
                publishers_version: 3,
                publishers: &admins,
                ..draft(None)
            },
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(card.content_key, Some([7; CONTENT_KEY_LEN]));
    assert_eq!(card.publishers_version, 3);
    assert_eq!(card.publishers, admins);
    assert!(
        card.publisher(&key.hash()).is_some(),
        "the channel key always publishes"
    );
    assert!(card.publisher(&admins[1].hash()).is_some());
    assert!(card
        .publisher(&PrivateIdentity::generate().hash())
        .is_none());
}

#[test]
fn the_content_key_follows_the_kind() {
    let key = PrivateIdentity::generate();
    let public_without = CardDraft {
        content_key: None,
        ..draft(None)
    };
    assert_eq!(
        sign_card(&key, &public_without),
        Err(CardError::ContentKeyMismatch)
    );
    let private_with = CardDraft {
        kind: ChannelKind::Private,
        ..draft(None)
    };
    assert_eq!(
        sign_card(&key, &private_with),
        Err(CardError::ContentKeyMismatch)
    );
}

#[test]
fn more_than_the_ceiling_of_publishers_is_refused() {
    let key = PrivateIdentity::generate();
    let admins: Vec<_> = (0..=MAX_PUBLISHERS)
        .map(|_| PrivateIdentity::generate().public())
        .collect();
    assert_eq!(
        sign_card(
            &key,
            &CardDraft {
                publishers: &admins,
                ..draft(None)
            }
        ),
        Err(CardError::TooManyPublishers(MAX_PUBLISHERS + 1))
    );
    let full = sign_card(
        &key,
        &CardDraft {
            publishers: &admins[..MAX_PUBLISHERS],
            ..draft(None)
        },
    )
    .unwrap();
    assert_eq!(verify_card(&full).unwrap().publishers.len(), MAX_PUBLISHERS);
}

/// CHANNEL-S6: what a full publisher list costs on the air, the
/// input to D4 (the ceiling of 16 drops to 8–9 if this price is too high).
#[test]
fn a_card_with_the_full_publisher_list_has_a_known_size() {
    let key = PrivateIdentity::generate();
    let owner = PrivateIdentity::generate();
    let admins: Vec<_> = (0..MAX_PUBLISHERS)
        .map(|_| PrivateIdentity::generate().public())
        .collect();
    let bare = CardDraft {
        name: "",
        description: "",
        publishers: &admins,
        ..draft(None)
    };
    let signature = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN;
    let formula = CARD_MAGIC.len()
        + 1
        + 8
        + HYBRID_PUBLIC_LEN
        + 2
        + 2
        + 1
        + CONTENT_KEY_LEN
        + 4
        + 1
        + MAX_PUBLISHERS * HYBRID_PUBLIC_LEN
        + 1
        + CARD_STAMP_LEN
        + signature;
    let card = sign_card(&key, &bare).unwrap();
    assert_eq!(card.len(), formula);
    assert_eq!(card.len(), 37_733);

    let bound = sign_card(
        &key,
        &CardDraft {
            owner: Some(&owner),
            ..bare
        },
    )
    .unwrap();
    assert_eq!(bound.len(), formula + HYBRID_PUBLIC_LEN + signature);
    assert_eq!(bound.len(), 43_122);
}

/// `CHANNEL-S7`: the stamp pays for one channel address, not for any.
///
/// The addresses are fixed: a stamp of cost 6 is also valid for a random
/// other address with probability 2^-6, so random addresses made this test
/// fail once in 64 runs. Generation is a deterministic counter search, so
/// with fixed addresses the verdict is too.
#[test]
fn a_card_stamp_pays_for_its_own_channel_only() {
    let cost = 6;
    let mine = [0x11; ADDRESS_LEN];
    let other = [0x22; ADDRESS_LEN];
    let stamp = generate_card_stamp(&mine, cost);
    assert!(card_stamp_valid(&mine, &stamp, cost));
    assert!(!card_stamp_valid(&other, &stamp, cost));
    assert!(!card_stamp_valid(&mine, &[0; CARD_STAMP_LEN], 16));
    assert!(card_stamp_valid(&other, &[0; CARD_STAMP_LEN], 0));
}

/// The stamp sits under the channel signature: a card cannot be re-stamped
/// by anyone but the channel.
#[test]
fn a_changed_card_stamp_breaks_the_signature() {
    let key = PrivateIdentity::generate();
    let stamp = [5; CARD_STAMP_LEN];
    let mut bytes = sign_card(
        &key,
        &CardDraft {
            stamp,
            ..draft(None)
        },
    )
    .unwrap();
    let at = bytes
        .windows(CARD_STAMP_LEN)
        .rposition(|w| w == stamp)
        .unwrap();
    bytes[at] ^= 1;
    assert!(verify_card(&bytes).is_err());
}

#[test]
fn a_short_hybrid_signature_is_refused_not_a_panic() {
    let signer = PrivateIdentity::generate().public();
    assert!(
        signer.mldsa_public().is_some(),
        "the split is reached only with an ML-DSA key"
    );
    for len in [0, ED25519_SIG_LEN - 1, ED25519_SIG_LEN] {
        assert!(!verify_hybrid(&signer, &[0; SIGNED_LEN], &vec![0; len]));
    }
}
