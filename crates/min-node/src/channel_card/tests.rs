// SPDX-License-Identifier: Apache-2.0
use super::*;

fn draft<'a>(owner: Option<&'a PrivateIdentity>) -> CardDraft<'a> {
    CardDraft {
        kind: ChannelKind::Public,
        issued_at: 1_790_000_000,
        name: "Новости района",
        description: "Объявления и встречи",
        owner,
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
            ..draft(None)
        },
    )
    .unwrap();
    let card = verify_card(&bytes).unwrap();
    let pointer = encode_pointer(&card, &bytes);
    let mut expected = vec![0x04, 0x00];
    expected.extend_from_slice(&card_hash(&bytes));
    expected.extend_from_slice(&[0x00, 0x03, b'm', b'i', b'n']);
    assert_eq!(pointer, expected);
    assert_eq!(
        decode_pointer(&pointer),
        Some(CardPointer {
            kind: ChannelKind::Public,
            card_hash: card_hash(&bytes),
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
    let mut trailing = pointer.clone();
    trailing.push(0);
    assert!(decode_pointer(&trailing).is_none());
    let mut bad_kind = pointer.clone();
    bad_kind[1] = 7;
    assert!(decode_pointer(&bad_kind).is_none());
    assert!(decode_pointer(&[]).is_none());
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
    assert!(decode_pointer(&crate::pn_announce::encode(true, 1, 10, "node")).is_none());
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
