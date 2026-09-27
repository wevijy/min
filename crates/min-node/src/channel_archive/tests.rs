// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::channel_card::CARD_STAMP_LEN;
use crate::channel_card::{sign_card, verify_card, CardDraft, ChannelKind, CONTENT_KEY_LEN};
use crate::config::PropagationConfig;
use min_identity::PrivateIdentity;

const COST: u32 = 8;

fn signed_card(key: &PrivateIdentity) -> Vec<u8> {
    sign_card(
        key,
        &CardDraft {
            kind: ChannelKind::Public,
            issued_at: 1_790_000_000,
            name: "Новости района",
            description: "",
            content_key: Some([9; CONTENT_KEY_LEN]),
            publishers_version: 1,
            publishers: &[],
            owner: None,
            stamp: [0; CARD_STAMP_LEN],
        },
    )
    .unwrap()
}

fn post(key: &PrivateIdentity, card: &[u8], seq: u64) -> Vec<u8> {
    channel_post::seal_post(&verify_card(card).unwrap(), key, seq, 0, b"hello").unwrap()
}

fn stamped(card: &[u8], post: &[u8]) -> Vec<u8> {
    let mut raw = upload_body(card, post);
    let material = stamp::envelope_stamp_material(&raw);
    raw.extend_from_slice(&stamp::generate_envelope_stamp(&material, COST));
    raw
}

fn policy(enforce_stamps: bool) -> IngestPolicy {
    IngestPolicy::anonymous(&PropagationConfig {
        enforce_stamps,
        stamp_cost: COST,
        ..PropagationConfig::default()
    })
}

fn ingest(store: &Store, raw: &[u8], enforce_stamps: bool) -> Verdict {
    ingest_upload(
        store,
        raw,
        0,
        policy(enforce_stamps),
        0,
        &mut StampWorkBudget::unlimited(),
    )
}

#[test]
fn a_paid_post_is_archived_once() {
    let store = Store::open_in_memory().unwrap();
    let key = PrivateIdentity::generate();
    let card = signed_card(&key);
    let raw = stamped(&card, &post(&key, &card, 1));
    assert_eq!(ingest(&store, &raw, true), Verdict::Accepted);
    assert_eq!(ingest(&store, &raw, true), Verdict::Duplicate);
    let channel = verify_card(&card).unwrap().destination().hash;
    assert_eq!(store.channel_archive_posts(&channel).unwrap().len(), 1);
    assert_eq!(
        store.channel_archive_card(&channel).unwrap().as_deref(),
        Some(card.as_slice())
    );
}

/// Acceptance arm «без штампа» of S3: a zero stamp at cost 8 is refused and
/// nothing is stored. Counterfactual in the same test: with the stamp check
/// off the same bytes are taken.
#[test]
fn an_unpaid_upload_is_refused_and_taken_with_the_check_off() {
    let store = Store::open_in_memory().unwrap();
    let key = PrivateIdentity::generate();
    let card = signed_card(&key);
    let mut raw = upload_body(&card, &post(&key, &card, 1));
    raw.extend_from_slice(&[0; STAMP_SIZE]);
    let channel = verify_card(&card).unwrap().destination().hash;

    assert_eq!(
        ingest(&store, &raw, true),
        Verdict::Refused(ArchiveRefusal::InvalidStamp)
    );
    assert!(store.channel_archive_posts(&channel).unwrap().is_empty());

    assert_eq!(ingest(&store, &raw, false), Verdict::Accepted);
    assert_eq!(store.channel_archive_posts(&channel).unwrap().len(), 1);
}

#[test]
fn a_post_of_another_channel_is_refused() {
    let store = Store::open_in_memory().unwrap();
    let key = PrivateIdentity::generate();
    let other = PrivateIdentity::generate();
    let card = signed_card(&key);
    let other_card = signed_card(&other);
    let raw = stamped(&card, &post(&other, &other_card, 1));
    assert_eq!(
        ingest(&store, &raw, true),
        Verdict::Refused(ArchiveRefusal::BadPost)
    );
}

#[test]
fn garbage_is_malformed_not_a_panic() {
    let store = Store::open_in_memory().unwrap();
    for raw in [&b""[..], b"MCA1", &[0xFF; 64]] {
        assert_eq!(
            ingest(&store, raw, true),
            Verdict::Refused(ArchiveRefusal::Malformed)
        );
    }
}

#[test]
fn every_verdict_round_trips() {
    let all = [
        Verdict::Accepted,
        Verdict::Duplicate,
        Verdict::Refused(ArchiveRefusal::Malformed),
        Verdict::Refused(ArchiveRefusal::NotAdmitted),
        Verdict::Refused(ArchiveRefusal::Throttled),
        Verdict::Refused(ArchiveRefusal::InvalidStamp),
        Verdict::Refused(ArchiveRefusal::BadCard),
        Verdict::Refused(ArchiveRefusal::BadPost),
        Verdict::Refused(ArchiveRefusal::OverQuota),
        Verdict::Refused(ArchiveRefusal::NodeFault),
    ];
    for verdict in all {
        assert_eq!(decode_verdict(&encode_verdict(verdict)), Some(verdict));
    }
    assert_eq!(decode_verdict(b"MCV1\x0A"), None);
}
