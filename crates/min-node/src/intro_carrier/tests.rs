// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::pq_bundle_session::{bind_verified_intro_card, build_own_intro_card};
use min_identity::{Destination, PrivateIdentity};
use min_ratchet::prekey_rotation::OfflinePrekeyStore;

/// The corpus `IntroCarrierVectorsTest.kt` reads too.
const VECTORS: &str = include_str!("vectors.txt");

struct Vectors {
    card: Vec<u8>,
    link: String,
    frames: Vec<String>,
}

fn vectors() -> Vectors {
    let value = |key: &str| {
        VECTORS
            .lines()
            .filter_map(|l| l.strip_prefix(key))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let card = hex::decode(&value("card=")[0]).unwrap();
    let link = value("link=").remove(0);
    let frames = value("frame=");
    // A corpus that lost its lines would compare nothing.
    assert_eq!((card.len(), frames.len()), (1001, 3));
    Vectors { card, link, frames }
}

/// A real card: the bytes a phone's `intro_card_export` makes.
fn real_card(name: &str) -> (Vec<u8>, [u8; min_identity::ADDRESS_LEN]) {
    let me = PrivateIdentity::generate();
    let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let spk = OfflinePrekeyStore::new(1_800_000_000).current();
    (
        build_own_intro_card(&me, &dest, &spk, name, &[0x5C; 32]),
        dest.hash,
    )
}

/// Base45 back to bytes — the reader's side, which only the phone runs.
fn base45_decode(text: &str) -> Vec<u8> {
    let digit = |c: u8| BASE45.iter().position(|a| *a == c).unwrap();
    text.as_bytes()
        .chunks(3)
        .flat_map(|g| {
            let n = g.iter().rev().fold(0usize, |acc, c| acc * 45 + digit(*c));
            if g.len() == 3 {
                vec![(n >> 8) as u8, n as u8]
            } else {
                vec![n as u8]
            }
        })
        .collect()
}

/// The frames back into the card, as `IntroQrAssembler` collects them:
/// every frame names the same total and digest, and the digest matches.
fn assemble(frames: &[String]) -> Vec<u8> {
    let raws: Vec<Vec<u8>> = frames
        .iter()
        .map(|f| base45_decode(f.strip_prefix(QR_PREFIX).unwrap()))
        .collect();
    let total = usize::from(raws[0][0]);
    assert_eq!(total, frames.len());
    let digest = raws[0][2..2 + QR_DIGEST_LEN].to_vec();
    let mut card = Vec::new();
    for (i, raw) in raws.iter().enumerate() {
        assert_eq!((usize::from(raw[0]), usize::from(raw[1])), (total, i));
        assert_eq!(raw[2..2 + QR_DIGEST_LEN], digest[..]);
        card.extend_from_slice(&raw[2 + QR_DIGEST_LEN..]);
    }
    assert_eq!(Sha256::digest(&card)[..QR_DIGEST_LEN], digest[..]);
    card
}

#[test]
fn link_matches_the_shared_corpus() {
    let v = vectors();
    assert_eq!(link(&v.card), v.link);
    assert_eq!(parse_link(&v.link), Some(v.card));
}

#[test]
fn qr_frames_match_the_shared_corpus() {
    let v = vectors();
    assert_eq!(qr_frames(&v.card).unwrap(), v.frames);
}

/// The largest card — a 64-byte name — is the 18 frames the phone shows,
/// and a real card goes round both carriers into the store the phone's
/// `intro_card_import` writes.
#[test]
fn a_real_card_goes_round_both_carriers_into_the_store() {
    let name = "Я".repeat(32);
    let (card, dest) = real_card(&name);
    let frames = qr_frames(&card).unwrap();
    assert_eq!(frames.len(), 18);
    for carried in [parse_link(&link(&card)).unwrap(), assemble(&frames)] {
        let store = min_store::Store::open_in_memory().unwrap();
        let bound = bind_verified_intro_card(&carried, &store, 9_000).unwrap();
        assert_eq!(
            (bound.dest_hash, bound.display_name.as_str()),
            (dest, name.as_str())
        );
        assert!(store.known_dest_get(dest).unwrap().unwrap().is_pq_bound());
    }
}

#[test]
fn every_frame_stays_in_the_qr_alphanumeric_mode() {
    let (card, _) = real_card("x");
    let frames = qr_frames(&card).unwrap();
    let alnum = |c: char| BASE45.contains(&(c as u8)) && c.is_ascii();
    for frame in &frames {
        assert!(frame.chars().all(alnum), "{frame}");
    }
}

#[test]
fn a_card_over_the_frame_cap_is_refused() {
    assert_eq!(qr_frames(&[]), Err(CarrierError::CardSize(0)));
    let big = vec![0u8; QR_CHUNK_BYTES * QR_MAX_FRAMES + 1];
    assert_eq!(qr_frames(&big), Err(CarrierError::CardSize(big.len())));
    assert_eq!(qr_frames(&big[1..]).unwrap().len(), QR_MAX_FRAMES);
}

#[test]
fn parse_link_refuses_what_intro_uri_refuses() {
    let good = link(&[1, 2, 3, 4]);
    assert_eq!(parse_link(&format!("  {good}\n")), Some(vec![1, 2, 3, 4]));
    assert_eq!(
        parse_link(&format!("{good}&n=x")),
        Some(vec![1, 2, 3, 4]),
        "another parameter is skipped"
    );
    for bad in [
        format!("{good}&c=AQID"), // a second card
        good.replace("min://", "mim://"),
        good.replace("intro", "contact"),
        "min://intro?c=".into(),
        "min://intro?n=x".into(),
        "min://intro?c=+/+/".into(), // plain base64, not url
        "min://intro?c=A".into(),    // no whole byte
        "min://intro?c=AQ$D".into(),
    ] {
        assert_eq!(parse_link(&bad), None, "{bad}");
    }
}

#[test]
fn parse_link_takes_padding_as_java_does() {
    assert_eq!(parse_link("min://intro?c=AQI="), Some(vec![1, 2]));
    assert_eq!(parse_link("min://intro?c=AQ=="), Some(vec![1]));
    assert_eq!(parse_link("min://intro?c=AQ="), None);
}
