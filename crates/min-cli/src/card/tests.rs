// SPDX-License-Identifier: Apache-2.0
use super::*;

/// Unix seconds the scenes issue prekeys at; `now_ms` a little later.
const NOW_SECS: u64 = 1_800_000_000;
const NOW_MS: i64 = (NOW_SECS as i64 + 60) * 1000;

fn scratch_db(test: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("min-cli-card-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

fn lxmf_dest(id: &PrivateIdentity) -> [u8; min_identity::ADDRESS_LEN] {
    Destination::single_input(&id.public(), LXMF_APP_NAME, &[DELIVERY_ASPECT])
        .unwrap()
        .hash
}

/// AC#1: the card `card-show` prints goes round the link and is taken in
/// by `bind_verified_intro_card` — the call `intro_card_import` makes on the
/// phone — as the PC's LXMF address, PQ-bound and offline-addressable.
#[test]
fn the_cli_card_is_taken_in_by_the_phones_import() {
    let pc = PrivateIdentity::generate();
    let pc_store = min_store::Store::open_in_memory().unwrap();
    let card = own_card(&pc, &pc_store, "desk", NOW_SECS).unwrap();
    let link = intro_carrier::link(&card);

    let phone_store = min_store::Store::open_in_memory().unwrap();
    let carried = intro_carrier::parse_link(&link).unwrap();
    let bound =
        pq_bundle_session::bind_verified_intro_card(&carried, &phone_store, NOW_MS).unwrap();
    assert_eq!(
        (bound.dest_hash, bound.display_name.as_str()),
        (lxmf_dest(&pc), "desk")
    );
    let row = phone_store.known_dest_get(lxmf_dest(&pc)).unwrap().unwrap();
    assert!(row.is_pq_bound() && row.prekey.is_some(), "{row:?}");
}

/// The prekey in the card is the epoch the node boots with from the same
/// store, so a message sealed to it opens on the running `run`.
#[test]
fn the_card_hands_out_the_epoch_the_node_boots_with() {
    let db = scratch_db("epoch");
    let pc = PrivateIdentity::generate();
    let card = {
        let store = min_store::Store::open(&db, None).unwrap();
        own_card(&pc, &store, "", NOW_SECS).unwrap()
    };
    let phone_store = min_store::Store::open_in_memory().unwrap();
    add_card(
        &phone_store,
        &intro_carrier::link(&card),
        NOW_MS,
        &[0x5a; min_identity::ADDRESS_LEN],
    )
    .unwrap();
    let handed = phone_store
        .known_dest_get(lxmf_dest(&pc))
        .unwrap()
        .unwrap()
        .prekey
        .unwrap();

    let node_store = min_store::Store::open(&db, None).unwrap();
    let (booted, _) = pq_bundle_session::boot_own_prekeys(&node_store, NOW_SECS + 60);
    assert_eq!(handed.x25519_pub, booted.current().x25519_pub);
}

/// `card-add` takes the phone's link; the phone is then a known,
/// PQ-bound address in the PC's store.
#[test]
fn card_add_takes_the_phones_link() {
    let phone = PrivateIdentity::generate();
    let phone_card = own_card(
        &phone,
        &min_store::Store::open_in_memory().unwrap(),
        "Redmi",
        NOW_SECS,
    )
    .unwrap();
    let pc_store = min_store::Store::open_in_memory().unwrap();
    let link = format!("  {}\n", intro_carrier::link(&phone_card));
    let bound = add_card(&pc_store, &link, NOW_MS, &[0x5a; min_identity::ADDRESS_LEN]).unwrap();
    assert_eq!(
        (bound.dest_hash, bound.display_name.as_str()),
        (lxmf_dest(&phone), "Redmi")
    );
    assert!(pc_store
        .known_dest_get(lxmf_dest(&phone))
        .unwrap()
        .unwrap()
        .is_pq_bound());
}

/// Not a link, and a link whose card does not prove its address, write
/// nothing.
#[test]
fn card_add_refuses_a_foreign_text_and_a_forged_card() {
    let phone = PrivateIdentity::generate();
    let mut card = own_card(
        &phone,
        &min_store::Store::open_in_memory().unwrap(),
        "",
        NOW_SECS,
    )
    .unwrap();
    // A byte of the address: the keys no longer hash to it.
    card[2] ^= 1;
    let pc_store = min_store::Store::open_in_memory().unwrap();
    for bad in [
        "min://contact?hash=00".to_string(),
        intro_carrier::link(&card),
    ] {
        assert!(
            add_card(&pc_store, &bad, NOW_MS, &[0x5a; min_identity::ADDRESS_LEN]).is_err(),
            "{bad:.40}"
        );
    }
    let mut forged = lxmf_dest(&phone);
    forged[0] ^= 1;
    for dest in [lxmf_dest(&phone), forged] {
        assert!(pc_store.known_dest_get(dest).unwrap().is_none());
    }
}

/// The largest card — a 64-byte name — is 18 source frames, a fountain loop
/// of 36 (TASK-637), and every one fits version 14 at level L: 81 columns
/// with the quiet zone.
#[test]
fn the_largest_cards_frames_fit_version_14() {
    let pc = PrivateIdentity::generate();
    let store = min_store::Store::open_in_memory().unwrap();
    let card = own_card(&pc, &store, &"Я".repeat(32), NOW_SECS).unwrap();
    let frames = intro_carrier::qr_fountain_frames(&card).unwrap();
    assert_eq!(frames.len(), 36);
    for (frame, rendered) in frames.iter().zip(render_frames(&frames).unwrap()) {
        let code = qrcode::QrCode::with_error_correction_level(frame, qrcode::EcLevel::L).unwrap();
        assert!(
            matches!(code.version(), qrcode::Version::Normal(v) if v <= 14),
            "{:?}",
            code.version()
        );
        let width = rendered.lines().map(|l| l.chars().count()).max().unwrap();
        assert!(width <= 81, "{width} columns");
    }
}

/// TASK-611: the node's own card, pasted back into it, is refused and makes
/// no pair; the same card is taken in under any other address.
#[test]
fn cli_refuses_its_own_card() {
    let pc = PrivateIdentity::generate();
    let store = min_store::Store::open_in_memory().unwrap();
    let link = intro_carrier::link(&own_card(&pc, &store, "", NOW_SECS).unwrap());

    let own = add_card(&store, &link, NOW_MS, &own_address(&pc).unwrap());
    assert!(own.is_err(), "an own card was taken in");
    assert!(store.rendezvous_all().unwrap().is_empty());

    let other = min_store::Store::open_in_memory().unwrap();
    add_card(&other, &link, NOW_MS, &[0x5a; min_identity::ADDRESS_LEN]).unwrap();
}

/// TASK-575: the loop shows every frame at one size. A card's last frame is
/// shorter than the rest, and a QR of the least version for each frame drew
/// it smaller, so the code on the screen jumped between two sizes (the
/// phone holds one version for the loop, `qrLoopShape`). Both a short card
/// and the largest one are rendered; the live control is the frames
/// themselves, whose lengths differ.
#[test]
fn all_frames_of_the_loop_have_one_size() {
    let pc = PrivateIdentity::generate();
    let store = min_store::Store::open_in_memory().unwrap();
    for label in ["", &"Я".repeat(32)] {
        let card = own_card(&pc, &store, label, NOW_SECS).unwrap();
        let frames = intro_carrier::qr_frames(&card).unwrap();
        let lengths: std::collections::BTreeSet<usize> = frames.iter().map(String::len).collect();
        assert!(
            lengths.len() > 1,
            "control: the frames differ in length {lengths:?}"
        );
        let sizes: std::collections::BTreeSet<(usize, usize)> = render_frames(&frames)
            .unwrap()
            .iter()
            .map(|qr| {
                (
                    qr.lines().count(),
                    qr.lines().map(|l| l.chars().count()).max().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            sizes.len(),
            1,
            "label of {} chars: (rows, columns) {sizes:?}",
            label.chars().count()
        );
    }
}
