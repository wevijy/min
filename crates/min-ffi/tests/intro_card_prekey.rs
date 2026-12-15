// SPDX-License-Identifier: Apache-2.0
//! `PREKEY-ROTATION` S2: the intro card's part B carries this identity's
//! persisted offline prekey slot — the same sidecar the node loads at boot —
//! and not the key derived from the identity seed.

use min_ffi::NodeApi;
use min_store::Store;
use std::path::PathBuf;

const DEK: [u8; 32] = [0x42; 32];

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-intro-prekey-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Real wall-clock "now" in ms — `intro_card_export` issues the slot against
/// the real clock too, so importing must stay within it. `ONBOARD-1`: a fixed
/// future literal here used to work by accident and now trips the SPK's
/// grace-window check (`IntroCardError::Expired`) once real time caught up to
/// it — this test is about which key the card carries, not about expiry.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// Bind `card` into a fresh store and return the prekey it yields.
fn prekey_of(card: &[u8]) -> min_store::known_dest::PeerPrekey {
    let store = Store::open_in_memory().unwrap();
    let bound =
        min_node::pq_bundle_session::bind_verified_intro_card(card, &store, now_ms()).unwrap();
    store
        .known_dest_prekey(bound.dest_hash)
        .unwrap()
        .expect("the card binds a prekey")
}

#[test]
fn intro_card_carries_the_persisted_slot_not_the_identity_key() {
    let dir = temp_dir("slot");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    api.identity_create("alice".into(), false).unwrap();

    let first = prekey_of(&api.intro_card_export("alice".into(), "A".into()).unwrap());

    let sidecar = min_store::own_prekeys::own_prekeys_path_for(
        &min_ffi::account_store_path(&dir, "alice", Some(DEK)).unwrap(),
    );
    let raw = std::fs::read(&sidecar).expect("export persisted the slots next to the store");
    assert!(
        min_crypto::at_rest::is_sealed(&raw),
        "slots are sealed under the device DEK"
    );

    let identity_x25519 = api.identity_public_keys("alice".into()).unwrap().x25519_pub;
    assert_ne!(
        first.x25519_pub.to_vec(),
        identity_x25519,
        "part B signs the slot's X25519 key, not the identity's"
    );

    let second = prekey_of(&api.intro_card_export("alice".into(), "A".into()).unwrap());
    assert_eq!(first, second, "a second export reuses the persisted slot");

    let _ = std::fs::remove_dir_all(&dir);
}
