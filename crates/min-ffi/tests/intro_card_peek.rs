// SPDX-License-Identifier: Apache-2.0
//! TASK-584: a pasted card link is checked before the user confirms it, and
//! the check writes nothing — a link can come from anyone, and only "Add"
//! takes its card in.

use min_ffi::NodeApi;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-peek-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn intro_link_paste_writes_nothing_before_confirm() {
    let (dir_a, dir_b) = (temp_dir("alice"), temp_dir("bob"));
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    alice.identity_create("alice".into(), false).unwrap();
    bob.identity_create("bob".into(), false).unwrap();
    let card = alice
        .intro_card_export("alice".into(), "Alice".into())
        .unwrap();
    // Bob's store exists before the peek, so "nothing written" is measured.
    bob.contact_requests("bob".into()).unwrap();

    let seen = bob.intro_card_peek("bob".into(), card.clone()).unwrap();
    assert_eq!(seen.display_name, "Alice");
    let addr: [u8; min_identity::ADDRESS_LEN] = hex::decode(&seen.dest_hash_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let db = min_ffi::account_store_path(&dir_b, "bob", None).unwrap();
    let store = || min_store::Store::open(&db, None).unwrap();
    assert!(
        store().known_dest_get(addr).unwrap().is_none(),
        "the peek wrote the peer"
    );
    assert_eq!(
        store().rendezvous_get(&addr).unwrap(),
        None,
        "the peek wrote a pair"
    );

    // Control: the confirmed import writes both.
    let taken = bob.intro_card_import("bob".into(), card).unwrap();
    assert_eq!(taken.dest_hash_hex, seen.dest_hash_hex);
    assert!(store().known_dest_get(addr).unwrap().is_some());
    assert!(store().rendezvous_get(&addr).unwrap().is_some());

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
