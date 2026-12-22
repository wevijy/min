// SPDX-License-Identifier: Apache-2.0
//! TASK-581: the requests for a conversation through FFI, with no node
//! running. Somebody who took one of this device's cards without being its
//! contact is listed by `contact_requests` until `accept_contact_request`;
//! a contact paired before is never listed. TASK-860: taking the card of
//! whoever asked accepts its request.

use min_ffi::NodeApi;
use min_identity::ADDRESS_LEN;
use std::path::{Path, PathBuf};

const STRANGER: [u8; ADDRESS_LEN] = [0x5A; ADDRESS_LEN];
const CONTACT: [u8; ADDRESS_LEN] = [0x6B; ADDRESS_LEN];
const CARD: [u8; 32] = [0x51; 32];
const OTHER_CARD: [u8; 32] = [0x52; 32];
const PAIR: [u8; 32] = [0x53; 32];

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-requests-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn store(dir: &Path) -> min_store::Store {
    min_store::Store::open(
        min_ffi::account_store_path(dir, "alice", None).unwrap(),
        None,
    )
    .unwrap()
}

#[test]
fn contact_requests_are_listed_and_accepted_with_no_node() {
    let dir = temp_dir("offline");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    {
        let s = store(&dir);
        s.card_secret_add(&CARD, 1).unwrap();
        assert!(s.card_secret_adopt(&CARD, &STRANGER, 2).unwrap());
        // A contact paired before takes another card: no request.
        s.rendezvous_set(&CONTACT, &PAIR, 3).unwrap();
        s.card_secret_add(&OTHER_CARD, 4).unwrap();
        assert!(s.card_secret_adopt(&OTHER_CARD, &CONTACT, 5).unwrap());
    }
    let listed = || api.contact_requests("alice".to_string()).unwrap();
    assert_eq!(listed(), vec![hex::encode(STRANGER)]);

    let accepted = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(api.accept_contact_request("alice".to_string(), hex::encode(STRANGER)));
    assert!(
        accepted.is_ok(),
        "no node: accepted store-direct, got {accepted:?}"
    );
    assert!(listed().is_empty(), "an accepted request is still listed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// TASK-860: two people swap cards. The one whose card was taken first has a
/// request by the time it takes the other's card, and taking it is the
/// acceptance. Somebody else's request stays (control).
#[test]
fn taking_the_card_of_a_requester_accepts_its_request() {
    let (dir, dir_bob) = (temp_dir("swap-alice"), temp_dir("swap-bob"));
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_bob.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    bob.identity_create("bob".to_string(), false).unwrap();
    let card = bob.intro_card_export("bob".into(), "Bob".into()).unwrap();
    let bob_hex = api
        .intro_card_peek("alice".into(), card.clone())
        .unwrap()
        .dest_hash_hex;
    let bob_addr: [u8; ADDRESS_LEN] = hex::decode(&bob_hex).unwrap().try_into().unwrap();
    {
        let s = store(&dir);
        s.card_secret_add(&CARD, 1).unwrap();
        assert!(s.card_secret_adopt(&CARD, &bob_addr, 2).unwrap());
        s.card_secret_add(&OTHER_CARD, 3).unwrap();
        assert!(s.card_secret_adopt(&OTHER_CARD, &STRANGER, 4).unwrap());
    }
    let listed = || api.contact_requests("alice".to_string()).unwrap();
    assert_eq!(listed(), vec![bob_hex.clone(), hex::encode(STRANGER)]);

    api.intro_card_import("alice".into(), card).unwrap();
    assert_eq!(listed(), vec![hex::encode(STRANGER)], "Bob still asks");
    assert_eq!(
        *store(&dir)
            .rendezvous_get(&bob_addr)
            .unwrap()
            .unwrap()
            .current,
        CARD,
        "the pair keeps the secret it lives on"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir_bob);
}
