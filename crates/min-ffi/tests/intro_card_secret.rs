// SPDX-License-Identifier: Apache-2.0
//! TASK-595: a contact card carries the secret of the first contact. The
//! export holds it for the node to listen on — through a running node or
//! straight in the store — and the import makes it the pair's.

use min_ffi::NodeApi;
use min_store::Store;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DEK: [u8; 32] = [0x42; 32];
/// The label every card here carries: one byte, so the secret sits right
/// before `name_len ‖ name`.
const LABEL: &str = "A";

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-intro-secret-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn api(dir: &Path, name: &str) -> Arc<NodeApi> {
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    api.identity_create(name.into(), false).unwrap();
    api
}

fn store(dir: &Path, name: &str) -> Store {
    Store::open(
        min_ffi::account_store_path(dir, name, Some(DEK)).unwrap(),
        Some(DEK),
    )
    .unwrap()
}

/// The secret a card with [`LABEL`] carries.
fn secret_of(card: &[u8]) -> [u8; 32] {
    let end = card.len() - 1 - LABEL.len();
    card[end - 32..end].try_into().unwrap()
}

fn held_cards(dir: &Path, name: &str) -> Vec<[u8; 32]> {
    store(dir, name)
        .card_secrets_all()
        .unwrap()
        .iter()
        .map(|s| **s)
        .collect()
}

#[test]
fn a_card_holds_its_secret_and_its_import_pairs_it() {
    let (alice_dir, bob_dir) = (temp_dir("alice"), temp_dir("bob"));
    let alice = api(&alice_dir, "alice");
    let bob = api(&bob_dir, "bob");
    let first = alice
        .intro_card_export("alice".into(), LABEL.into())
        .unwrap();
    let second = alice
        .intro_card_export("alice".into(), LABEL.into())
        .unwrap();
    assert_ne!(
        secret_of(&first),
        secret_of(&second),
        "one card, one secret"
    );
    assert_eq!(
        held_cards(&alice_dir, "alice"),
        vec![secret_of(&first), secret_of(&second)],
        "the owner holds what its cards carry"
    );

    let peer = bob.intro_card_import("bob".into(), first.clone()).unwrap();
    let alice_addr: [u8; 24] = hex::decode(&peer.dest_hash_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let pair = store(&bob_dir, "bob")
        .rendezvous_get(&alice_addr)
        .unwrap()
        .expect("the import pairs");
    assert_eq!(*pair.current, secret_of(&first));

    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}

/// With a node running the store is the node's: the card's secret reaches it
/// through the node, which is what makes the node listen at once.
#[test]
fn a_running_node_takes_the_secret_of_a_card_handed_out() {
    let dir = temp_dir("running");
    let alice = api(&dir, "alice");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        alice
            .start_listen("alice".into(), "127.0.0.1:0".into(), "delivery".into())
            .await
            .unwrap();
    });

    // Off the runtime, as Kotlin calls it.
    let card = alice
        .intro_card_export("alice".into(), LABEL.into())
        .unwrap();

    rt.block_on(async {
        // The command is queued; the stop drains the loop.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        alice.stop().await.unwrap();
    });
    assert_eq!(held_cards(&dir, "alice"), vec![secret_of(&card)]);

    let _ = std::fs::remove_dir_all(&dir);
}

/// TASK-595: the public card keeps one secret from call to call, stays out
/// of the one-shot cards, and a revocation ends it: the next card carries
/// another secret.
#[test]
fn the_public_card_keeps_its_secret_until_revoked() {
    let dir = temp_dir("public");
    let alice = api(&dir, "alice");
    assert!(!alice.public_card_active("alice".into()).unwrap());
    assert!(!alice.public_card_revoke("alice".into()).unwrap());

    let first = alice
        .public_card_export("alice".into(), LABEL.into())
        .unwrap();
    let again = alice
        .public_card_export("alice".into(), LABEL.into())
        .unwrap();
    assert_eq!(secret_of(&first), secret_of(&again), "one public card");
    assert!(alice.public_card_active("alice".into()).unwrap());
    assert_eq!(
        store(&dir, "alice")
            .public_card_secret()
            .unwrap()
            .map(|s| *s),
        Some(secret_of(&first))
    );
    assert!(held_cards(&dir, "alice").is_empty(), "counted as one-shot");

    assert!(alice.public_card_revoke("alice".into()).unwrap());
    assert!(!alice.public_card_active("alice".into()).unwrap());
    let next = alice
        .public_card_export("alice".into(), LABEL.into())
        .unwrap();
    assert_ne!(
        secret_of(&first),
        secret_of(&next),
        "the revoked secret came back"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// With a node running the public card goes through the node, and so does
/// its revocation.
#[test]
fn a_running_node_takes_and_revokes_the_public_card() {
    let dir = temp_dir("public-running");
    let alice = api(&dir, "alice");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let pause =
        || rt.block_on(async { tokio::time::sleep(std::time::Duration::from_millis(300)).await });
    rt.block_on(async {
        alice
            .start_listen("alice".into(), "127.0.0.1:0".into(), "delivery".into())
            .await
            .unwrap();
    });

    let card = alice
        .public_card_export("alice".into(), LABEL.into())
        .unwrap();
    pause();
    let again = alice
        .public_card_export("alice".into(), LABEL.into())
        .unwrap();
    assert_eq!(
        secret_of(&card),
        secret_of(&again),
        "the node did not hold it"
    );
    // An export right behind the revocation, before the node has drained
    // it, does not bring the revoked secret back.
    assert!(alice.public_card_revoke("alice".into()).unwrap());
    let next = alice
        .public_card_export("alice".into(), LABEL.into())
        .unwrap();
    assert_ne!(secret_of(&card), secret_of(&next), "the revoked secret");
    pause();
    assert_eq!(
        store(&dir, "alice")
            .public_card_secret()
            .unwrap()
            .map(|s| *s),
        Some(secret_of(&next)),
        "what the node holds after both commands"
    );
    assert!(alice.public_card_revoke("alice".into()).unwrap());
    pause();
    assert!(!alice.public_card_active("alice".into()).unwrap());

    rt.block_on(async { alice.stop().await.unwrap() });
    let _ = std::fs::remove_dir_all(&dir);
}

/// A card of our own pasted back (a link copied and then read on the same
/// phone) is refused by its own variant and leaves no pair behind; the same
/// card is taken in by somebody else.
#[test]
fn an_own_card_is_refused_and_pairs_nothing() {
    let (alice_dir, bob_dir) = (temp_dir("own-alice"), temp_dir("own-bob"));
    let alice = api(&alice_dir, "alice");
    let bob = api(&bob_dir, "bob");
    let card = alice
        .intro_card_export("alice".into(), LABEL.into())
        .unwrap();

    let own = alice.intro_card_import("alice".into(), card.clone());
    assert!(
        matches!(own, Err(min_ffi::FfiError::IntroCardOwn)),
        "{own:?}"
    );
    assert!(
        store(&alice_dir, "alice")
            .rendezvous_all()
            .unwrap()
            .is_empty(),
        "an own card made a pair"
    );

    // Control: the card itself is good.
    bob.intro_card_import("bob".into(), card).unwrap();
    assert_eq!(store(&bob_dir, "bob").rendezvous_all().unwrap().len(), 1);
}
