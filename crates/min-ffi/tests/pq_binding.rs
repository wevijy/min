// SPDX-License-Identifier: Apache-2.0
//! `ONBOARD-PQ-BOUND-NOT-IN-UI`: `is_pq_bound()` lived only inside Rust,
//! so the UI could not show whether a peer's PQ key had been fetched.
//!
//! The main point of these tests is that there are THREE states. A boolean answer would collapse
//! "key not fetched yet" and "we know nothing about the peer" into one `false`,
//! and those are different screens: in the first case wait, in the second get acquainted.
//! Hence there is a separate pairwise-distinguishability check here: three tests on
//! one state would also pass on an implementation that always returns the same thing.

use min_ffi::{NodeApi, PqBinding};
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_store::{known_dest::KnownDest, Store};
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-pqbind-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

const DEK: [u8; 32] = [0x42; 32];

/// Put a peer into `known_destinations` with the GIVEN representation of the key:
/// hybrid (`stored_bytes`) ⇒ Bound, core-only (`to_bytes`) ⇒ CoreOnly.
/// We write into the same file that the FFI method will open.
fn seed_peer(dir: &Path, identity: &str, hybrid: bool) -> [u8; ADDRESS_LEN] {
    let path = min_ffi::account_store_path(dir, identity, Some(DEK)).unwrap();
    let store = Store::open(&path, Some(DEK)).unwrap();
    let peer = PrivateIdentity::generate();
    let pubid = peer.public();
    let identity_pub = if hybrid {
        pubid.stored_bytes()
    } else {
        pubid.to_bytes().to_vec()
    };
    let dest_hash = pubid.hash();
    store
        .known_dest_upsert(&KnownDest {
            dest_hash,
            identity_pub,
            next_hop: None,
            hops: 1,
            last_seen_ms: 1_700_000_000_000,
            prekey: None,
        })
        .unwrap();
    dest_hash
}

fn api_with_identity(dir: &Path) -> std::sync::Arc<NodeApi> {
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    api.identity_create("alice".into(), false).unwrap();
    api
}

#[test]
fn hybrid_peer_reads_as_bound() {
    let dir = temp_dir("bound");
    let api = api_with_identity(&dir);
    let peer = seed_peer(&dir, "alice", true);
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode(peer)).unwrap(),
        PqBinding::Bound
    );
}

/// Core-only is NOT "a peer without PQ" but "the bundle has not been fetched yet". A separate
/// state precisely because it is temporary and will resolve by itself.
#[test]
fn core_only_peer_reads_as_core_only() {
    let dir = temp_dir("core");
    let api = api_with_identity(&dir);
    let peer = seed_peer(&dir, "alice", false);
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode(peer)).unwrap(),
        PqBinding::CoreOnly
    );
}

/// TASK-595: a peer whose card was used by somebody else reads as such
/// even with its key bound, and as bound again once the pair has a new
/// secret.
#[test]
fn a_peer_whose_card_was_taken_reads_as_card_taken() {
    let dir = temp_dir("taken");
    let api = api_with_identity(&dir);
    let peer = seed_peer(&dir, "alice", true);
    let path = min_ffi::account_store_path(&dir, "alice", Some(DEK)).unwrap();
    {
        let store = Store::open(&path, Some(DEK)).unwrap();
        store.rendezvous_set(&peer, &[0x51; 32], 1).unwrap();
        assert_eq!(
            api.pq_binding("alice".into(), hex::encode(peer)).unwrap(),
            PqBinding::Bound,
            "scene: a pair with a secret is bound"
        );
        assert!(store.rendezvous_mark_taken(&peer, &[0x51; 32], 2).unwrap());
    }
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode(peer)).unwrap(),
        PqBinding::CardTaken
    );
    assert_eq!(
        api.pq_bindings("alice".into(), vec![hex::encode(peer)])
            .unwrap(),
        vec![PqBinding::CardTaken]
    );

    let store = Store::open(&path, Some(DEK)).unwrap();
    store.rendezvous_set(&peer, &[0x52; 32], 3).unwrap();
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode(peer)).unwrap(),
        PqBinding::Bound
    );
}

/// TASK-909: blocking erases the pair's secret and keeps the peer's key, so
/// "is there a pair" is a separate answer from the key state.
#[tokio::test]
async fn blocking_leaves_no_pair_until_a_new_exchange() {
    let dir = temp_dir("nopair");
    let api = api_with_identity(&dir);
    let peer = seed_peer(&dir, "alice", true);
    let has_pair = || api.has_pair("alice".into(), hex::encode(peer)).unwrap();
    let exchange = || {
        let path = min_ffi::account_store_path(&dir, "alice", Some(DEK)).unwrap();
        let store = Store::open(&path, Some(DEK)).unwrap();
        store.rendezvous_set(&peer, &[0x50; 32], 1).unwrap();
    };
    assert!(!has_pair(), "a known key is not a pair");
    exchange();
    assert!(has_pair());

    api.block_contact("alice".into(), hex::encode(peer))
        .await
        .unwrap();
    assert!(!has_pair());
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode(peer)).unwrap(),
        PqBinding::Bound,
        "the key stays known"
    );

    exchange();
    assert!(has_pair());
}

#[test]
fn absent_peer_reads_as_unknown() {
    let dir = temp_dir("unknown");
    let api = api_with_identity(&dir);
    assert_eq!(
        api.pq_binding("alice".into(), hex::encode([0xAB; ADDRESS_LEN]))
            .unwrap(),
        PqBinding::Unknown
    );
}

/// The contract itself: the three states are pairwise distinguishable. Without this check an
/// implementation "always Unknown" would pass exactly one of the three tests above, and
/// "always Bound" another, and separately this would look like a partial
/// breakage rather than a missing discriminator.
#[test]
fn the_three_states_are_pairwise_distinct() {
    let dir = temp_dir("triple");
    let api = api_with_identity(&dir);
    let bound = seed_peer(&dir, "alice", true);
    let core = seed_peer(&dir, "alice", false);

    let got = api
        .pq_bindings(
            "alice".into(),
            vec![
                hex::encode(bound),
                hex::encode(core),
                hex::encode([0xCD; ADDRESS_LEN]),
            ],
        )
        .unwrap();

    assert_eq!(
        got,
        vec![PqBinding::Bound, PqBinding::CoreOnly, PqBinding::Unknown]
    );
}

/// The order and length of the answer must match the input, and an unknown peer must
/// yield `Unknown` rather than be dropped. Skipping would shift the indices, and the UI would
/// silently attribute the state to a neighbouring list row.
#[test]
fn batch_preserves_order_and_length_with_unknowns_interleaved() {
    let dir = temp_dir("order");
    let api = api_with_identity(&dir);
    let bound = seed_peer(&dir, "alice", true);

    let input = vec![
        hex::encode([0x01; ADDRESS_LEN]),
        hex::encode(bound),
        hex::encode([0x02; ADDRESS_LEN]),
        hex::encode(bound),
    ];
    let got = api.pq_bindings("alice".into(), input.clone()).unwrap();

    assert_eq!(got.len(), input.len(), "length must match the input");
    assert_eq!(
        got,
        vec![
            PqBinding::Unknown,
            PqBinding::Bound,
            PqBinding::Unknown,
            PqBinding::Bound
        ],
        "positions must match the input — otherwise the UI attributes a foreign state"
    );
}

#[test]
fn batch_of_nothing_is_empty_not_an_error() {
    let dir = temp_dir("empty");
    let api = api_with_identity(&dir);
    assert!(api.pq_bindings("alice".into(), vec![]).unwrap().is_empty());
}

/// Malformed hex is an error of the CALLER, not an "unknown peer". Replacing it with
/// `Unknown` would mean hiding a typo in UI code under the guise of a legitimate
/// state, so the method refuses the whole call.
#[test]
fn malformed_hex_is_rejected_not_silently_unknown() {
    let dir = temp_dir("badhex");
    let api = api_with_identity(&dir);

    assert!(api.pq_binding("alice".into(), "не-хекс".into()).is_err());
    assert!(api.pq_bindings("alice".into(), vec!["zz".into()]).is_err());

    // And in the middle of the list too: a refusal, not a silent Unknown at that position.
    let peer = seed_peer(&dir, "alice", true);
    assert!(api
        .pq_bindings(
            "alice".into(),
            vec![hex::encode(peer), "оопс".into(), hex::encode(peer)]
        )
        .is_err());
}
