// SPDX-License-Identifier: Apache-2.0
//! TASK-691: the chat header says "seen N ago" for a peer it cannot reach.
//! The time must be a sign of the peer — its announce or its keys — and not
//! the last message of the chat, which may be one's own.
//!
//! `peer_last_heard_ms` reads `known_destinations.last_seen_ms`. The tests
//! pin the three answers apart: a heard peer gives its time, a later announce
//! moves the time forward, and a peer never heard gives `None` rather than a
//! plausible `0` the UI would print as "1970".

use min_ffi::NodeApi;
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_store::{known_dest::KnownDest, Store};
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-lastheard-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

const DEK: [u8; 32] = [0x42; 32];
const HEARD_AT: i64 = 1_700_000_000_000;
const LATER: i64 = HEARD_AT + 3_600_000;

fn store_of(dir: &Path, identity: &str) -> Store {
    let idir = dir.join(identity);
    std::fs::create_dir_all(&idir).unwrap();
    Store::open(idir.join("messages.db"), Some(DEK)).unwrap()
}

/// A core-only row, as an announce writes it, heard at [at].
fn announce(store: &Store, peer: &PrivateIdentity, at: i64) -> [u8; ADDRESS_LEN] {
    let pubid = peer.public();
    store
        .known_dest_upsert(&KnownDest {
            dest_hash: pubid.hash(),
            identity_pub: pubid.to_bytes().to_vec(),
            next_hop: None,
            hops: 1,
            last_seen_ms: at,
            prekey: None,
        })
        .unwrap();
    pubid.hash()
}

fn api_with_identity(dir: &Path) -> std::sync::Arc<NodeApi> {
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    api.identity_create("alice".into(), false).unwrap();
    api
}

#[test]
fn a_heard_peer_reads_its_time_and_a_later_announce_moves_it() {
    let dir = temp_dir("heard");
    let api = api_with_identity(&dir);
    let peer = PrivateIdentity::generate();
    let hash = announce(&store_of(&dir, "alice"), &peer, HEARD_AT);
    assert_eq!(
        api.peer_last_heard_ms("alice".into(), hex::encode(hash))
            .unwrap(),
        Some(HEARD_AT)
    );

    announce(&store_of(&dir, "alice"), &peer, LATER);
    assert_eq!(
        api.peer_last_heard_ms("alice".into(), hex::encode(hash))
            .unwrap(),
        Some(LATER),
        "a fresh announce must move the time, or the header ages a live peer"
    );
}

#[test]
fn a_peer_never_heard_reads_none() {
    let dir = temp_dir("never");
    let api = api_with_identity(&dir);
    assert_eq!(
        api.peer_last_heard_ms("alice".into(), hex::encode([0xAB; ADDRESS_LEN]))
            .unwrap(),
        None
    );
    // A row seeded with no time is not a time either.
    let zero = announce(&store_of(&dir, "alice"), &PrivateIdentity::generate(), 0);
    assert_eq!(
        api.peer_last_heard_ms("alice".into(), hex::encode(zero))
            .unwrap(),
        None
    );
}

#[test]
fn a_malformed_address_is_the_callers_error() {
    let dir = temp_dir("bad");
    let api = api_with_identity(&dir);
    assert!(api
        .peer_last_heard_ms("alice".into(), "not-hex".into())
        .is_err());
}
