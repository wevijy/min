// SPDX-License-Identifier: Apache-2.0
//! TASK-177: the file's half of the rollback anchor through FFI. The platform
//! reads and moves the number around a node start, and drops the 1:1 MLS
//! states of a file it found rolled back — never under a running node, whose
//! live sessions would save over the gap.
//!
//! A plain `#[test]` with its own runtime: `NodeApi::new` builds a Tokio
//! runtime and cannot be called from inside one.

use std::path::PathBuf;

use min_ffi::{FfiError, NodeApi, RolledBackStates};
use min_store::Store;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-anchor-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
}

#[test]
fn the_anchor_generation_round_trips() {
    let dir = temp_dir("trip");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();

    assert_eq!(api.rollback_anchor("alice".to_string()).unwrap(), 0);
    api.set_rollback_anchor("alice".to_string(), 3).unwrap();
    assert_eq!(api.rollback_anchor("alice".to_string()).unwrap(), 3);
}

#[test]
fn rolled_back_states_are_dropped_only_with_the_node_stopped() {
    let dir = temp_dir("forget");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    {
        std::fs::create_dir_all(dir.join("alice")).unwrap();
        let mut store = Store::open(dir.join("alice").join("messages.db"), None).unwrap();
        store.mls_state_save(b"bob", b"spent state", None).unwrap();
    }

    runtime().block_on(async {
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .expect("start_listen");
        let err = api
            .forget_rolled_back_states("alice".to_string())
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::AlreadyRunning), "got {err:?}");

        api.stop().await.expect("stop");
        let found = api
            .forget_rolled_back_states("alice".to_string())
            .await
            .expect("node stopped");
        assert_eq!(
            found,
            RolledBackStates {
                pair_sessions: 1,
                groups: 0
            }
        );
    });
    let store = Store::open(dir.join("alice").join("messages.db"), None).unwrap();
    assert!(store.mls_state_load(b"bob").unwrap().is_none());
}
