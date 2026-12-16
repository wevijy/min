// SPDX-License-Identifier: Apache-2.0
//! `w=` of a node link on the path Android uses
//! (`NodeApi::start_combined`). An unusable wrapper means no connection at
//! all, never plain TCP instead; bare `n1` is switched off (TASK-768) and is
//! never connected. The connection through `t1` is in
//! `start_combined_tls.rs`.
//!
//! A plain `#[test]`: `NodeApi::new` owns its runtime (see `ffi_lifecycle.rs`).

use std::path::PathBuf;
use std::time::Duration;

use min_crypto::obfs::StaticKey;
use min_ffi::{NodeApi, TcpPeer};
use min_transport::obfs::{ObfsParams, ServerObfs};
use min_transport::{serve_obfs, ServerEvent};

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-start-combined-wrapper-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn alice(tag: &str) -> (std::sync::Arc<NodeApi>, PathBuf) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    (api, dir)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap()
}

fn plain_peer(addr: String) -> TcpPeer {
    TcpPeer {
        addr,
        expect_id_hex: None,
        wrapper: None,
        pin: None,
        sni: None,
        alternates: Vec::new(),
        try_order: Vec::new(),
    }
}

fn peer(addr: String, wrapper: &str) -> Vec<TcpPeer> {
    vec![TcpPeer {
        addr,
        expect_id_hex: None,
        wrapper: Some(wrapper.to_string()),
        pin: None,
        sni: None,
        alternates: Vec::new(),
        try_order: Vec::new(),
    }]
}

#[test]
fn an_unusable_wrapper_never_falls_back_to_plain_tcp() {
    let (alice, dir) = alice("unusable");
    runtime().block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        // A live plain node next to it: the unusable server is skipped, and
        // the start goes on with the rest.
        let mut node = serve_obfs("127.0.0.1:0", None, None).await.unwrap();
        let mut peers = peer(addr, "tls.unknown-profile");
        peers.push(plain_peer(node.local_addr.to_string()));

        alice
            .start_combined(
                "alice".to_string(),
                peers,
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await
            .expect("an unusable server must not stop the start");

        let event = tokio::time::timeout(Duration::from_secs(10), node.events.recv())
            .await
            .expect("the live server must still be reached")
            .expect("server events closed");
        assert!(
            matches!(event, ServerEvent::PeerConnected { .. }),
            "got {event:?}"
        );

        // Nobody connects to the unusable one: no plain connection instead.
        let accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "a connection was made without the wrapper"
        );
        alice.stop().await.expect("alice stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-768: bare `n1` is off. A link with it is never connected, not
/// even to the node holding its key; a plain node beside it is reached, so
/// the start did go through its servers.
#[test]
fn a_bare_n1_link_is_never_connected() {
    let (alice, dir) = alice("bare-n1");
    runtime().block_on(async {
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let link = obfs.bare_n1_link_value();
        let mut bare = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
        let mut plain = serve_obfs("127.0.0.1:0", None, None).await.unwrap();
        let mut peers = peer(bare.local_addr.to_string(), &link);
        peers.push(plain_peer(plain.local_addr.to_string()));

        alice
            .start_combined(
                "alice".to_string(),
                peers,
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await
            .expect("a refused link must not stop the start");

        let control = tokio::time::timeout(Duration::from_secs(10), plain.events.recv())
            .await
            .expect("the plain node must be reached")
            .expect("server events closed");
        assert!(
            matches!(control, ServerEvent::PeerConnected { .. }),
            "got {control:?}"
        );
        let wrapped = tokio::time::timeout(Duration::from_secs(3), bare.events.recv()).await;
        assert!(wrapped.is_err(), "the bare n1 node got {wrapped:?}");
        alice.stop().await.expect("alice stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}
