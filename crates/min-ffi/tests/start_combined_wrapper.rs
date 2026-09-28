// SPDX-License-Identifier: Apache-2.0
//! TASK-99: `w=` of a node link on the path Android uses
//! (`NodeApi::start_combined`). With a wrapper the connection is made through
//! it — a wrapped node reports a peer only after the wrapper handshake — and
//! an unusable wrapper means no connection at all, never plain TCP instead.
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
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    (api, dir)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap()
}

fn peer(addr: String, wrapper: &str) -> Vec<TcpPeer> {
    vec![TcpPeer {
        addr,
        expect_id_hex: None,
        wrapper: Some(wrapper.to_string()),
        pin: None,
        sni: None,
    }]
}

#[test]
fn start_combined_connects_through_the_wrapper() {
    let (alice, dir) = alice("wrapped");
    runtime().block_on(async {
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let link = obfs.link_value();
        let mut node = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
        let addr = node.local_addr.to_string();

        alice
            .start_combined(
                "alice".to_string(),
                peer(addr, &link),
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await
            .expect("start_combined");

        // A wrapped node reports a peer only after the hello opened.
        let event = tokio::time::timeout(Duration::from_secs(10), node.events.recv())
            .await
            .expect("no peer within the window")
            .expect("server events closed");
        assert!(
            matches!(event, ServerEvent::PeerConnected { .. }),
            "got {event:?}"
        );
        alice.stop().await.expect("alice stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_unusable_wrapper_never_falls_back_to_plain_tcp() {
    let (alice, dir) = alice("unusable");
    runtime().block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        // A live wrapped node next to it: the unusable server is skipped, and
        // the start goes on with the rest.
        let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
        let link = obfs.link_value();
        let mut node = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
        let mut peers = peer(addr, "tls.unknown-profile");
        peers.extend(peer(node.local_addr.to_string(), &link));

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
