// SPDX-License-Identifier: Apache-2.0
//! TASK-99 §3.8.6: before Android rewrites a saved node to the address from
//! an endpoint hint, `probe_node` checks that the node answering there holds
//! the key of the saved `w`. Only a wrapped link can be checked this way.

use std::time::Duration;

use min_crypto::obfs::StaticKey;
use min_ffi::{probe_node, TcpPeer};
use min_transport::obfs::{ObfsParams, ServerObfs};
use min_transport::serve_obfs;

fn peer(addr: String, wrapper: Option<String>) -> TcpPeer {
    TcpPeer {
        addr,
        expect_id_hex: None,
        wrapper,
        pin: None,
        sni: None,
    }
}

fn wrapped_node_link() -> (ServerObfs, String) {
    let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
    let link = obfs.link_value();
    (obfs, link)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_holding_the_key_passes_the_probe() {
    let (obfs, link) = wrapped_node_link();
    let node = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
    assert!(probe_node(peer(node.local_addr.to_string(), Some(link))).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_node_at_the_address_fails_the_probe() {
    let (obfs, _) = wrapped_node_link();
    let (_, saved_link) = wrapped_node_link();
    let node = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
    let probed = tokio::time::timeout(
        Duration::from_secs(30),
        probe_node(peer(node.local_addr.to_string(), Some(saved_link))),
    )
    .await
    .expect("the probe must give up by itself");
    assert!(!probed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_without_a_wrapper_cannot_be_probed() {
    let node = serve_obfs("127.0.0.1:0", None, None).await.unwrap();
    assert!(!probe_node(peer(node.local_addr.to_string(), None)).await);
}
