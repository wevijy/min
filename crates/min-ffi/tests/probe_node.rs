// SPDX-License-Identifier: Apache-2.0
//! Before Android rewrites a saved node to the address from
//! an endpoint hint, `probe_node` checks that the node answering there holds
//! the key of the saved `w`. Only a wrapped link can be checked this way,
//! and since TASK-768 only a `t1` one: bare `n1` is switched off.

use std::sync::{Arc, Once};
use std::time::Duration;

use min_crypto::obfs::StaticKey;
use min_ffi::{probe_node, TcpPeer};
use min_transport::obfs::{ObfsParams, ServerObfs};
use min_transport::tls::{OpensslConnector, TlsIdentity};
use min_transport::{install_tls_connector, serve_obfs};

fn peer(addr: String, wrapper: Option<String>) -> TcpPeer {
    TcpPeer {
        addr,
        expect_id_hex: None,
        wrapper,
        pin: None,
        sni: None,
        alternates: Vec::new(),
        try_order: Vec::new(),
    }
}

/// The desktop OpenSSL engine plays the platform TLS stack.
fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| install_tls_connector(Arc::new(OpensslConnector::new().unwrap())));
}

/// A `t1` node and its `w`.
fn wrapped_node_link() -> (ServerObfs, String) {
    install();
    let identity = TlsIdentity::generate("203.0.113.7").unwrap();
    let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random())
        .unwrap()
        .with_tls(&identity)
        .unwrap();
    let link = obfs.link_value().unwrap();
    (obfs, link)
}

/// A node without TLS and its bare `n1` value.
fn bare_n1_node_link() -> (ServerObfs, String) {
    let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random()).unwrap();
    let link = obfs.bare_n1_link_value();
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

/// TASK-768: bare `n1` is off, so its link is not probed even at the node
/// that holds its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bare_n1_link_is_not_probed() {
    let (obfs, link) = bare_n1_node_link();
    let node = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
    assert!(!probe_node(peer(node.local_addr.to_string(), Some(link))).await);
}
