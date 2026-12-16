// SPDX-License-Identifier: Apache-2.0
//! Profile `t1` on the path Android uses: the platform TLS stack
//! comes in through `install_platform_tls` (on Android, Conscrypt), and
//! `TcpPeer.pin`/`sni` reach the connection. Here the desktop OpenSSL engine
//! plays the platform, wrapped in the same foreign traits Kotlin implements.
//!
//! A plain `#[test]`: `NodeApi::new` owns its runtime (see `ffi_lifecycle.rs`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use min_crypto::obfs::StaticKey;
use min_ffi::{
    install_platform_tls, NodeApi, PlatformTlsConnector, PlatformTlsEngine, TcpPeer, TcpProfile,
    TlsEngineError,
};
use min_transport::obfs::{ObfsParams, ServerObfs};
use min_transport::tls::{OpensslConnector, TlsIdentity};
use min_transport::{serve_obfs, ServerEvent, ServerHandle, TlsConnector, TlsEngine};

const WINDOW: Duration = Duration::from_secs(10);
const SILENCE: Duration = Duration::from_secs(3);

/// OpenSSL behind the foreign-trait shape: `&self` calls, owned buffers.
struct Platform(OpensslConnector);
struct PlatformEngine(Mutex<Box<dyn TlsEngine>>);

fn failed(e: std::io::Error) -> TlsEngineError {
    TlsEngineError::Failed(e.to_string())
}

impl PlatformTlsConnector for Platform {
    fn engine(&self, sni: Option<String>) -> Result<Arc<dyn PlatformTlsEngine>, TlsEngineError> {
        let engine = self.0.engine(sni.as_deref()).map_err(failed)?;
        Ok(Arc::new(PlatformEngine(Mutex::new(engine))))
    }
}

impl PlatformTlsEngine for PlatformEngine {
    fn take_outgoing(&self) -> Result<Vec<u8>, TlsEngineError> {
        self.0.lock().unwrap().take_outgoing().map_err(failed)
    }
    fn read_tls(&self, data: Vec<u8>) -> Result<Vec<u8>, TlsEngineError> {
        self.0.lock().unwrap().read_tls(&data).map_err(failed)
    }
    fn write_plain(&self, data: Vec<u8>) -> Result<(), TlsEngineError> {
        self.0.lock().unwrap().write_plain(&data).map_err(failed)
    }
    fn is_handshaking(&self) -> bool {
        self.0.lock().unwrap().is_handshaking()
    }
    fn peer_spki_der(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().peer_spki_der()
    }
    fn negotiated_group(&self) -> Option<String> {
        self.0.lock().unwrap().negotiated_group()
    }
}

fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| install_platform_tls(Arc::new(Platform(OpensslConnector::new().unwrap()))));
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-start-combined-tls-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn alice(tag: &str) -> (Arc<NodeApi>, PathBuf) {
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

/// A `t1` node; returns its handle, `w` and its pin.
async fn tls_node() -> (ServerHandle, String, String) {
    let identity = TlsIdentity::generate("203.0.113.7").unwrap();
    let obfs = ServerObfs::new(StaticKey::generate(), ObfsParams::random())
        .unwrap()
        .with_tls(&identity)
        .unwrap();
    let w = obfs.link_value().unwrap();
    let node = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
    (node, w, identity.pin_hex().unwrap())
}

async fn start(alice: &NodeApi, addr: String, w: String, pin: String) {
    alice
        .start_combined(
            "alice".to_string(),
            vec![TcpPeer {
                addr,
                expect_id_hex: None,
                wrapper: Some(w),
                pin: Some(pin),
                sni: Some("example.org".to_string()),
                alternates: Vec::new(),
                try_order: Vec::new(),
            }],
            false,
            false,
            None,
            "delivery".to_string(),
        )
        .await
        .expect("start_combined");
}

#[test]
fn a_pinned_t1_node_is_reached_through_the_platform_tls() {
    install();
    let (alice, dir) = alice("pinned");
    runtime().block_on(async {
        let (mut node, w, pin) = tls_node().await;
        assert!(w.starts_with("t1."), "{w}");
        start(&alice, node.local_addr.to_string(), w, pin).await;
        let event = tokio::time::timeout(WINDOW, node.events.recv())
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
fn a_wrong_pin_never_becomes_a_peer() {
    install();
    let (alice, dir) = alice("wrong-pin");
    runtime().block_on(async {
        let (mut node, w, _) = tls_node().await;
        let other = TlsIdentity::generate("203.0.113.7").unwrap();
        start(
            &alice,
            node.local_addr.to_string(),
            w,
            other.pin_hex().unwrap(),
        )
        .await;
        if let Ok(event) = tokio::time::timeout(SILENCE, node.events.recv()).await {
            panic!("a wrong pin became visible to the node: {event:?}");
        }
        alice.stop().await.expect("alice stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// A node address that takes each connection and drops it at once — a TSPU
/// reset after the ClientHello. Returns it and the count of connections.
async fn blocked_road() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = taken.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            drop(stream);
        }
    });
    (addr, taken)
}

/// TASK-776 AC#3: the link's first profile is blocked, the second is the
/// `t1` node on another port; the node is reached by the second and Alice's
/// traffic is delivered to it. Alice then names the second profile as the
/// one that works, for the app to remember on this network.
#[test]
fn a_blocked_first_profile_reaches_the_t1_node_by_the_second() {
    install();
    let (alice, dir) = alice("second-profile");
    runtime().block_on(async {
        let (mut node, w, pin) = tls_node().await;
        let (blocked, tried) = blocked_road().await;
        let open = node.local_addr.to_string();
        alice
            .start_combined(
                "alice".to_string(),
                vec![TcpPeer {
                    addr: blocked.clone(),
                    expect_id_hex: None,
                    wrapper: Some(w.clone()),
                    pin: Some(pin.clone()),
                    sni: None,
                    alternates: vec![TcpProfile {
                        addr: open.clone(),
                        wrapper: Some(w),
                        pin: Some(pin),
                        sni: None,
                    }],
                    try_order: Vec::new(),
                }],
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await
            .expect("start_combined");
        let connected = tokio::time::timeout(WINDOW, async {
            loop {
                match node.events.recv().await {
                    Some(ServerEvent::PeerConnected { .. }) => return true,
                    Some(_) => continue,
                    None => return false,
                }
            }
        })
        .await;
        assert_eq!(
            connected,
            Ok(true),
            "the node was not reached by its second profile"
        );
        // Something of Alice's to deliver: a path request for any address.
        alice
            .resolve_contact("42".repeat(min_identity::ADDRESS_LEN))
            .await
            .expect("resolve_contact");
        let delivered = tokio::time::timeout(WINDOW, async {
            loop {
                match node.events.recv().await {
                    Some(ServerEvent::Packet { .. }) => return true,
                    Some(_) => continue,
                    None => return false,
                }
            }
        })
        .await;
        assert_eq!(
            delivered,
            Ok(true),
            "nothing of Alice's reached the node by its second profile"
        );
        assert!(
            tried.load(std::sync::atomic::Ordering::Relaxed) >= 1,
            "the blocked profile was tried first"
        );
        assert_eq!(
            alice.tcp_working_endpoint(blocked.clone()).await,
            Some(open),
            "the working profile is named by its own address"
        );
        alice.stop().await.expect("alice stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-776: a road to another node key is never connected — the person
/// approved profile 0 alone. Here profile 0 names node A and the second
/// road is node B with its own key and pin, a working node: before the
/// rule B became a peer.
#[test]
fn a_road_to_another_node_key_is_never_connected() {
    install();
    let (alice, dir) = alice("other-key");
    runtime().block_on(async {
        let (_a, w_a, pin_a) = tls_node().await;
        let (mut b, w_b, pin_b) = tls_node().await;
        let (blocked, _) = blocked_road().await;
        alice
            .start_combined(
                "alice".to_string(),
                vec![TcpPeer {
                    addr: blocked,
                    expect_id_hex: None,
                    wrapper: Some(w_a),
                    pin: Some(pin_a),
                    sni: None,
                    alternates: vec![TcpProfile {
                        addr: b.local_addr.to_string(),
                        wrapper: Some(w_b),
                        pin: Some(pin_b),
                        sni: None,
                    }],
                    try_order: Vec::new(),
                }],
                false,
                true,
                None,
                "delivery".to_string(),
            )
            .await
            .expect("start_combined: BLE keeps the node running");
        if let Ok(event) = tokio::time::timeout(SILENCE, b.events.recv()).await {
            panic!("a road to another node key became a peer: {event:?}");
        }
        alice.stop().await.expect("alice stop");
    });
    std::fs::remove_dir_all(&dir).ok();
}
