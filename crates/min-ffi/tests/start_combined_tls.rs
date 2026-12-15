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
    install_platform_tls, NodeApi, PlatformTlsConnector, PlatformTlsEngine, TcpPeer, TlsEngineError,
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
