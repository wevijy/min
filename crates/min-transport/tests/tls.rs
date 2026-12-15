// SPDX-License-Identifier: Apache-2.0
//! Profile `t1` over real loopback sockets: `n1` inside TLS. A
//! client with the link reaches the node; a wrong pin never sends a byte of
//! `n1`; a TLS client that is not ours — a browser, a scanner, an `n1` hello
//! for another node — is answered as a web server and never becomes a peer.

use std::pin::Pin;
use std::sync::{Arc, Once};
use std::time::Duration;

use min_crypto::obfs::StaticKey;
use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_transport::obfs::{client_handshake, ObfsParams, ServerObfs};
use min_transport::tls::{negotiated_group, OpensslConnector, TlsIdentity};
use min_transport::{
    install_tls_connector, serve_obfs, ClientEvent, ClientObfs, IncomingPacket, ServerEvent,
    ServerHandle, TcpAnnounceClient, WrapperError, PQ_TLS_GROUP,
};
use openssl::pkey::PKey;
use openssl::ssl::{Ssl, SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

const WINDOW: Duration = Duration::from_secs(10);
const SILENCE: Duration = Duration::from_secs(2);

fn params() -> ObfsParams {
    ObfsParams {
        hello_pad: (16, 256),
        record_pad: (0, 64),
        junk: (1, 3),
        cover_secs: (10, 20),
    }
}

fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| install_tls_connector(Arc::new(OpensslConnector::new().unwrap())));
}

/// A `t1` node; returns its handle, address, `w` and `k`.
async fn tls_node() -> (ServerHandle, String, String, String) {
    install();
    let identity = TlsIdentity::generate("203.0.113.7").unwrap();
    let obfs = ServerObfs::new(StaticKey::generate(), params())
        .unwrap()
        .with_tls(&identity)
        .unwrap();
    let w = obfs.link_value().unwrap();
    let server = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
    let addr = server.local_addr.to_string();
    (server, addr, w, identity.pin_hex().unwrap())
}

fn announce() -> AnnouncePacket {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    AnnouncePacket::build(&id, &dest, [7u8; 10], b"tls")
}

async fn next_server_event(server: &mut ServerHandle) -> ServerEvent {
    tokio::time::timeout(WINDOW, server.events.recv())
        .await
        .expect("no server event within the window")
        .expect("server events closed")
}

async fn assert_no_peer(server: &mut ServerHandle) {
    if let Ok(event) = tokio::time::timeout(SILENCE, server.events.recv()).await {
        panic!("a refused connection became visible: {event:?}");
    }
}

/// A TLS client that is not Min: OpenSSL defaults, no verification.
async fn foreign_tls(addr: &str) -> SslStream<TcpStream> {
    foreign_tls_offering(addr, None).await
}

/// [`foreign_tls`] offering only `groups`, when given.
async fn foreign_tls_offering(addr: &str, groups: Option<&str>) -> SslStream<TcpStream> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    if let Some(groups) = groups {
        builder.set_groups_list(groups).unwrap();
    }
    let ssl = Ssl::new(builder.build().context()).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut tls).connect().await.unwrap();
    tls
}

async fn read_all(tls: &mut SslStream<TcpStream>) -> String {
    let mut got = Vec::new();
    let _ = tokio::time::timeout(WINDOW, tls.read_to_end(&mut got)).await;
    String::from_utf8_lossy(&got).into_owned()
}

#[tokio::test]
async fn pinned_client_reaches_the_node_and_the_node_answers() {
    let (mut server, addr, w, k) = tls_node().await;
    assert!(w.starts_with("t1."), "{w}");
    let obfs = ClientObfs::parse(&w)
        .unwrap()
        .with_tls_fields(Some(&k), None)
        .unwrap();
    let mut client = TcpAnnounceClient::connect_obfs(&addr, None, Some(&obfs))
        .await
        .unwrap();
    let peer = match next_server_event(&mut server).await {
        ServerEvent::PeerConnected { from } => from,
        other => panic!("expected PeerConnected, got {other:?}"),
    };
    let packet = announce();
    client.send_announce(&packet).await.unwrap();
    match next_server_event(&mut server).await {
        ServerEvent::Packet { packet: got, .. } => assert!(
            matches!(*got, IncomingPacket::Announce(ref a) if a.to_bytes() == packet.to_bytes())
        ),
        other => panic!("expected the announce, got {other:?}"),
    }

    let back = announce();
    server
        .sender()
        .send_to_peer(peer, back.to_bytes())
        .await
        .unwrap();
    let got = client
        .recv_announce(WINDOW)
        .await
        .unwrap()
        .expect("no answer from the node");
    assert_eq!(got.to_bytes(), back.to_bytes());
}

/// TASK-768 switched bare `n1` off, not `t1`: a `t1` node still issues
/// its link and a client still takes it, and the same node's bare `n1`
/// value is refused.
#[tokio::test]
async fn t1_is_issued_and_taken_while_bare_n1_is_off() {
    let identity = TlsIdentity::generate("203.0.113.7").unwrap();
    let obfs = ServerObfs::new(StaticKey::generate(), params())
        .unwrap()
        .with_tls(&identity)
        .unwrap();
    let w = obfs.link_value().expect("a t1 node issues its link");
    assert!(w.starts_with("t1."), "{w}");
    let client = ClientObfs::parse(&w)
        .expect("a t1 link is taken")
        .with_tls_fields(Some(&identity.pin_hex().unwrap()), None)
        .unwrap();
    assert_eq!(client.tls().unwrap().pin, Some(identity.pin().unwrap()));
    assert_eq!(
        ClientObfs::parse(&obfs.bare_n1_link_value()),
        Err(WrapperError::BareN1Off)
    );
}

#[tokio::test]
async fn without_a_pin_the_client_still_connects() {
    let (mut server, addr, w, _) = tls_node().await;
    let obfs = ClientObfs::parse(&w).unwrap();
    let _client = TcpAnnounceClient::connect_obfs(&addr, None, Some(&obfs))
        .await
        .unwrap();
    assert!(matches!(
        next_server_event(&mut server).await,
        ServerEvent::PeerConnected { .. }
    ));
}

#[tokio::test]
async fn a_wrong_pin_is_refused_and_never_a_peer() {
    let (mut server, addr, w, _) = tls_node().await;
    let other = TlsIdentity::generate("203.0.113.7").unwrap();
    let obfs = ClientObfs::parse(&w)
        .unwrap()
        .with_tls_fields(Some(&other.pin_hex().unwrap()), None)
        .unwrap();
    let err = TcpAnnounceClient::connect_obfs(&addr, None, Some(&obfs))
        .await
        .err()
        .expect("a wrong pin connected");
    assert!(err.to_string().contains("pin"), "{err}");
    assert_no_peer(&mut server).await;

    // The supervised client keeps failing the same way, never falls back.
    let mut client = min_transport::connect_supervised_obfs(&addr, None, Some(obfs))
        .await
        .unwrap();
    if let Ok(Some(ClientEvent::Connected { .. })) =
        tokio::time::timeout(SILENCE, client.events.recv()).await
    {
        panic!("a wrong pin connected under supervision");
    }
    assert_no_peer(&mut server).await;
}

#[tokio::test]
async fn an_http_request_gets_nginx_404_and_keep_alive() {
    let (mut server, addr, _, _) = tls_node().await;
    let mut tls = foreign_tls(&addr).await;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: 203.0.113.7\r\n\r\n")
        .await
        .unwrap();
    let mut first = vec![0u8; 4096];
    let n = tokio::time::timeout(WINDOW, tls.read(&mut first))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&first[..n]);
    assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
    assert!(text.contains("\r\nServer: nginx\r\n"), "{text}");

    // Still open: a second request on the same connection is answered too.
    tls.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut second = vec![0u8; 4096];
    let n = tokio::time::timeout(WINDOW, tls.read(&mut second))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&second[..n]).starts_with("HTTP/1.1 404"));
    assert_no_peer(&mut server).await;
}

#[tokio::test]
async fn garbage_inside_tls_gets_400_and_a_close() {
    let (mut server, addr, _, _) = tls_node().await;
    let mut tls = foreign_tls(&addr).await;
    let noise: Vec<u8> = (0..300u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    tls.write_all(&noise).await.unwrap();
    let text = read_all(&mut tls).await;
    assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text}");
    assert!(text.contains("Connection: close\r\n"), "{text}");
    assert_no_peer(&mut server).await;
}

#[tokio::test]
async fn an_n1_hello_for_another_node_is_not_a_peer() {
    let (mut server, addr, _, _) = tls_node().await;
    let other = ServerObfs::new(StaticKey::generate(), params()).unwrap();
    let wrong = ClientObfs::parse_allowing_bare_n1(&other.bare_n1_link_value()).unwrap();
    let mut tls = foreign_tls(&addr).await;
    let handshake = tokio::time::timeout(WINDOW, client_handshake(&mut tls, &wrong))
        .await
        .expect("the node held the connection instead of answering");
    assert!(handshake.is_err(), "an n1 hello for another node opened");
    assert_no_peer(&mut server).await;
}

#[tokio::test]
async fn the_first_byte_on_the_wire_is_a_tls_record() {
    let (_server, _, w, _) = tls_node().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = listener.local_addr().unwrap().to_string();
    let obfs = ClientObfs::parse(&w).unwrap();
    let connect = tokio::spawn(async move {
        let _ = TcpAnnounceClient::connect_obfs(&front, None, Some(&obfs)).await;
    });
    let (mut sock, _) = listener.accept().await.unwrap();
    let mut first = [0u8; 6];
    sock.read_exact(&mut first).await.unwrap();
    // TLS handshake record, ClientHello.
    assert_eq!(first[0], 0x16);
    assert_eq!(first[5], 0x01);
    drop(sock);
    let _ = connect.await;
}

/// A key agreement that a quantum computer opens later: X25519 alone.
const CLASSIC_GROUP: &str = "X25519";

/// Live control of the arm below: the same foreign client and our own
/// node's hello, on OpenSSL's default groups, does become a peer — so the
/// arm below fails on the group and not on the harness.
#[tokio::test]
async fn a_default_group_client_with_our_hello_becomes_a_peer() {
    let (mut server, addr, w, _) = tls_node().await;
    let ours = ClientObfs::parse(&w).unwrap();
    let mut tls = foreign_tls(&addr).await;
    tokio::time::timeout(WINDOW, client_handshake(&mut tls, &ours))
        .await
        .expect("the node held the connection")
        .expect("our hello on the default groups did not open");
    assert!(matches!(
        next_server_event(&mut server).await,
        ServerEvent::PeerConnected { .. }
    ));
}

/// TASK-769: a client that agreed on a classic group never becomes a peer,
/// even with the node's own valid `n1` hello: what it sends under TLS is
/// open to record-now-decrypt-later.
#[tokio::test]
async fn a_classic_group_client_with_our_hello_is_not_a_peer() {
    let (mut server, addr, w, _) = tls_node().await;
    let ours = ClientObfs::parse(&w).unwrap();
    let mut tls = foreign_tls_offering(&addr, Some(CLASSIC_GROUP)).await;
    let handshake = tokio::time::timeout(WINDOW, client_handshake(&mut tls, &ours))
        .await
        .expect("the node held the connection instead of answering");
    assert!(handshake.is_err(), "a classic-group client opened n1");
    assert_no_peer(&mut server).await;
}

/// TASK-769: a node that agrees only on a classic group is refused by the
/// client after the TLS handshake and before any byte of `n1`, even when
/// its certificate matches the pin.
#[tokio::test]
async fn a_classic_group_node_is_refused_before_n1() {
    let identity = TlsIdentity::generate("203.0.113.7").unwrap();
    let w = ServerObfs::new(StaticKey::generate(), params())
        .unwrap()
        .with_tls(&identity)
        .unwrap()
        .link_value()
        .unwrap();
    let pem = identity.to_pem().unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_pem(pem.as_bytes()).unwrap())
        .unwrap();
    acceptor
        .set_certificate(&X509::from_pem(pem.as_bytes()).unwrap())
        .unwrap();
    acceptor.set_groups_list(CLASSIC_GROUP).unwrap();
    let acceptor = acceptor.build();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = listener.local_addr().unwrap().to_string();
    let node = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut tls = SslStream::new(Ssl::new(acceptor.context()).unwrap(), sock).unwrap();
        Pin::new(&mut tls).accept().await.unwrap();
        let mut got = Vec::new();
        let _ = tokio::time::timeout(SILENCE, tls.read_to_end(&mut got)).await;
        got.len()
    });

    install();
    let obfs = ClientObfs::parse(&w)
        .unwrap()
        .with_tls_fields(Some(&identity.pin_hex().unwrap()), None)
        .unwrap();
    let err = TcpAnnounceClient::connect_obfs(&front, None, Some(&obfs))
        .await
        .err()
        .expect("a classic-group node was connected");
    assert!(err.to_string().contains("X25519MLKEM768"), "{err}");
    let leaked = node.await.unwrap();
    assert_eq!(
        leaked, 0,
        "{leaked} bytes of n1 went to a classic-group node"
    );
}

/// TASK-769 AC#2: the node agrees on X25519MLKEM768 with a client on
/// OpenSSL's defaults, and the reader of the group name is live — the same
/// node reports X25519 to a client that offers nothing else.
#[tokio::test]
async fn t1_negotiates_x25519mlkem768_and_the_reader_tells_classic_apart() {
    let (_server, addr, _, _) = tls_node().await;
    let tls = foreign_tls(&addr).await;
    assert_eq!(negotiated_group(tls.ssl()), Some(PQ_TLS_GROUP));
    let classic = foreign_tls_offering(&addr, Some(CLASSIC_GROUP)).await;
    // OpenSSL names the classic group in lower case (`x25519`).
    let got = negotiated_group(classic.ssl()).expect("no group after the handshake");
    assert!(got.eq_ignore_ascii_case(CLASSIC_GROUP), "{got}");
}
