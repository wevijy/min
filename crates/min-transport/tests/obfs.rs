// SPDX-License-Identifier: Apache-2.0
//! Wrapper profile `n1` over real loopback sockets: a wrapped
//! client reaches a wrapped node, and everyone else — a probe, a replayed
//! hello, a client with another key — gets silence and never becomes a peer.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_crypto::obfs::StaticKey;
use min_identity::{Destination, PrivateIdentity};
use min_packet::{hdlc_encode, AnnouncePacket};
use min_transport::obfs::{ObfsParams, ServerObfs, MAX_PENDING_HANDSHAKES};
use min_transport::{
    connect_supervised_obfs, serve_obfs, ClientEvent, ClientObfs, IncomingPacket, ServerEvent,
    ServerHandle, TcpAnnounceClient,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const WINDOW: Duration = Duration::from_secs(10);
/// How long silence is watched for. The node refuses a bad hello at once, so
/// any answer would arrive well inside this.
const SILENCE: Duration = Duration::from_secs(2);

fn params() -> ObfsParams {
    ObfsParams {
        hello_pad: (16, 256),
        record_pad: (0, 64),
        junk: (1, 3),
        cover_secs: (10, 20),
    }
}

async fn wrapped_node() -> (ServerHandle, String, String) {
    let obfs = ServerObfs::new(StaticKey::generate(), params()).unwrap();
    let link = obfs.bare_n1_link_value();
    let server = serve_obfs("127.0.0.1:0", None, Some(obfs)).await.unwrap();
    let addr = server.local_addr.to_string();
    (server, addr, link)
}

fn announce() -> AnnouncePacket {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    AnnouncePacket::build(&id, &dest, [7u8; 10], b"obfs")
}

async fn next_server_event(server: &mut ServerHandle) -> ServerEvent {
    tokio::time::timeout(WINDOW, server.events.recv())
        .await
        .expect("no server event within the window")
        .expect("server events closed")
}

/// The node reports nothing for `SILENCE`: the connection never became a peer.
async fn assert_no_peer(server: &mut ServerHandle) {
    if let Ok(event) = tokio::time::timeout(SILENCE, server.events.recv()).await {
        panic!("a refused connection became visible: {event:?}");
    }
}

/// The socket gets no byte and no close for `SILENCE`.
async fn assert_silence(stream: &mut TcpStream) {
    let mut buf = [0u8; 64];
    match tokio::time::timeout(SILENCE, stream.read(&mut buf)).await {
        Err(_) => {}
        Ok(Ok(0)) => panic!("the node closed at once instead of staying silent"),
        Ok(Ok(n)) => panic!("the node answered {n} bytes"),
        Ok(Err(e)) => panic!("the node reset the connection: {e}"),
    }
}

/// A TCP relay in front of `upstream` that records what clients send.
async fn recording_proxy(upstream: String) -> (String, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&sent);
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = TcpStream::connect(upstream).await.unwrap();
        let (mut client_rx, mut client_tx) = client.into_split();
        let (mut server_rx, mut server_tx) = server.into_split();
        let up = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = client_rx.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    let _ = server_tx.shutdown().await;
                    return;
                }
                log.lock().unwrap().extend_from_slice(&buf[..n]);
                if server_tx.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        };
        let down = async {
            let _ = tokio::io::copy(&mut server_rx, &mut client_tx).await;
        };
        tokio::join!(up, down);
    });
    (addr, sent)
}

#[tokio::test]
async fn wrapped_announce_reaches_the_node_and_the_node_answers() {
    let (mut server, addr, link) = wrapped_node().await;
    let obfs = ClientObfs::parse_allowing_bare_n1(&link).unwrap();
    let mut client = connect_supervised_obfs(&addr, None, Some(obfs))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(WINDOW, client.events.recv())
            .await
            .unwrap(),
        Some(ClientEvent::Connected { .. })
    ));
    let peer = match next_server_event(&mut server).await {
        ServerEvent::PeerConnected { from } => from,
        other => panic!("expected PeerConnected, got {other:?}"),
    };

    let packet = announce();
    client.sender().send(packet.to_bytes()).await.unwrap();
    match next_server_event(&mut server).await {
        ServerEvent::Packet { packet: got, .. } => {
            assert!(
                matches!(*got, IncomingPacket::Announce(ref a) if a.to_bytes() == packet.to_bytes())
            );
        }
        other => panic!("expected the announce, got {other:?}"),
    }

    let back = announce();
    server
        .sender()
        .send_to_peer(peer, back.to_bytes())
        .await
        .unwrap();
    loop {
        match tokio::time::timeout(WINDOW, client.events.recv())
            .await
            .unwrap()
        {
            Some(ClientEvent::Packet { packet, .. }) => {
                assert!(
                    matches!(*packet, IncomingPacket::Announce(ref a) if a.to_bytes() == back.to_bytes())
                );
                break;
            }
            Some(ClientEvent::Connected { .. }) => continue,
            other => panic!("expected the node's announce, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn announce_client_half_close_delivers_before_the_end() {
    let (mut server, addr, link) = wrapped_node().await;
    let obfs = ClientObfs::parse_allowing_bare_n1(&link).unwrap();
    let packet = announce();
    let mut client = TcpAnnounceClient::connect_obfs(&addr, None, Some(&obfs))
        .await
        .unwrap();
    client.send_announce(&packet).await.unwrap();
    client.close().await.unwrap();
    assert!(matches!(
        next_server_event(&mut server).await,
        ServerEvent::PeerConnected { .. }
    ));
    assert!(matches!(
        next_server_event(&mut server).await,
        ServerEvent::Packet { .. }
    ));
    assert!(matches!(
        next_server_event(&mut server).await,
        ServerEvent::PeerDisconnected { .. }
    ));
}

#[tokio::test]
async fn a_probe_gets_silence_and_never_becomes_a_peer() {
    let (mut server, addr, _) = wrapped_node().await;

    // Random bytes the size of a hello and more.
    let mut probe = TcpStream::connect(&addr).await.unwrap();
    let noise: Vec<u8> = (0..300u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    probe.write_all(&noise).await.unwrap();
    assert_silence(&mut probe).await;

    // A plain Min client speaking HDLC to a wrapped node.
    let mut plain = TcpStream::connect(&addr).await.unwrap();
    plain
        .write_all(&hdlc_encode(&announce().to_bytes()))
        .await
        .unwrap();
    assert_silence(&mut plain).await;

    assert_no_peer(&mut server).await;
}

#[tokio::test]
async fn a_replayed_hello_gets_silence() {
    let (mut server, addr, link) = wrapped_node().await;
    let (proxy, sent) = recording_proxy(addr.clone()).await;
    let obfs = ClientObfs::parse_allowing_bare_n1(&link).unwrap();
    let _client = TcpAnnounceClient::connect_obfs(&proxy, None, Some(&obfs))
        .await
        .unwrap();
    assert!(matches!(
        next_server_event(&mut server).await,
        ServerEvent::PeerConnected { .. }
    ));

    // The recorded hello, sent again as is: fresh clock, known nonce.
    let hello = sent.lock().unwrap().clone();
    assert!(hello.len() >= min_crypto::obfs::CLIENT_HELLO_LEN);
    let mut replay = TcpStream::connect(&addr).await.unwrap();
    replay.write_all(&hello).await.unwrap();
    assert_silence(&mut replay).await;
    assert_no_peer(&mut server).await;
}

#[tokio::test]
async fn a_client_with_another_key_never_connects() {
    let (mut server, addr, _) = wrapped_node().await;
    let other = ServerObfs::new(StaticKey::generate(), params()).unwrap();
    let wrong = ClientObfs::parse_allowing_bare_n1(&other.bare_n1_link_value()).unwrap();

    let mut client = connect_supervised_obfs(&addr, None, Some(wrong))
        .await
        .unwrap();
    if let Ok(event) = tokio::time::timeout(SILENCE, client.events.recv()).await {
        panic!("a client with another key reported {event:?}");
    }
    assert_no_peer(&mut server).await;
}

#[tokio::test]
async fn the_wire_carries_no_hdlc_frame() {
    let (mut server, addr, link) = wrapped_node().await;
    let (proxy, sent) = recording_proxy(addr).await;
    let obfs = ClientObfs::parse_allowing_bare_n1(&link).unwrap();
    let packets: Vec<AnnouncePacket> = (0..20).map(|_| announce()).collect();
    let mut client = TcpAnnounceClient::connect_obfs(&proxy, None, Some(&obfs))
        .await
        .unwrap();
    for p in &packets {
        client.send_announce(p).await.unwrap();
    }
    let mut delivered = 0;
    while delivered < packets.len() {
        if let ServerEvent::Packet { .. } = next_server_event(&mut server).await {
            delivered += 1;
        }
    }

    let wire = sent.lock().unwrap().clone();
    // Every packet crossed the wire, yet neither its framed nor its raw form
    // is there. A flag count would not tell: in random bytes 0x7E comes once
    // in 256, as often as twenty short frames put it there.
    for p in &packets {
        let framed = hdlc_encode(&p.to_bytes());
        assert!(
            !wire.windows(32).any(|w| w == &framed[..32]),
            "framed packet on the wire"
        );
        let raw = p.to_bytes();
        assert!(
            !wire.windows(32).any(|w| w == &raw[..32]),
            "raw packet on the wire"
        );
    }
}

/// TASK-203: silent connections from one address, enough to fill every
/// handshake slot the node has.
async fn silent_flood(addr: &str, from: &str) -> Vec<TcpStream> {
    let target: std::net::SocketAddr = addr.parse().unwrap();
    let mut flood = Vec::with_capacity(MAX_PENDING_HANDSHAKES);
    for _ in 0..MAX_PENDING_HANDSHAKES {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
        flood.push(socket.connect(target).await.unwrap());
    }
    // Let the accept loop hand every one of them to a handshake task.
    tokio::time::sleep(Duration::from_millis(300)).await;
    flood
}

#[tokio::test]
async fn one_address_cannot_lock_out_another_with_silent_connections() {
    let (mut server, addr, link) = wrapped_node().await;
    let _flood = silent_flood(&addr, "127.0.0.2").await;

    let obfs = ClientObfs::parse_allowing_bare_n1(&link).unwrap();
    let _client = connect_supervised_obfs(&addr, None, Some(obfs))
        .await
        .unwrap();
    assert!(
        matches!(
            next_server_event(&mut server).await,
            ServerEvent::PeerConnected { .. }
        ),
        "an honest client from another address was locked out"
    );
}

#[tokio::test]
async fn a_connection_past_the_handshake_cap_gets_silence_not_a_close() {
    let (mut server, addr, _) = wrapped_node().await;
    let _flood = silent_flood(&addr, "127.0.0.2").await;

    let mut extra = TcpStream::connect(&addr).await.unwrap();
    assert_silence(&mut extra).await;
    assert_no_peer(&mut server).await;
}
