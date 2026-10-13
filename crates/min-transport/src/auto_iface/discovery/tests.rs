// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn if_nametoindex_loopback_resolves() {
    // On Linux 'lo' is always index=1. On macOS too.
    let idx = if_nametoindex("lo").or_else(|_| if_nametoindex("lo0"));
    assert!(idx.is_ok(), "expected `lo`/`lo0` to resolve to ifindex");
    assert!(idx.unwrap() > 0);
}

#[test]
fn if_nametoindex_unknown_errors() {
    // On Linux the kernel returns ENODEV(19), which std currently maps as
    // `Uncategorized`. The main point: it is an error, not a silent 0.
    let result = if_nametoindex("definitely_not_a_real_iface_zzz9");
    assert!(result.is_err(), "expected error, got {result:?}");
}

/// Announce loop on loopback: `dest` is an ordinary unicast socket instead of the multicast
/// group, so the check requires neither a multicast-capable interface nor
/// root (see the boundary in `scripts/e2e_auto_iface.sh`).
async fn spawn_announce_to_loopback(
    interval: Duration,
    initial: Ipv6Addr,
) -> (UdpSocket, watch::Sender<Ipv6Addr>, JoinHandle<()>) {
    let receiver = UdpSocket::bind("[::1]:0").await.expect("bind receiver");
    let port = receiver.local_addr().unwrap().port();
    let sender = Arc::new(UdpSocket::bind("[::1]:0").await.expect("bind sender"));
    let dest = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);

    let (tx, rx) = watch::channel(initial);
    let task = tokio::spawn(announce_loop(
        sender,
        dest,
        super::super::group::DEFAULT_GROUP_ID.to_vec(),
        rx,
        interval,
        "lo".to_string(),
    ));
    (receiver, tx, task)
}

async fn next_token(sock: &UdpSocket) -> [u8; PEERING_HASH_LEN] {
    let mut buf = [0u8; PEERING_HASH_LEN];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("the announcement did not arrive")
        .expect("recv");
    assert_eq!(
        n, PEERING_HASH_LEN,
        "announcement — exactly 32 bytes of peering hash"
    );
    buf
}

fn token_of(addr: &str) -> [u8; PEERING_HASH_LEN] {
    own_announce_token(
        super::super::group::DEFAULT_GROUP_ID,
        addr.parse::<Ipv6Addr>().unwrap(),
    )
}

/// `IFACE-AUTO-LIMITS` item 3, the whole point: after an address change the announce must
/// carry the hash of the NEW address. With the old one the receiver computes the expected hash
/// from the address of our own datagram, it does not match — and silently discards us.
#[tokio::test]
async fn the_announce_token_follows_the_current_link_local_address() {
    let (receiver, addr_tx, task) =
        spawn_announce_to_loopback(Duration::from_millis(20), "fe80::1".parse().unwrap()).await;

    assert_eq!(
        next_token(&receiver).await,
        token_of("fe80::1"),
        "first announcement — hash of the starting address"
    );

    addr_tx
        .send("fe80::2".parse().unwrap())
        .expect("watch send");

    // Wait for the TRANSITION, but accept no foreign values. Counting announces before
    // the transition is not allowed: while the test does not read the socket, its buffer
    // accumulates
    // an arbitrary number of old datagrams (dozens under load), and
    // a counter would give a false failure. We bound it by time.
    let new_token = token_of("fe80::2");
    let old_token = token_of("fe80::1");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let token = next_token(&receiver).await;
        if token == new_token {
            break;
        }
        assert_eq!(
            token, old_token,
            "announcement not from one of the two addresses"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "announcement never switched to the new address"
        );
    }
    task.abort();
}

/// Control arm. Without it, "the announce is always recomputed" and "the announce
/// is different every time" are indistinguishable: the first test would be green even on a
/// generator of
/// random 32 bytes.
#[tokio::test]
async fn the_announce_token_stays_put_while_the_address_does() {
    let (receiver, _addr_tx, task) =
        spawn_announce_to_loopback(Duration::from_millis(20), "fe80::1".parse().unwrap()).await;

    let expected = token_of("fe80::1");
    for i in 0..3 {
        assert_eq!(next_token(&receiver).await, expected, "announcement {i}");
    }
    task.abort();
}

/// `IFACE-AUTO-REVERSE-PORT`, the whole input arm: `start` must not
/// only BUILD the unicast socket, but also attach reception to it.
///
/// The scene hits `discovery_port + 1` with a real datagram and waits for
/// `PeerAlive` from the event channel. The discriminator catches exactly the reception on
/// the unicast port: the same datagram on `discovery_port` — the second half of
/// the test — must also arrive (there the multicast socket listens on `[::]`), and
/// a removed `unicast_recv_task` kills the first and does not touch the second.
///
/// `lo` instead of the production interface and an ephemeral port instead of 29716: the test
/// has no right to contend for 29716 with a node running on the machine.
#[tokio::test]
async fn start_listens_for_reverse_announces_on_the_unicast_port() {
    let ifindex = match if_nametoindex("lo").or_else(|_| if_nametoindex("lo0")) {
        Ok(i) => i,
        Err(e) => panic!("no loopback interface: {e}"),
    };

    // A free pair of adjacent ports: `start` takes both itself, so
    // here we only check availability and release at once.
    let mut base = None;
    for _ in 0..64 {
        let probe = UdpSocket::bind("[::]:0").await.expect("bind probe");
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let pair = (
            UdpSocket::bind(format!("[::]:{port}")).await,
            UdpSocket::bind(format!("[::]:{}", port + 1)).await,
        );
        if pair.0.is_ok() && pair.1.is_ok() {
            base = Some(port);
            break;
        }
    }
    let base = base.expect("no free pair of adjacent ports was found");

    let cfg = DiscoveryConfig {
        group_id: super::super::group::DEFAULT_GROUP_ID.to_vec(),
        mcast_addr: "ff12:0:0:0:0:0:0:1".parse().unwrap(),
        ifname: "lo".to_string(),
        ifindex,
        // NOT `::1`: otherwise a datagram from loopback is recognised as self-echo
        // and `PeerAlive` would not happen for a completely different reason.
        own_link_local: "fe80::dead".parse().unwrap(),
        discovery_port: base,
        announce_interval: Duration::from_secs(3600),
    };
    let mut handle = match start(vec![cfg], Arc::new(InterfaceLabel::probe("lo"))) {
        Ok(h) => h,
        Err(e) => panic!("discovery did not come up on lo: {e}"),
    };

    let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
    let token = own_announce_token(super::super::group::DEFAULT_GROUP_ID, Ipv6Addr::LOCALHOST);

    // First half: the reverse on `base + 1` must be heard.
    sender
        .send_to(&token, format!("[::1]:{}", base + 1))
        .await
        .expect("send reverse");
    let event = tokio::time::timeout(Duration::from_secs(2), handle.events.recv())
        .await
        .expect("the reverse on discovery_port+1 was not heard at all")
        .expect("event channel alive");
    assert!(
        matches!(event, DiscoveryEvent::PeerAlive { addr, .. } if addr == Ipv6Addr::LOCALHOST),
        "got {event:?}"
    );

    // Second half, the control: the mcast port did not go deaf meanwhile. Without it,
    // "listening on +1" would be indistinguishable from "moved to +1".
    sender
        .send_to(&token, format!("[::1]:{base}"))
        .await
        .expect("send on discovery_port");
    let event = tokio::time::timeout(Duration::from_secs(2), handle.events.recv())
        .await
        .expect("discovery_port stopped hearing")
        .expect("event channel alive");
    assert!(
        matches!(event, DiscoveryEvent::PeerAlive { addr, .. } if addr == Ipv6Addr::LOCALHOST),
        "got {event:?}"
    );

    handle.mcast_recv_task.abort();
    handle.unicast_recv_task.abort();
    for task in handle.announce_tasks.iter().chain(&handle.address_tasks) {
        task.abort();
    }
}

/// What exactly the receiver requires of the token — on real UDP.
///
/// This is the counter-factual to the fix of the reverse announce in `supervisor`: for years
/// it sent
/// the RECEIVER's token, while the receiving side (both ours and `rnsd` —
/// `AutoInterface.py:365`) checks the hash of the SENDER's address. The first half
/// of the test is correct; the second is exactly the frame the old reverse sent.
#[tokio::test]
async fn a_peering_token_is_accepted_only_when_it_names_its_own_sender() {
    let listener = Arc::new(UdpSocket::bind("[::1]:0").await.expect("bind listener"));
    let port = listener.local_addr().unwrap().port();
    let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
    let dest = format!("[::1]:{port}");

    let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
    let (tx, mut rx) = mpsc::channel(4);
    let group_id = super::super::group::DEFAULT_GROUP_ID.to_vec();
    let (_index_tx, index_rx) = watch::channel(0u32);
    let own = vec![OwnInterface {
        addr: addr_rx,
        ifindex: index_rx,
    }];
    let task = tokio::spawn(recv_loop(listener, group_id, own, tx));

    // The token of our own address — what both the announce and the reverse send.
    let loopback: Ipv6Addr = "::1".parse().unwrap();
    let mine = own_announce_token(super::super::group::DEFAULT_GROUP_ID, loopback);
    sender.send_to(&mine, &dest).await.expect("send own token");
    let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("own address token must be accepted")
        .expect("channel alive");
    assert!(
        matches!(event, DiscoveryEvent::PeerAlive { addr, .. } if addr == loopback),
        "got {event:?}"
    );

    // The token of a FOREIGN address — exactly what the old `reverse_hash_for` sent.
    let theirs = own_announce_token(
        super::super::group::DEFAULT_GROUP_ID,
        "fe80::2".parse().unwrap(),
    );
    sender
        .send_to(&theirs, &dest)
        .await
        .expect("send peer token");
    let outcome = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
    assert!(
        outcome.is_err(),
        "token of the recipient address must be dropped, got {outcome:?}"
    );
    task.abort();
}

fn own_set(entries: &[(&str, u32)]) -> Vec<(Ipv6Addr, u32)> {
    entries
        .iter()
        .map(|(addr, ifindex)| (addr.parse().unwrap(), *ifindex))
        .collect()
}

/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: one receive socket serves every
/// adopted interface, so a link-local neighbour is ours when it arrived on
/// ANY of them — and still not ours when it arrived on none. The second
/// half is the old single-interface guarantee; without it the shared
/// socket would take in docker bridges and tunnels.
#[test]
fn a_neighbour_is_accepted_on_any_adopted_interface_and_on_no_other() {
    let own = own_set(&[("fe80::a", 7), ("fe80::b", 9)]);
    let peer: Ipv6Addr = "fe80::2".parse().unwrap();

    assert_eq!(classify_arrival(peer, 7, own.clone()), Arrival::Neighbour);
    assert_eq!(
        classify_arrival(peer, 9, own.clone()),
        Arrival::Neighbour,
        "the second adopted interface is as much ours as the first"
    );
    assert_eq!(
        classify_arrival(peer, 8, own.clone()),
        Arrival::Foreign,
        "a scope that is none of ours is a foreign segment"
    );
    assert_eq!(
        classify_arrival("2001:db8::2".parse().unwrap(), 7, own),
        Arrival::Foreign,
        "a routable source is never a link neighbour"
    );
}

/// Self-echo is per interface. Our address on its own interface is an
/// echo; the SAME address on another adopted interface (two NICs on one
/// LAN) is neither an echo nor a neighbour — as an echo it would keep a
/// dead interface's carrier alive, as a neighbour it would peer us with
/// ourselves.
#[test]
fn our_address_is_an_echo_only_on_the_interface_that_owns_it() {
    let own = own_set(&[("fe80::a", 7), ("fe80::b", 9)]);

    assert_eq!(
        classify_arrival("fe80::a".parse().unwrap(), 7, own.clone()),
        Arrival::SelfEcho(0)
    );
    assert_eq!(
        classify_arrival("fe80::b".parse().unwrap(), 9, own.clone()),
        Arrival::SelfEcho(1),
        "the echo of the second interface is recognised too, as ITS echo"
    );
    assert_eq!(
        classify_arrival("fe80::a".parse().unwrap(), 9, own.clone()),
        Arrival::OwnAddressElsewhere
    );
    assert_eq!(
        classify_arrival("fe80::a".parse().unwrap(), 8, own),
        Arrival::Foreign,
        "our address from a segment that is none of ours stays foreign"
    );
}

/// Control arm: with ONE adopted interface the classification is exactly
/// the pre-multi gate — scope first, then our address.
#[test]
fn a_single_interface_keeps_the_old_gate() {
    let own = own_set(&[("fe80::a", 7)]);
    assert_eq!(
        classify_arrival("fe80::a".parse().unwrap(), 7, own.clone()),
        Arrival::SelfEcho(0)
    );
    assert_eq!(
        classify_arrival("fe80::2".parse().unwrap(), 7, own.clone()),
        Arrival::Neighbour
    );
    assert_eq!(
        classify_arrival("fe80::2".parse().unwrap(), 9, own.clone()),
        Arrival::Foreign
    );
    assert_eq!(
        classify_arrival("::1".parse().unwrap(), 0, own),
        Arrival::Neighbour,
        "loopback has no scope to check (two Min on one host)"
    );
}

/// The loop really consults the whole set: a self-echo from the SECOND
/// entry is heard as `SelfEcho` over real UDP. Loopback stands in for a
/// link-local source, which a loopback bench cannot produce.
#[tokio::test]
async fn the_receive_loop_recognizes_self_echo_from_any_adopted_interface() {
    let listener = Arc::new(UdpSocket::bind("[::1]:0").await.expect("bind listener"));
    let port = listener.local_addr().unwrap().port();
    let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
    let dest = format!("[::1]:{port}");

    let (_a_tx, a_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
    let (_a_idx_tx, a_idx_rx) = watch::channel(7u32);
    let (_b_tx, b_rx) = watch::channel(Ipv6Addr::LOCALHOST);
    let (_b_idx_tx, b_idx_rx) = watch::channel(0u32);
    let own = vec![
        OwnInterface {
            addr: a_rx,
            ifindex: a_idx_rx,
        },
        OwnInterface {
            addr: b_rx,
            ifindex: b_idx_rx,
        },
    ];
    let (tx, mut rx) = mpsc::channel(4);
    let group_id = super::super::group::DEFAULT_GROUP_ID.to_vec();
    let task = tokio::spawn(recv_loop(listener, group_id, own, tx));

    // Length does not matter: self-echo is checked before the size check.
    sender
        .send_to(b"any bytes, self-echo is checked before size", &dest)
        .await
        .expect("send self echo");
    let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("self-echo must be heard")
        .expect("channel alive");
    assert!(
        matches!(event, DiscoveryEvent::SelfEcho { interface: 1, .. }),
        "the echo must name the second interface (`IFACE-AUTO-MULTI-REMAINDER` (4)): \
             got {event:?}"
    );
    task.abort();
}

/// `IFACE-AUTO-MULTI-REMAINDER` (4): a failure repeated every announce is
/// said once, then at most once per interval, and the line after the quiet
/// stretch carries how many were kept quiet — none is lost from the count.
///
/// Played at scene 5's cadence (a failure every 200 ms for 33 s), the
/// pre-limit shape said 165 lines there. Execution proof: the arm counts
/// every occurrence it fed and requires the said and the suppressed ones to
/// add up to it.
#[test]
fn a_repeating_warning_is_said_once_per_interval_with_the_suppressed_count() {
    let interval = Duration::from_secs(30);
    let failure_every = Duration::from_millis(200);
    let start = Instant::now();
    let mut throttle = WarnThrottle::new(interval);

    let mut fed = 0u64;
    let mut said = Vec::new();
    for i in 0..165u32 {
        let now = start + failure_every * i;
        fed += 1;
        if let Some(suppressed) = throttle.admit(now) {
            said.push((now.duration_since(start), suppressed));
        }
    }

    assert_eq!(
        said,
        vec![(Duration::ZERO, 0), (interval, 149)],
        "first failure at once, the next one interval later with the quiet ones"
    );
    let counted: u64 = said.iter().map(|(_, suppressed)| suppressed + 1).sum();
    assert_eq!(
        counted + throttle.suppressed,
        fed,
        "said + suppressed must account for every occurrence fed"
    );
}
