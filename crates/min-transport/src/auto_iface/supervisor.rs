// SPDX-License-Identifier: Apache-2.0
//! Supervisor: links [`DiscoveryHandle`] with [`PeerTable`] and sends reverse announces.
//!
//! Starts one coordinating async task:
//! - reads `discovery.events` (`PeerAlive`/`SelfEcho`) → `peer_table.apply_event` →
//!   emits `PeerEvent::Connected` outward;
//! - every `PEER_JOB_INTERVAL` (4s) runs `peer_table.tick` → emits
//!   `PeerEvent::Disconnected` and sends a unicast peering_hash to each
//!   `reverse_target`.
//!
//! The reverse-target unicast goes to `[addr%scope_id]:discovery_port+1` — to the
//! reference's unicast port, not the multicast port; see
//! [`super::group::unicast_discovery_port`]. Sending goes through the **same**
//! discovery socket (the kernel tells them apart by dest IP; neither side looks at the source
//! port: both we and the reference identify the sender by the datagram's address —
//! `AutoInterface.py:365`).

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

use super::discovery::{own_announce_token, DiscoveryHandle, OwnInterface};
use super::group::{
    scope_matches_interface, unicast_discovery_port, MAX_PEERS, MAX_UNCONFIRMED_PER_SCOPE,
    PEERING_HASH_LEN, PEER_JOB_INTERVAL,
};
use super::iface::InterfaceLabel;
use super::peer_table::{CarrierEvent, PeerEvent, PeerTable};

/// Handle to the supervisor: peer-table events outward + the JoinHandle of the coordinator.
///
/// We also move the discovery background tasks here — all of
/// the AutoInterface background tasks are convenient to keep in one handle.
pub struct SupervisorHandle {
    /// Peer connects and disconnects decided by the peer table.
    pub peer_events: mpsc::Receiver<PeerEvent>,
    /// Receive loop of the shared multicast socket.
    pub mcast_recv_task: JoinHandle<()>,
    /// `IFACE-AUTO-CARRY-2b`: one task per adopted interface — each owns that
    /// interface's announce loop and rebuilds it on an ifindex change.
    pub announce_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-LIMITS` item 3: the background refresh of our own link-local,
    /// one per adopted interface. Lives in discovery, and is moved here by the
    /// same rule: "all AutoInterface background tasks in one handle".
    pub address_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-REVERSE-PORT`: the reverse receive arm — a separate socket on
    /// `discovery_port + 1`. Lives in discovery, is moved here by the same
    /// rule: "all AutoInterface background tasks in one handle".
    pub unicast_recv_task: JoinHandle<()>,
    /// The coordinator loop: owns the peer table, applies discovery events
    /// and runs the peer job every `PEER_JOB_INTERVAL`.
    pub coordinator_task: JoinHandle<()>,
    /// `TASK-204`: the data plane reports here every `(sender, scope_id)`
    /// whose frame passed its gates, and the table stops letting newcomers
    /// displace that peer ([`PeerTable::confirm`]). Fed with `try_send`: a
    /// report lost to a full channel is repeated by the peer's next frame.
    pub confirmations: mpsc::Sender<(Ipv6Addr, u32)>,
    /// TASK-857: whether the AutoInterface hears itself on some interface.
    pub carrier: CarrierWatch,
}

/// TASK-857: a read-only view of [`PeerTable::carrier_up`] as of the last
/// peer-job tick, for whoever shows whether the node listens over this
/// interface (the app's "searching over Wi-Fi"). Up until the first
/// verdict says otherwise.
#[derive(Debug, Clone)]
pub struct CarrierWatch(Arc<AtomicBool>);

impl CarrierWatch {
    fn new() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }

    fn set(&self, up: bool) {
        self.0.store(up, Ordering::Relaxed);
    }

    /// A watch no supervisor writes, for a handle a test stands up.
    #[cfg(test)]
    pub(crate) fn up_for_tests() -> Self {
        Self::new()
    }

    /// The carrier as of the last tick.
    pub fn is_up(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Capacity of [`SupervisorHandle::confirmations`]; the same as the other
/// channels of this module.
const CONFIRMATIONS_CAPACITY: usize = 64;

/// Phrase for a carrier event.
///
/// The "event → phrase" mapping is deliberately kept in one place: three separate
/// `warn!` sites cannot be checked without a subscriber, while one pure function
/// is checked directly. The level (`warn` vs `info`) stays with the caller —
/// it is its decision, not a property of the phrase.
pub(super) fn carrier_phrase(label: &InterfaceLabel, event: CarrierEvent) -> String {
    match event {
        CarrierEvent::NeverHeard => label.carrier_never_heard(),
        CarrierEvent::Lost => label.carrier_lost(),
        CarrierEvent::Recovered => label.carrier_recovered(),
    }
}

/// Where the unicast reverse announce for a peer goes.
///
/// The port arithmetic lives HERE, next to the send, not in the config and not in
/// discovery: otherwise "where we send" and "where we listen" would become two claims
/// under separate guards, and the seam between them would have no guard at all.
///
/// `None` — only when `discovery_port == 65535`, see
/// [`unicast_discovery_port`].
pub(super) fn reverse_dest(
    peer_addr: Ipv6Addr,
    scope_id: u32,
    discovery_port: u16,
) -> Option<SocketAddr> {
    let port = unicast_discovery_port(discovery_port)?;
    Some(SocketAddr::V6(SocketAddrV6::new(
        peer_addr, port, 0, scope_id,
    )))
}

/// Our address on the interface a datagram to `(peer_addr, scope_id)` leaves
/// through — `IFACE-AUTO-SINGLE-INTERFACE-ONLY`.
///
/// Same predicate as the receive gate ([`scope_matches_interface`]): a
/// link-local target belongs to the interface of its scope, a loopback target
/// (two Min on one host) has no scope and takes the first adopted interface,
/// as the single-interface code always did.
fn own_address_toward(
    peer_addr: Ipv6Addr,
    scope_id: u32,
    own: &[(Ipv6Addr, u32)],
) -> Option<Ipv6Addr> {
    own.iter()
        .find(|(_, ifindex)| scope_matches_interface(peer_addr, scope_id, *ifindex))
        .map(|(addr, _)| *addr)
}

/// Send unicast reverse announces; return the addresses that the send reached.
///
/// The token is OUR current address, not the receiver's address: the receiving side
/// checks the hash against the sender address of the datagram (`AutoInterface.py:365`).
/// The reverse carries the same token as the multicast announce, only via unicast
/// (`AutoInterface.py:480`).
///
/// `own` — `(address, ifindex)` of every adopted interface
/// (`IFACE-AUTO-SINGLE-INTERFACE-ONLY`). The datagram leaves through the
/// target's scope, so its source address is our address on THAT interface,
/// and the token must name exactly that address (the reference takes it from
/// the peer's own interface, `AutoInterface.py:477`). A target whose scope
/// matches none of ours — only reachable in a race with an ifindex rebuild —
/// is skipped alone; the next tick converges.
async fn send_reverse_announces(
    sock: &UdpSocket,
    targets: &[(Ipv6Addr, u32)],
    group_id: &[u8],
    own: &[(Ipv6Addr, u32)],
    discovery_port: u16,
) -> Vec<Ipv6Addr> {
    let mut sent = Vec::new();

    for &(peer_addr, scope_id) in targets {
        let Some(dest) = reverse_dest(peer_addr, scope_id, discovery_port) else {
            warn!(
                discovery_port,
                "reverse announcement impossible: port discovery_port+1 does not exist"
            );
            return sent;
        };
        let Some(own_addr) = own_address_toward(peer_addr, scope_id, own) else {
            warn!(
                %peer_addr,
                scope_id,
                "reverse announce impossible: target is on none of our interfaces"
            );
            continue;
        };
        let hash = own_announce_token(group_id, own_addr);
        match sock.send_to(&hash, dest).await {
            Ok(n) if n == PEERING_HASH_LEN => {
                // TASK-357: one per peer every `PEER_JOB_INTERVAL`.
                trace!(%peer_addr, port = dest.port(), "reverse announce sent");
                sent.push(peer_addr);
            }
            Ok(n) => warn!(sent = n, "short send on reverse announce"),
            Err(e) => warn!(error=?e, %peer_addr, "reverse announce send failed"),
        }
    }
    sent
}

/// Start the supervisor on top of a ready [`DiscoveryHandle`].
///
/// `sock` — the same `Arc<UdpSocket>` that discovery uses (for unicast reverses).
/// `group_id` is needed to compute, for each reverse, the target peering_hash of the *receiver*
/// (auth payload = SHA-256(group_id || peer_addr_str)).
///
/// `discovery_port` — where to send reverses (the same as the mcast discovery port).
pub fn start(
    mut discovery: DiscoveryHandle,
    group_id: Vec<u8>,
    discovery_port: u16,
    label: Arc<InterfaceLabel>,
) -> SupervisorHandle {
    let (peer_tx, peer_rx) = mpsc::channel::<PeerEvent>(64);
    let (confirm_tx, mut confirm_rx) = mpsc::channel::<(Ipv6Addr, u32)>(CONFIRMATIONS_CAPACITY);
    let mcast_recv_task = discovery.mcast_recv_task;
    let announce_tasks = discovery.announce_tasks;
    let address_tasks = discovery.address_tasks;
    let unicast_recv_task = discovery.unicast_recv_task;
    let own: Vec<OwnInterface> = discovery.own;
    let sock = discovery.sock;
    // `IFACE-AUTO-MULTI-REMAINDER` (4): a carrier phrase names the interface
    // whose echo changed, not the whole adopted set. `label` contributes only
    // the interfaces we do not listen on, as in `discovery::start`.
    let carrier_labels: Vec<InterfaceLabel> = discovery
        .adopted
        .into_iter()
        .map(|chosen| InterfaceLabel {
            chosen,
            others: label.others.clone(),
        })
        .collect();

    let carrier = CarrierWatch::new();
    let carrier_of_table = carrier.clone();

    let coordinator_task = tokio::spawn(async move {
        let mut table = PeerTable::for_interfaces(carrier_labels.len());
        // `AUTOIFACE-PEER-TABLE-UNCAPPED`: how many refusals have already been reported aloud.
        // The report goes out on a tick, not on a refusal: under a flood a refusal arrives on
        // every datagram, and a line per refusal would be a second amplifier.
        let mut rejections_reported: u64 = 0;
        // `TASK-204`: the same, for displacements.
        let mut evictions_reported: u64 = 0;
        let mut peer_jobs = tokio::time::interval(PEER_JOB_INTERVAL);
        peer_jobs.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        info!("auto_iface supervisor started");

        loop {
            tokio::select! {
                maybe_event = discovery.events.recv() => {
                    let Some(event) = maybe_event else {
                        warn!("discovery channel closed, supervisor exiting");
                        return;
                    };
                    let connected = table.apply_event(event);
                    // `TASK-204`: a displaced peer leaves the data plane's
                    // live set before the newcomer joins it.
                    let displaced = table.take_evicted().into_iter().map(PeerEvent::Disconnected);
                    for peer_event in displaced.chain(connected) {
                        if peer_tx.send(peer_event).await.is_err() {
                            debug!("peer_events receiver dropped, supervisor exiting");
                            return;
                        }
                    }
                }
                Some((addr, scope_id)) = confirm_rx.recv() => {
                    if table.confirm(addr, scope_id) {
                        debug!(%addr, scope_id, "auto_iface: peer confirmed by traffic");
                    }
                }
                _ = peer_jobs.tick() => {
                    let now = Instant::now();
                    let outcome = table.tick(now);

                    // `IFACE-AUTO-LIMITS` item 4: the carrier state. Before this
                    // fix, `SelfEcho` arrived here and was discarded, so
                    // "our multicast does not flow" was indistinguishable from "neighbours
                    // nearby are absent" — and that is exactly the symptom `FT-net-1-discovery`,
                    // and it is cured differently in three cases.
                    // The table is sized by `carrier_labels` above, so every
                    // reported position has its label.
                    for (interface, event) in outcome.carrier {
                        let phrase = carrier_phrase(&carrier_labels[interface], event);
                        match event {
                            CarrierEvent::Recovered => info!("{phrase}"),
                            CarrierEvent::NeverHeard | CarrierEvent::Lost => warn!("{phrase}"),
                        }
                    }
                    carrier_of_table.set(table.carrier_up());

                    // `AUTOIFACE-PEER-TABLE-UNCAPPED`: a cap refusal otherwise
                    // stays silent, and "no neighbours" would become indistinguishable from
                    // "the table is full of foreign addresses".
                    let rejected_now = table.rejected();
                    if rejected_now > rejections_reported {
                        warn!(
                            since_last_tick = rejected_now - rejections_reported,
                            total = rejected_now,
                            cap = MAX_PEERS,
                            "auto_iface: peer table full, new neighbours rejected — \
                             either the segment has more nodes than the ceiling, or someone is naming \
                             new source addresses"
                        );
                        rejections_reported = rejected_now;
                    }
                    let evicted_now = table.evicted();
                    if evicted_now > evictions_reported {
                        warn!(
                            since_last_tick = evicted_now - evictions_reported,
                            total = evicted_now,
                            quota = MAX_UNCONFIRMED_PER_SCOPE,
                            "auto_iface: new neighbours displace unconfirmed ones — the \
                             interface's quota of peers without accepted traffic is full; \
                             either many nodes appeared at once, or someone is naming \
                             new source addresses"
                        );
                        evictions_reported = evicted_now;
                    }

                    for addr in outcome.disconnected {
                        let _ = peer_tx.send(PeerEvent::Disconnected(addr)).await;
                    }

                    // `borrow()` holds the lock: take the values BEFORE await.
                    let own_now: Vec<(Ipv6Addr, u32)> =
                        own.iter().map(OwnInterface::current).collect();
                    let delivered = send_reverse_announces(
                        &sock,
                        &outcome.reverse_targets,
                        &group_id,
                        &own_now,
                        discovery_port,
                    )
                    .await;
                    for peer_addr in delivered {
                        table.mark_reverse_sent(peer_addr, Instant::now());
                    }
                }
            }
        }
    });

    SupervisorHandle {
        peer_events: peer_rx,
        mcast_recv_task,
        announce_tasks,
        address_tasks,
        unicast_recv_task,
        coordinator_task,
        confirmations: confirm_tx,
        carrier,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::discovery::build_unicast_socket;
    use super::super::group::{DEFAULT_DISCOVERY_PORT, DEFAULT_GROUP_ID};
    use super::*;

    /// A pair of adjacent ports: `base` is held by a "trap" (an exclusive socket without
    /// `SO_REUSEPORT`, so it is a reliable witness that nothing arrived on
    /// `discovery_port`), `base + 1` is given to the production
    /// unicast socket. The port is found ephemerally, not 29716: the test has no right to
    /// contend for the production port with a node running on the machine.
    async fn decoy_and_listener() -> (UdpSocket, UdpSocket, u16) {
        for _ in 0..64 {
            let decoy = UdpSocket::bind("[::]:0").await.expect("bind decoy");
            let base = decoy.local_addr().expect("decoy addr").port();
            if let Ok(listener) = build_unicast_socket(base) {
                // We check the receiver's port by NUMBER, not by trust in the function's name:
                // a socket that landed in the wrong place would otherwise pass for
                // "a busy port" and send the scene into an endless retry.
                let bound = listener.local_addr().expect("listener addr").port();
                assert_eq!(
                    bound,
                    base + 1,
                    "the production unicast socket must listen on discovery_port+1"
                );
                return (decoy, listener, base);
            }
        }
        panic!(
            "no free pair of adjacent ports in 64 attempts — \
             either the machine is saturated, or build_unicast_socket landed on a busy port"
        );
    }

    /// The seam "carrier event → phrase". Three `warn!` sites cannot be seen by a test,
    /// so the mapping is folded into one function — and here it is checked.
    /// Swapping `NeverHeard` and `Lost` would give the person the diagnosis
    /// "no echo ever" where there was one that vanished, and these are different
    /// faults.
    #[test]
    fn each_carrier_event_renders_its_own_phrase() {
        let label = InterfaceLabel {
            chosen: "eth0".to_string(),
            others: vec!["wlan0".to_string()],
        };

        assert_eq!(
            carrier_phrase(&label, CarrierEvent::NeverHeard),
            label.carrier_never_heard()
        );
        assert_eq!(
            carrier_phrase(&label, CarrierEvent::Lost),
            label.carrier_lost()
        );
        assert_eq!(
            carrier_phrase(&label, CarrierEvent::Recovered),
            label.carrier_recovered()
        );

        // And they really ARE different — otherwise the equalities above would rest on
        // the same line and would mean nothing.
        let never = carrier_phrase(&label, CarrierEvent::NeverHeard);
        let lost = carrier_phrase(&label, CarrierEvent::Lost);
        let back = carrier_phrase(&label, CarrierEvent::Recovered);
        assert_ne!(never, lost);
        assert_ne!(lost, back);
        assert_ne!(never, back);
    }

    /// `IFACE-AUTO-REVERSE-PORT`, the whole point: the reverse must go to
    /// `discovery_port + 1` — where the reference listens for it — and must NOT
    /// go to `discovery_port`, where the reference is deaf (it binds its own multicast socket
    /// to the multicast address, `AutoInterface.py:290-296`).
    ///
    /// The discriminator catches exactly the PORT, not the fact of sending: there are two
    /// receivers, and
    /// both outcomes are required at once — the token arrived on the production one, and on
    /// the trap in the same
    /// time nothing arrived. "The send happened" does not turn this scene green by itself:
    /// a datagram that went to the wrong place colours the second
    /// half, not one that was not sent at all — the first.
    ///
    /// The receiver here is not homemade but the production [`build_unicast_socket`] —
    /// otherwise "where we send" and "where we listen" would remain two claims under
    /// separate guards, and the seam between them without a guard.
    #[tokio::test]
    async fn a_reverse_announce_lands_on_the_unicast_port_and_never_on_the_discovery_port() {
        let (decoy, listener, base) = decoy_and_listener().await;
        let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
        let ours: Ipv6Addr = "fe80::1".parse().unwrap();

        let delivered = send_reverse_announces(
            &sender,
            &[(Ipv6Addr::LOCALHOST, 0)],
            DEFAULT_GROUP_ID,
            &[(ours, 0)],
            base,
        )
        .await;
        assert_eq!(
            delivered,
            vec![Ipv6Addr::LOCALHOST],
            "scaffold: the send must succeed, otherwise the scene checks nothing"
        );

        // First half: it arrived on `base + 1`, and it is our token, not garbage.
        let mut buf = [0u8; PEERING_HASH_LEN];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), listener.recv_from(&mut buf))
            .await
            .expect("reverse did not arrive on discovery_port+1")
            .expect("recv on unicast socket");
        assert_eq!(n, PEERING_HASH_LEN);
        assert_eq!(
            buf,
            own_announce_token(DEFAULT_GROUP_ID, ours),
            "reverse carries the token of OUR address"
        );

        // Second half: nothing arrived on `base` in the same time.
        let mut stray = [0u8; PEERING_HASH_LEN];
        let idle =
            tokio::time::timeout(Duration::from_millis(300), decoy.recv_from(&mut stray)).await;
        assert!(
            idle.is_err(),
            "a datagram arrived on discovery_port ({idle:?}) — the reverse went where the reference is deaf"
        );
    }

    /// The reverse half of the same: `discovery_port` is set at the boundary, where
    /// the next port does not exist. There must be no send, and no panic either.
    #[tokio::test]
    async fn a_reverse_announce_refuses_the_port_that_has_no_successor() {
        assert_eq!(reverse_dest(Ipv6Addr::LOCALHOST, 0, u16::MAX), None);

        let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
        let delivered = send_reverse_announces(
            &sender,
            &[(Ipv6Addr::LOCALHOST, 0)],
            DEFAULT_GROUP_ID,
            &[("fe80::1".parse().unwrap(), 0)],
            u16::MAX,
        )
        .await;
        assert!(delivered.is_empty(), "there was nowhere to send");
    }

    /// The default scene, named by number: from 29716 the reverse goes to 29717.
    #[test]
    fn the_default_reverse_destination_is_the_reference_unicast_port() {
        let dest = reverse_dest("fe80::2".parse().unwrap(), 3, DEFAULT_DISCOVERY_PORT)
            .expect("29716 + 1 exists");
        assert_eq!(dest.port(), 29717, "`AutoInterface.py:173,482`");
        let SocketAddr::V6(v6) = dest else {
            panic!("reverse must be v6: {dest:?}")
        };
        assert_eq!(
            v6.scope_id(),
            3,
            "link-local without scope_id will go nowhere"
        );
    }

    /// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: two interfaces have their own link-local
    /// addresses, and a target heard on interface A must receive the token
    /// of address A — mixing it up with address B means sending a frame that is certainly
    /// invalid for
    /// the receiving side (it checks the hash against the address of the datagram's SENDER,
    /// not the content). Pure function: a loopback bench cannot address a
    /// link-local target; the end-to-end half is the netns scene.
    #[test]
    fn a_reverse_announce_carries_our_address_on_the_targets_own_interface() {
        let addr_a: Ipv6Addr = "fe80::a".parse().unwrap();
        let addr_b: Ipv6Addr = "fe80::b".parse().unwrap();
        let own = [(addr_a, 7u32), (addr_b, 9u32)];

        assert_eq!(
            own_address_toward("fe80::2".parse().unwrap(), 7, &own),
            Some(addr_a)
        );
        assert_eq!(
            own_address_toward("fe80::3".parse().unwrap(), 9, &own),
            Some(addr_b),
            "the second interface's target gets the second interface's address"
        );
        // Race with an ifindex rebuild: the target was heard on an index that
        // is no longer ours. Skip it rather than guess an address.
        assert_eq!(
            own_address_toward("fe80::2".parse().unwrap(), 42, &own),
            None
        );
        // Control: a loopback target has no scope — the pre-multi behaviour.
        assert_eq!(
            own_address_toward(Ipv6Addr::LOCALHOST, 0, &own),
            Some(addr_a)
        );
    }

    /// The reverse token depends on OUR address and nothing else.
    ///
    /// The former wording (`reverse_hash_for(group_id, peer_addr)`) baked in
    /// the receiver's hash, and the receiving side had to discard such a frame —
    /// see the counter-factual `discovery::tests::
    /// a_peering_token_is_accepted_only_when_it_names_its_own_sender`. The safeguard
    /// against asymmetric hearing did not work at all, and silently so.
    #[test]
    fn a_reverse_announce_carries_the_token_of_our_own_address() {
        let ours: Ipv6Addr = "fe80::1".parse().unwrap();
        let token = own_announce_token(b"reticulum", ours);

        // Golden RNS: SHA-256(b"reticulum" + b"fe80::1").
        let expected = "97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163";
        assert_eq!(hex::encode(token), expected);
        assert_eq!(token.len(), PEERING_HASH_LEN);

        // And it differs from the receiver's token — exactly why the old reverse
        // was guaranteed not to pass validation.
        let peers_token = own_announce_token(b"reticulum", "fe80::2".parse().unwrap());
        assert_ne!(token, peers_token);
    }
}
