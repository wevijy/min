// SPDX-License-Identifier: Apache-2.0
use super::*;

/// `CHANNEL-S4`: a catalog and a failed fetch reach the app;
/// hosting events too.
#[test]
fn channel_discovery_events_reach_the_app() {
    let node = [0x22u8; ADDRESS_LEN];
    let fetched = convert_core_event(CoreEvent::ChannelCatalogFetched {
        node,
        channels: vec![node],
        rejected: 0,
    });
    assert!(matches!(fetched, Some(NodeEvent::ChannelDiscoveryChanged)));
    let failed = convert_core_event(CoreEvent::ChannelCatalogFailed {
        node,
        reason: "timeout".into(),
    });
    assert!(
        matches!(failed, Some(NodeEvent::ChannelDiscoveryFailed { reason }) if reason == "timeout")
    );
    let hosted = convert_core_event(CoreEvent::ChannelHosted {
        destination_hash: node,
    });
    assert!(
        matches!(hosted, Some(NodeEvent::ChannelHosted { channel_hex }) if channel_hex == hex::encode(node))
    );
}

#[test]
fn pn_announce_converts_with_all_fields_and_hex_hash() {
    let destination_hash = [0x11u8; ADDRESS_LEN];
    let core = CoreEvent::PropagationNodeAnnounced {
        destination_hash,
        enabled: true,
        stamp_cost: 12,
        name: "min-relay-1".to_string(),
    };
    let ev = convert_core_event(core).expect("PropagationNodeAnnounced has an FFI mirror");
    match ev {
        NodeEvent::PropagationNodeAnnounced {
            destination_hash_hex,
            enabled,
            stamp_cost,
            name,
        } => {
            assert_eq!(destination_hash_hex, hex::encode(destination_hash));
            assert!(enabled);
            assert_eq!(stamp_cost, 12);
            assert_eq!(name, "min-relay-1");
        }
        other => panic!("expected PropagationNodeAnnounced, got {other:?}"),
    }
}

/// Counterfactual on the variant count: an ordinary `AnnounceReceived` (without
/// a PN card, whose parsing lives in `min-node`, not here) must keep
/// converting into ITS OWN variant, not into
/// `PropagationNodeAnnounced` — the conversion is 1:1, and the new branch takes
/// nothing away from its neighbour.
#[test]
fn announce_received_still_converts_to_its_own_variant() {
    let destination_hash = [0x22u8; ADDRESS_LEN];
    let core = CoreEvent::AnnounceReceived {
        destination_hash,
        identity_hash: None,
        app_data: Vec::new(),
        hops: 0,
        from: TransportAddr::Ble([0x33; ADDRESS_LEN]),
    };
    let ev = convert_core_event(core).expect("AnnounceReceived has an FFI mirror");
    assert!(
        matches!(ev, NodeEvent::AnnounceReceived { .. }),
        "expected AnnounceReceived, got {ev:?}"
    );
}

/// The hint in a node's profile reaches Kotlin as the key
/// hex plus a `host:port` it can put straight into the saved link.
#[test]
fn endpoint_hint_reaches_the_announce_event() {
    let hint = min_node::profile::EndpointHint {
        node_key: [0xab; 32],
        addr: "[2001:db8::1]:4242".parse().unwrap(),
    };
    let core = CoreEvent::AnnounceReceived {
        destination_hash: [0x22u8; ADDRESS_LEN],
        identity_hash: None,
        app_data: min_node::profile::encode_with_endpoint("node", "", None, Some(&hint)),
        hops: 0,
        from: TransportAddr::Tcp("192.0.2.1:4242".parse().unwrap()),
    };
    match convert_core_event(core) {
        Some(NodeEvent::AnnounceReceived { endpoint, .. }) => assert_eq!(
            endpoint,
            Some(EndpointHint {
                node_key_hex: "ab".repeat(32),
                addr: "[2001:db8::1]:4242".to_string(),
            })
        ),
        other => panic!("expected AnnounceReceived, got {other:?}"),
    }
}

/// TASK-406: the announce event names how its copy came — the hop count as
/// it arrived, the neighbour in the `PeerConnected` format, and the kind of
/// that neighbour's link — and the link's `PeerDisconnected` names the same
/// neighbour. AutoInterface reports a departed peer with scope 0
/// (`min_transport::transport`, the peer is gone from `live_peers`), so the
/// two Wi-Fi strings differ in the scope alone; Android matches without it.
#[test]
fn announce_event_carries_hops_and_the_link_it_came_over() {
    let ble = [0x44u8; ADDRESS_LEN];
    let wifi: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
    let tcp: std::net::SocketAddr = "192.0.2.1:4242".parse().unwrap();
    let ble_url = format!("ble://{}", hex::encode(ble));
    let arms = [
        (
            0,
            TransportAddr::Ble(ble),
            TransportAddr::Ble(ble),
            PeerLink::Ble,
            ble_url.clone(),
            ble_url,
        ),
        (
            0,
            TransportAddr::Udp {
                addr: wifi,
                scope_id: 3,
            },
            TransportAddr::Udp {
                addr: wifi,
                scope_id: 0,
            },
            PeerLink::Wifi,
            "udp://[fe80::1%3]".to_string(),
            "udp://[fe80::1%0]".to_string(),
        ),
        (
            2,
            TransportAddr::Tcp(tcp),
            TransportAddr::Tcp(tcp),
            PeerLink::Tcp,
            "tcp://192.0.2.1:4242".to_string(),
            "tcp://192.0.2.1:4242".to_string(),
        ),
    ];
    for (hops, from, gone, want_link, want_from, want_gone) in arms {
        let core = CoreEvent::AnnounceReceived {
            destination_hash: [0x22u8; ADDRESS_LEN],
            identity_hash: None,
            app_data: Vec::new(),
            hops,
            from,
        };
        match convert_core_event(core) {
            Some(NodeEvent::AnnounceReceived {
                hops: got_hops,
                heard_from,
                link,
                ..
            }) => {
                assert_eq!(got_hops, hops);
                assert_eq!(link, want_link);
                assert_eq!(heard_from, want_from);
            }
            other => panic!("expected AnnounceReceived, got {other:?}"),
        }
        match convert_core_event(CoreEvent::PeerDisconnected { addr: gone }) {
            Some(NodeEvent::PeerDisconnected { addr }) => assert_eq!(addr, want_gone),
            other => panic!("expected PeerDisconnected, got {other:?}"),
        }
    }
}

/// TASK-556: the desync prompt names the contact, so the event carries the
/// peer's address alongside the credential key the reset needs.
#[test]
fn desync_event_carries_the_peer_address() {
    let peer_hash = [0x33u8; ADDRESS_LEN];
    let ev = convert_core_event(CoreEvent::SessionDesyncDetected {
        peer_hash,
        peer_credential_pk: vec![0x44, 0x55],
        own_epoch: 3,
        peer_epoch: 5,
    });
    match ev {
        Some(NodeEvent::SessionDesyncDetected {
            peer_hash_hex,
            peer_credential_pk_hex,
            own_epoch,
            peer_epoch,
        }) => {
            assert_eq!(peer_hash_hex, hex::encode(peer_hash));
            assert_eq!(peer_credential_pk_hex, "4455");
            assert_eq!((own_epoch, peer_epoch), (3, 5));
        }
        other => panic!("expected SessionDesyncDetected, got {other:?}"),
    }
}

/// TASK-854: a contact's mark taken off on a live connection reaches the
/// app, with the contact and the connection, in the same address format as
/// the `ContactNearby` that put it on.
#[test]
fn a_contact_not_nearby_reaches_the_app_like_its_mark() {
    let peer = [0x44u8; ADDRESS_LEN];
    let addr = TransportAddr::Ble([0x55; ADDRESS_LEN]);
    let on = convert_core_event(CoreEvent::ContactNearby { peer, addr });
    let Some(NodeEvent::ContactNearby { addr: marked, .. }) = on else {
        panic!("control: ContactNearby converts, got {on:?}");
    };
    let off = convert_core_event(CoreEvent::ContactNotNearby { peer, addr });
    match off {
        Some(NodeEvent::More {
            event:
                NodeEventMore::ContactNotNearby {
                    peer_hash_hex,
                    addr,
                },
        }) => {
            assert_eq!(peer_hash_hex, hex::encode(peer));
            assert_eq!(addr, marked, "the same connection as the mark");
        }
        other => panic!("expected More(ContactNotNearby), got {other:?}"),
    }
}

/// TASK-871: how far a contact's clock is off reaches the app, sign kept.
#[test]
fn a_contacts_clock_reaches_the_app() {
    let peer = [0x44u8; ADDRESS_LEN];
    match convert_core_event(CoreEvent::ContactClock {
        peer,
        off_secs: -18_000,
    }) {
        Some(NodeEvent::More {
            event:
                NodeEventMore::ContactClock {
                    peer_hash_hex,
                    off_secs,
                },
        }) => assert_eq!((peer_hash_hex, off_secs), (hex::encode(peer), -18_000)),
        other => panic!("expected More(ContactClock), got {other:?}"),
    }
}
