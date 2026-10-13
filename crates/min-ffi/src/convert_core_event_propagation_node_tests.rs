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
