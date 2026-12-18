// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-INSTRUMENT`, step 1: the guard on the PN card.
//!
//! Decision F8(a) (decided 2026-09-19): the card of the propagation node for clients
//! stays, and nothing new appears on the air about peering — neither a flag
//! "ready to peer", nor a peer count, nor their addresses. The 2026-09-03 decision
//! closed auto-peering exactly because such a signal lists the network's nodes to
//! anyone who listens to announces.
//!
//! Until this test, the requirement lived only in the text. It is held at the one
//! assembly point of the card: [`propagation_app_data`] is called both by the
//! periodic announce (`ticks.rs`) and by the reply to a path request (`recv.rs`).
//! A card assembled around this function bypasses the guard — that is its boundary.

use super::*;

/// Two addresses of peer nodes in the `propagation.peers` format (hex
/// destination-hash). The values are arbitrary: the guard checks that the card does not
/// depend on them at all.
fn peer_hex(fill: u8) -> String {
    hex::encode([fill; ADDRESS_LEN])
}

#[tokio::test(start_paused = true)]
async fn pn_card_does_not_depend_on_the_peer_list() {
    // The clock is paused: the card's timebase is the node's clock seconds, and without
    // a pause, two calls on a second boundary would diverge for a reason not related
    // to peering.
    let clock = Clock::virtual_paused(1_750_000_000_000);
    let base = crate::config::PropagationConfig {
        enabled: true,
        stamp_cost: 8,
        ..Default::default()
    };
    assert!(
        base.peers.is_empty(),
        "guard baseline — a node without peers"
    );

    // TASK-824: the card carries the node's access mark, keyed by its identity.
    let me = PrivateIdentity::from_private_bytes(&[5; 64]);
    let card_alone = propagation_app_data(&base, "pn-a", clock, &me);

    // Execution proof: the card was assembled and carries what it should. An empty or
    // unparseable buffer would match itself under any peers.
    let decoded = crate::pn_announce::decode(&card_alone).expect("PN card parses");
    assert!(decoded.enabled);
    assert_eq!(decoded.stamp_cost, 8);
    assert_eq!(decoded.name, "pn-a");
    assert_eq!(
        decoded.max_file_bytes,
        crate::config::DEFAULT_MAX_FILE_BYTES,
        "TASK-336: the card announces the per-file limit"
    );

    // Live control: the instrument tells the cards apart. The stamp cost in the card travels,
    // so its change must change the bytes; without this arm, the equality below
    // would be compatible with "the function ignores the config entirely".
    let pricier = crate::config::PropagationConfig {
        stamp_cost: 9,
        ..base.clone()
    };
    assert_ne!(
        propagation_app_data(&pricier, "pn-a", clock, &me),
        card_alone,
        "the guard is blind: the card did not change even from the stamp price"
    );

    let peer_sets = [vec![peer_hex(0x11)], vec![peer_hex(0x11), peer_hex(0x22)]];
    for peers in &peer_sets {
        let with_peers = crate::config::PropagationConfig {
            peers: peers.clone(),
            ..base.clone()
        };
        assert_eq!(
            propagation_app_data(&with_peers, "pn-a", clock, &me),
            card_alone,
            "F8(a): the peer list ({} items) leaked into the PN card — peering became visible on \
                air",
            peers.len()
        );
    }
}
