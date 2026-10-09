// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-ABSENT`, layer 2: what the node remembers about a neighbouring
//! propagation node and when it stops going to it.
//!
//! Layer 1 (`propagation.peers`) gives only the RAW list of the operator. Between it
//! and the sync stand two decisions that config parsing cannot make, because it
//! does not know its own address: the node's own address in the list of peers, and one and
//! the same address entered twice.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::PropagationConfig;
use min_node::prop_peer::PeerTable;

/// The destination of a propagation node from its identity — the same pair `("lxmf",
/// ["propagation"])` with which the node creates its own `my_propagation_dest`,
/// and by which the reference restores a peer's address from the presented identity
/// (`LXMRouter.py:2099`).
fn propagation_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["propagation"])
        .expect("propagation-destination строится")
        .hash
}

/// `hex` is an ordinary dependency of `min-node`, not a dev-dependency, so for an
/// integration test it is unavailable; we encode in place, as
/// `prop_node_dest_typo_is_loud` already does.
fn hex_of(h: &[u8; ADDRESS_LEN]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn cfg_with_peers(entries: &[[u8; ADDRESS_LEN]]) -> PropagationConfig {
    PropagationConfig {
        peers: entries.iter().map(hex_of).collect(),
        ..PropagationConfig::default()
    }
}

/// Red arm of layer 2. The operator entered three lines in `peers`: a foreign node,
/// ITS SAME ONE a second time, and the address of the node itself. Neither is a
/// hypothesis about an inattentive operator: the node's own address gets into the list when
/// one `config.toml` is rolled out to the whole fleet, and the duplicate when two
/// lists are merged.
#[test]
fn own_node_and_duplicates_do_not_enter_peer_table() {
    let own = PrivateIdentity::generate();
    let other = PrivateIdentity::generate();
    let own_dest = propagation_dest(&own);
    let other_dest = propagation_dest(&other);
    assert_ne!(own_dest, other_dest, "сцена: две разные ноды");

    let cfg = cfg_with_peers(&[other_dest, other_dest, own_dest]);
    assert_eq!(
        cfg.peers.len(),
        3,
        "сцена: разбор конфига отдаёт список как есть, все три строки"
    );

    let table = PeerTable::from_config(&cfg.peer_hashes(), Some(&own_dest));

    assert!(
        !table.contains(&own_dest),
        "собственный адрес узла остался в списке пиров: узел синкался бы сам с собой"
    );
    assert_eq!(
        table.len(),
        1,
        "дубликат остался отдельным пиром: один сосед получил бы две очереди"
    );
    assert!(
        table.contains(&other_dest),
        "чужая нода соседом быть обязана"
    );
}

/// The full reachability life cycle on addresses computed from real
/// identities, not on synthetic bytes: a peer does not answer three times, then
/// answers. Execution evidence — the failure counter that really grew to 3,
/// and the moved deadline of the next attempt; 'did not crash' is not a verdict here.
#[test]
fn peer_reachability_lifecycle_is_recorded() {
    let own = PrivateIdentity::generate();
    let other = PrivateIdentity::generate();
    let own_dest = propagation_dest(&own);
    let other_dest = propagation_dest(&other);

    let cfg = cfg_with_peers(&[other_dest]);
    let mut table = PeerTable::from_config(&cfg.peer_hashes(), Some(&own_dest));

    let peer = table.get_mut(&other_dest).expect("сосед заведён");
    assert!(peer.is_due(0), "к новому соседу идём сразу");

    let mut deadlines = Vec::new();
    for attempt in 1..=3u64 {
        let now = attempt * 1_000;
        peer.record_unreachable(now);
        deadlines.push(peer.next_attempt_ms() - now);
    }
    assert_eq!(
        peer.consecutive_failures(),
        3,
        "три отказа реально прошли через счётчик"
    );
    assert!(
        deadlines[0] < deadlines[1] && deadlines[1] < deadlines[2],
        "срок следующей попытки обязан отодвигаться: {deadlines:?}"
    );
    assert!(!peer.is_alive());
    assert_eq!(
        peer.unreachable_for_ms(3_000),
        None,
        "сосед не отвечал ни разу — срок молчания неизвестен, а не нулевой"
    );

    peer.record_reachable(4_000);
    assert!(peer.is_alive());
    assert_eq!(peer.consecutive_failures(), 0, "ответ снял backoff целиком");
    assert!(peer.is_due(4_000));

    // The peer stays in the table under any silence: a config edit removes it.
    peer.record_unreachable(5_000);
    let silent_for = 14 * 24 * 60 * 60 * 1_000u64;
    let peer = table.get_mut(&other_dest).expect("сосед на месте");
    assert_eq!(
        peer.unreachable_for_ms(silent_for),
        Some(silent_for - 4_000)
    );
    assert_eq!(table.len(), 1, "долгое молчание не выбрасывает пира");
}
