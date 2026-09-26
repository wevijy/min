// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-ABSENT`, слой 2: что узел помнит про соседнюю
//! propagation-ноду и когда перестаёт к ней ходить.
//!
//! Слой 1 (`propagation.peers`) даёт только СЫРОЙ список оператора. Между ним
//! и синком стоят два решения, которых разбор конфига принять не может, потому
//! что своего адреса не знает: собственный адрес узла в списке пиров и один и
//! тот же адрес, вписанный дважды.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::PropagationConfig;
use min_node::prop_peer::PeerTable;

/// Destination propagation-ноды по её identity — та же пара `("lxmf",
/// ["propagation"])`, которой узел заводит собственный `my_propagation_dest`,
/// и по которой эталон восстанавливает адрес пира из предъявленной личности
/// (`LXMRouter.py:2099`).
fn propagation_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["propagation"])
        .expect("propagation-destination строится")
        .hash
}

/// `hex` — обычная зависимость `min-node`, а не dev-зависимость, поэтому
/// интеграционному тесту она недоступна; кодируем на месте, как это уже
/// делает `prop_node_dest_typo_is_loud`.
fn hex_of(h: &[u8; ADDRESS_LEN]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn cfg_with_peers(entries: &[[u8; ADDRESS_LEN]]) -> PropagationConfig {
    PropagationConfig {
        peers: entries.iter().map(hex_of).collect(),
        ..PropagationConfig::default()
    }
}

/// Красная рука слоя 2. Оператор вписал в `peers` три строки: чужую ноду,
/// ЕЁ ЖЕ второй раз и адрес собственного узла. Ни одно из двух — не гипотеза
/// о невнимательном операторе: свой адрес попадает в список при раскатке
/// одного `config.toml` на весь парк нод, а дубликат — при слиянии двух
/// списков.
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

/// Полный жизненный цикл достижимости на адресах, посчитанных из настоящих
/// identity, а не на синтетических байтах: пир не отвечает трижды, потом
/// отвечает. Справка об исполнении — счётчик отказов, реально доросший до 3,
/// и сдвинувшийся срок следующей попытки; «не упало» здесь не вердикт.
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

    // Пир остаётся в таблице при любом молчании: удаляет его правка конфига.
    peer.record_unreachable(5_000);
    let silent_for = 14 * 24 * 60 * 60 * 1_000u64;
    let peer = table.get_mut(&other_dest).expect("сосед на месте");
    assert_eq!(
        peer.unreachable_for_ms(silent_for),
        Some(silent_for - 4_000)
    );
    assert_eq!(table.len(), 1, "долгое молчание не выбрасывает пира");
}
