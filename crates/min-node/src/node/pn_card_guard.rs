// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-INSTRUMENT`, шаг 1: страж PN-визитки.
//!
//! Решение F8(а) (decided 2026-09-19): визитка propagation-ноды для клиентов
//! остаётся, а про пиринг в эфире не появляется ничего нового — ни флага
//! «готова пириться», ни числа пиров, ни их адресов. Решение 2026-09-03
//! закрыло автопиринг ровно потому, что такой сигнал перечисляет сеть нод
//! любому, кто слушает announce'ы.
//!
//! До этого теста требование жило только текстом. Он держит его на
//! единственной точке сборки визитки: [`propagation_app_data`] зовут и
//! периодический announce (`ticks.rs`), и ответ на path-request (`recv.rs`).
//! Визитка, собранная мимо этой функции, страж обойдёт — это его граница.

use super::*;

/// Два адреса «соседних нод» в формате `propagation.peers` (hex
/// destination-hash). Значения произвольны: страж проверяет, что визитка от
/// них не зависит вовсе.
fn peer_hex(fill: u8) -> String {
    hex::encode([fill; ADDRESS_LEN])
}

#[tokio::test(start_paused = true)]
async fn pn_card_does_not_depend_on_the_peer_list() {
    // Часы на паузе: timebase визитки — секунды часов узла, и без паузы два
    // вызова на границе секунды разошлись бы по причине, к пирингу не
    // относящейся.
    let clock = Clock::virtual_paused(1_750_000_000_000);
    let base = crate::config::PropagationConfig {
        enabled: true,
        stamp_cost: 8,
        ..Default::default()
    };
    assert!(base.peers.is_empty(), "база стража — нода без пиров");

    let card_alone = propagation_app_data(&base, "pn-a", clock);

    // Справка об исполнении: визитка собралась и несёт то, что должна. Пустой
    // или неразборчивый буфер совпал бы сам с собой при любых пирах.
    let decoded = crate::pn_announce::decode(&card_alone).expect("PN-визитка разбирается");
    assert!(decoded.enabled);
    assert_eq!(decoded.stamp_cost, 8);
    assert_eq!(decoded.name, "pn-a");

    // Живой контроль: прибор различает визитки. Цена штампа в визитке едет,
    // значит её смена обязана менять байты; без этой руки равенство ниже
    // было бы совместимо с «функция игнорирует конфиг целиком».
    let pricier = crate::config::PropagationConfig {
        stamp_cost: 9,
        ..base.clone()
    };
    assert_ne!(
        propagation_app_data(&pricier, "pn-a", clock),
        card_alone,
        "страж слеп: визитка не изменилась даже от цены штампа"
    );

    let peer_sets = [vec![peer_hex(0x11)], vec![peer_hex(0x11), peer_hex(0x22)]];
    for peers in &peer_sets {
        let with_peers = crate::config::PropagationConfig {
            peers: peers.clone(),
            ..base.clone()
        };
        assert_eq!(
            propagation_app_data(&with_peers, "pn-a", clock),
            card_alone,
            "F8(а): список пиров ({} шт.) просочился в PN-визитку — пиринг стал \
             виден в эфире",
            peers.len()
        );
    }
}
