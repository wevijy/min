// SPDX-License-Identifier: Apache-2.0
//! Единица 16: геометрия одного пакета для микро-аватара.
//!
//! Потолок `min_lxmf::MAX_AVATAR_BYTES` выбран не на глаз, а из бюджета
//! SINGLE-пакета: аватар обязан уехать ОДНИМ opportunistic-пакетом, потому
//! что Resource-путь (многопакетная передача) в v1 ещё не построен. Этот
//! тест — сторож числа: подвинется MTU, шапка LXMF или потолок — тест
//! покраснеет, а не разъедется молча.

use min_identity::PrivateIdentity;
use min_lxmf::MAX_AVATAR_BYTES;
use min_packet::mtu::ENCRYPTED_MDU;

const DEST: [u8; min_identity::ADDRESS_LEN] = [3u8; min_identity::ADDRESS_LEN];

#[test]
fn avatar_at_the_cap_fits_a_single_packet() {
    let alice = PrivateIdentity::generate();
    let avatar = vec![0xABu8; MAX_AVATAR_BYTES];
    let wire = min_lxmf::build_avatar(&alice, DEST, 1.0, &avatar);
    assert!(
        wire.len() <= ENCRYPTED_MDU,
        "аватар на потолке даёт {} Б открытого текста при бюджете {} Б — \
         значит либо потолок велик, либо MTU/шапка изменились",
        wire.len(),
        ENCRYPTED_MDU
    );
}

/// Прибор проверен на различение: аватар вдвое больше потолка бюджет ПРОБИВАЕТ.
/// Без этой руки первый assert доказывал бы лишь то, что число маленькое.
#[test]
fn twice_the_cap_would_not_fit() {
    let alice = PrivateIdentity::generate();
    let too_big = vec![0xABu8; MAX_AVATAR_BYTES * 2];
    // Билдер такой аватар на провод не выпишет (кап на кодировании), поэтому
    // меряем «сколько бы вышло»: тот же пакет + недостающие байты.
    let wire = min_lxmf::build_avatar(&alice, DEST, 1.0, &too_big);
    let hypothetical = wire.len() + too_big.len();
    assert!(
        hypothetical > ENCRYPTED_MDU,
        "рука-различитель обязана НЕ влезать: {} Б против бюджета {} Б",
        hypothetical,
        ENCRYPTED_MDU
    );
}
