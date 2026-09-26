// SPDX-License-Identifier: Apache-2.0
//! `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: LWW-таблицы группы не растут
//! без границы.
//!
//! Уточнение посылки. «Принимают `target_dest` без проверки членства» — это
//! **намеренная конструкция**, а не дефект: комментарий у самого места
//! (`group_session.rs`, `apply_member_block`) говорит «блокируемый обычно
//! не-член группы — kp_req-спамер», и `is_blocked_anywhere` существует ровно
//! ради него. Проверка членства target'а сломала бы то, ради чего блок
//! написан.
//!
//! Что действительно измеряется здесь — названное записью **последствие**:
//! рост sealed-blob'а группы неограничен, а перезапись на каждой вставке
//! O(n). Драйвер — авторизованный актор (Owner/Admin: `can(Member, Kick, …)`
//! = false), то есть цена ложится не на него одного: `min:member_block`
//! подписан и применяется КАЖДЫМ членом, у каждого на устройстве.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

const T0: i64 = 1_000;
/// Сколько посторонних адресов блокирует владелец.
const BLOCKS: usize = 2_000;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn victim(i: usize) -> [u8; ADDRESS_LEN] {
    let mut d = [0x5A; ADDRESS_LEN];
    d[0..8].copy_from_slice(&(i as u64).to_le_bytes());
    d
}

#[test]
fn blocking_strangers_does_not_grow_the_group_blob_without_bound() {
    let owner = PrivateIdentity::generate();
    let owner_dest = lxmf_dest(&owner);
    let owner_identity = owner.public().hash();

    let mut store = min_store::Store::open_in_memory().expect("store");
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&owner, &[], &mut store, T0)
        .expect("create_group");

    let blob_before = store
        .mls_group_load(&gid)
        .expect("load")
        .expect("row")
        .blob
        .len();

    let mut applied = 0usize;
    for i in 0..BLOCKS {
        // ts растёт — каждая запись доминирует над своей предшественницей.
        let ts = 100.0 + i as f64;
        if reg
            .apply_member_block(
                &gid,
                &owner_dest,
                &owner_identity,
                &victim(i),
                /* blocked = */ true,
                ts,
                &mut store,
            )
            .is_ok()
        {
            applied += 1;
        }
    }
    assert_eq!(
        applied, BLOCKS,
        "справка об исполнении: все {BLOCKS} блокировок дошли до тракта",
    );

    let blocked_len = reg.lww_table_size(&gid).expect("группа на месте");
    let blob_after = store
        .mls_group_load(&gid)
        .expect("load")
        .expect("row")
        .blob
        .len();

    // Числа замера (2000 записей ⇒ blob 6381 → 72381 Б до правки; 256 ⇒
    // 6356 → 14804 Б после) названы в сообщении assert'а ниже — печатать их
    // отдельно нельзя, `print_stdout` в этом дереве ошибка гейта.
    assert!(
        blocked_len <= min_node::group_session::MAX_LWW_TABLE_ENTRIES,
        "таблица blocked выросла до {blocked_len} записей при потолке {} \
         (blob {blob_before} → {blob_after} байт)",
        min_node::group_session::MAX_LWW_TABLE_ENTRIES,
    );

    // Свежая блокировка обязана быть В таблице: потолок вытесняет старое, а
    // не отказывает новому — иначе спамер, пришедший последним, оставался бы
    // необслуженным.
    assert!(
        reg.is_blocked(&gid, &victim(BLOCKS - 1)),
        "последняя блокировка не применилась",
    );
}
