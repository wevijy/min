// SPDX-License-Identifier: Apache-2.0
//! `PREKEY-ROTATION` S1: приёмка ротации офлайн-пре-ключей.
//!
//! The criterion follows the 2026-08-06 decisions listed in the module doc of
//! `min_ratchet::prekey_rotation`. Прежний критерий («рука `without_meeting_over_air`
//! 0.000 → 1.000») относился к варианту «отдавать SPK ноде», отменённому
//! решением 3, и гейтом быть не может. Действующий критерий мерит ровно то,
//! что делается:
//!
//! - выпуск нового ключа **по расписанию**;
//! - приём старого **в течение grace**;
//! - **неоткрываемость** конверта, запечатанного к эпохе, вышедшей за grace.
//!
//! Каждая рука предъявляет **справку об исполнении**: что переход состоялся
//! (`rotated_to == Some(N)`, `pruned == [N]`), а не что тест «не упал».
//! Рядом с каждым отрицательным исходом стоит живой контроль — свежий ключ,
//! который на той же сцене обязан открываться.

use min_identity::PrivateIdentity;
use min_ratchet::offline_envelope::{open_offline_envelope, seal_offline_envelope};
use min_ratchet::pqxdh::{derive_static_mlkem_from_seed, OfflineDecapKey, MLKEM1024_EK_LEN};
use min_ratchet::prekey_rotation::{
    LegacyEpochZero, OfflinePrekeyStore, PrekeyPublic, PrekeyStoreError, PREKEY_EPOCH_FIRST,
    PREKEY_EPOCH_LEGACY, PREKEY_GRACE_SECS, PREKEY_OPK_COUNT, PREKEY_ROTATION_PERIOD_SECS,
    PREKEY_SLOT_SEED_LEN, PREKEY_STORE_FORMAT_VER,
};

/// Опорный момент сцены. Абсолютное значение роли не играет — все проверки
/// относительные; фиксируется, чтобы сцена не зависела от часов машины.
const T0: u64 = 1_700_000_000;

const DEST: [u8; min_identity::ADDRESS_LEN] = [0xAB; min_identity::ADDRESS_LEN];

/// Личность и её ключ эпохи 0 (тот, что выводится из identity-seed'а).
fn legacy() -> (
    PrivateIdentity,
    OfflineDecapKey,
    [u8; MLKEM1024_EK_LEN],
    [u8; 32],
) {
    let id = PrivateIdentity::from_seeds([0x11u8; 32], [0x22u8; 32]);
    let (dk, ek) = derive_static_mlkem_from_seed(&id.mlkem_derivation_seed());
    let x_pub = id.public().encryption_pub_bytes();
    (id, dk, ek, x_pub)
}

fn seal_to(slot: &PrekeyPublic, body: &[u8]) -> Vec<u8> {
    seal_offline_envelope(&DEST, &slot.x25519_pub, &slot.mlkem_ek, body).expect("seal к слоту")
}

/// ГЛАВНАЯ РУКА. Один конверт проходит все три состояния эпохи, и каждый
/// переход между ними **исполняется**, а не предполагается.
#[test]
fn rotation_transition_by_deadline_grace_then_refusal() {
    let (id, legacy_dk, _legacy_ek, _legacy_x) = legacy();
    let leg = || LegacyEpochZero {
        me: &id,
        mlkem_dk: &legacy_dk,
    };

    let mut store = OfflinePrekeyStore::new(T0);
    let epoch1 = store.current();
    assert_eq!(epoch1.epoch, PREKEY_EPOCH_FIRST);
    assert_eq!(
        epoch1.valid_until,
        T0 + PREKEY_ROTATION_PERIOD_SECS,
        "срок текущей эпохи обязан быть ровно T от выпуска"
    );

    let env1 = seal_to(&epoch1, b"epoch-1 letter");

    // ── Состояние 1: ключ свежий ⇒ принимается (контроль, он же база) ──
    let opened = store
        .open_offline_envelope(leg(), &env1)
        .expect("свежий ключ обязан открывать");
    assert_eq!(opened.epoch, PREKEY_EPOCH_FIRST);
    assert_eq!(opened.dest_hash, DEST);
    assert_eq!(opened.body, b"epoch-1 letter");
    assert_eq!(
        opened.accept_until,
        T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS,
        "a pair transferred under this slot expires with it (§3.2 step 5)"
    );
    assert_eq!(
        opened.x25519_pub, epoch1.x25519_pub,
        "TASK-236: the SPK the sender records the transfer on"
    );

    // ── Срок ещё не вышел ⇒ ротации НЕТ. Отрицательная половина расписания:
    //    без неё «ротируется по сроку» неотличимо от «ротируется всегда». ──
    let early = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS - 1);
    assert!(
        !early.rotated(),
        "ротация до срока: rotated_to={:?}",
        early.rotated_to
    );
    assert_eq!(store.live_epochs(), vec![1]);

    // ── Переход A: срок вышел ⇒ выпущена эпоха 2. Справка об исполнении. ──
    let rotated = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS);
    assert_eq!(
        rotated.rotated_to,
        Some(2),
        "переход ротации НЕ исполнен на границе срока"
    );
    assert!(rotated.pruned.is_empty(), "рано полоть: grace не истёк");
    assert_eq!(store.live_epochs(), vec![1, 2]);

    let epoch2 = store.current();
    assert_eq!(epoch2.epoch, 2);
    // Ротируются ОБЕ половины гибрида. Совпади хоть одна — прямая секретность
    // повисла бы на единственном примитиве.
    assert_ne!(
        epoch2.mlkem_ek, epoch1.mlkem_ek,
        "ML-KEM-половина не сменилась"
    );
    assert_ne!(
        epoch2.x25519_pub, epoch1.x25519_pub,
        "X25519-половина не сменилась"
    );

    let env2 = seal_to(&epoch2, b"epoch-2 letter");

    // ── Состояние 2: старый ключ в grace-окне ⇒ ещё принимается ──
    let in_grace = store
        .open_offline_envelope(leg(), &env1)
        .expect("эпоха 1 обязана открывать в пределах grace");
    assert_eq!(
        in_grace.epoch, PREKEY_EPOCH_FIRST,
        "открылось не той эпохой ⇒ сцена не та"
    );
    // Контроль на той же сцене: свежий принимается всегда.
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env2)
            .expect("свежий ключ")
            .epoch,
        2
    );
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env2)
            .expect("свежий ключ")
            .x25519_pub,
        epoch2.x25519_pub,
        "each slot names its own SPK"
    );

    // ── Внутри grace, на шаг до конца: полоть всё ещё нечего ──
    let still = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS - 1);
    assert!(
        still.pruned.is_empty(),
        "эпоха 1 прополота ДО конца grace: {:?}",
        still.pruned
    );
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env1)
            .expect("grace ещё не истёк")
            .epoch,
        PREKEY_EPOCH_FIRST
    );

    // ── Переход B: grace истёк ⇒ seed эпохи 1 стёрт. Справка об исполнении. ──
    let pruned = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS);
    assert_eq!(
        pruned.pruned,
        vec![PREKEY_EPOCH_FIRST],
        "прополка НЕ исполнена на границе grace"
    );
    assert!(
        !store.live_epochs().contains(&PREKEY_EPOCH_FIRST),
        "эпоха 1 осталась живой: {:?}",
        store.live_epochs()
    );

    // ── Состояние 3: тот же самый конверт больше не открывается. Это и есть
    //    прямая секретность — не «ключ поменялся», а «прежнее не читается». ──
    let err = store
        .open_offline_envelope(leg(), &env1)
        .expect_err("конверт эпохи, вышедшей за grace, обязан НЕ открываться");
    let msg = err.to_string();
    // Ноль открытий предъявляет счётчик рассмотренного: сколько эпох перебрано.
    // Без него «не открылось» неотличимо от «нечем было пробовать».
    assert!(
        msg.contains("перебрано 2"),
        "в отказе нет счётчика рассмотренного: {msg}"
    );

    // ── ЖИВОЙ КОНТРОЛЬ отрицательного исхода: на той же сцене, тем же вызовом,
    //    конверты живых эпох открываются. Значит прибор не сломан. ──
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env2)
            .expect("эпоха 2 жива")
            .epoch,
        2
    );
    let fresh = store.current();
    let env_fresh = seal_to(&fresh, b"fresh");
    assert_eq!(
        store
            .open_offline_envelope(leg(), &env_fresh)
            .expect("свежий ключ принимается всегда")
            .epoch,
        fresh.epoch
    );
}

/// Посылка всей задачи: слоты **не выводятся** из identity-seed'а, поэтому
/// утечка мнемоники их не раскрывает.
#[test]
fn own_prekey_slots_are_not_derivable_from_identity_seed() {
    let (_id, _dk, legacy_ek, legacy_x) = legacy();

    let store = OfflinePrekeyStore::new(T0);
    let slot = store.current();
    assert_ne!(
        slot.mlkem_ek, legacy_ek,
        "слот совпал с identity-производным"
    );
    assert_ne!(slot.x25519_pub, legacy_x, "X25519 слота — ключ личности");

    // Личность, ВОССТАНОВЛЕННАЯ из тех же двух seed'ов (ровно то, что даёт
    // recovery-мнемоника), и её ключ эпохи 0.
    let restored = PrivateIdentity::from_seeds([0x11u8; 32], [0x22u8; 32]);
    let (restored_dk, restored_ek) =
        derive_static_mlkem_from_seed(&restored.mlkem_derivation_seed());
    assert_eq!(
        restored_ek, legacy_ek,
        "восстановление не воспроизвело ключ эпохи 0 ⇒ сцена не та"
    );

    let env_slot = seal_to(&slot, b"after-rotation");
    assert!(
        open_offline_envelope(&restored, &restored_dk, &env_slot).is_err(),
        "мнемоника открыла конверт, запечатанный к слоту ⇒ FS отсутствует"
    );

    // КОНТРОЛЬ: тот же восстановленный ключ на той же сцене открывает конверт
    // эпохи 0. Отрицание выше — про слот, а не про сломанный прибор.
    let env_legacy = seal_offline_envelope(&DEST, &legacy_x, &legacy_ek, b"before-rotation")
        .expect("seal эпохи 0");
    let (dh, body) = open_offline_envelope(&restored, &restored_dk, &env_legacy)
        .expect("контроль: эпоха 0 обязана открываться восстановленной личностью");
    assert_eq!(dh, DEST);
    assert_eq!(body, b"before-rotation");
}

/// Эпоха 0 остаётся **decrypt-only**: не объявляется, но открывает почту,
/// повисшую на ноде до перехода. Это условие бесплатного cutover'а.
#[test]
fn epoch_zero_stays_decrypt_only_through_the_store() {
    let (id, legacy_dk, legacy_ek, legacy_x) = legacy();
    let mut store = OfflinePrekeyStore::new(T0);

    let env_legacy = seal_offline_envelope(&DEST, &legacy_x, &legacy_ek, b"parked-on-node")
        .expect("seal эпохи 0");

    let opened = store
        .open_offline_envelope(
            LegacyEpochZero {
                me: &id,
                mlkem_dk: &legacy_dk,
            },
            &env_legacy,
        )
        .expect("эпоха 0 обязана открывать");
    assert_eq!(
        opened.epoch, PREKEY_EPOCH_LEGACY,
        "открылось не фолбэком ⇒ читаем не тот путь"
    );
    assert_eq!(opened.body, b"parked-on-node");
    assert_eq!(opened.accept_until, 0, "epoch 0 bounds no pair");
    assert_eq!(opened.x25519_pub, legacy_x, "opened by the identity key");

    // Объявляется при этом НЕ она: текущая эпоха — своя, и после ротации тоже.
    assert_ne!(store.current().mlkem_ek, legacy_ek);
    store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS);
    assert_ne!(store.current().mlkem_ek, legacy_ek);

    // И фолбэк переживает ротацию: та же почта открывается и после неё.
    assert_eq!(
        store
            .open_offline_envelope(
                LegacyEpochZero {
                    me: &id,
                    mlkem_dk: &legacy_dk,
                },
                &env_legacy,
            )
            .expect("эпоха 0 жива после ротации")
            .epoch,
        PREKEY_EPOCH_LEGACY
    );
}

/// Хранилище переживает рестарт: слоты — Tier-1-байты, и после загрузки те же
/// конверты открываются теми же эпохами. Без этого ротация теряла бы почту на
/// каждом перезапуске.
#[test]
fn store_bytes_round_trip_preserves_live_epochs() {
    let (id, legacy_dk, _ek, _x) = legacy();
    let mut store = OfflinePrekeyStore::new(T0);
    let env1 = seal_to(&store.current(), b"before-restart");
    let rotated = store.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS);
    assert_eq!(rotated.rotated_to, Some(2), "сцена: ротация не исполнена");

    let bytes = store.to_bytes();
    // Формат: ver(1) ‖ opk_count(1) ‖ count(2) ‖ 2 × [epoch(4) ‖ issued_at(8) ‖ seed(32)]
    assert_eq!(bytes.len(), 4 + 2 * (4 + 8 + PREKEY_SLOT_SEED_LEN));
    assert_eq!(bytes[0], PREKEY_STORE_FORMAT_VER);
    // Решение 2: счётчик N лежит в формате, хотя сегодня он ноль.
    assert_eq!(bytes[1], PREKEY_OPK_COUNT);
    assert_eq!(store.opk_count(), 0);

    let back = OfflinePrekeyStore::from_bytes(&bytes).expect("round-trip");
    assert_eq!(back.live_epochs(), vec![1, 2]);
    assert_eq!(back.current().mlkem_ek, store.current().mlkem_ek);
    assert_eq!(back.current().x25519_pub, store.current().x25519_pub);
    assert_eq!(back.current().valid_until, store.current().valid_until);
    assert_eq!(
        back.open_offline_envelope(
            LegacyEpochZero {
                me: &id,
                mlkem_dk: &legacy_dk,
            },
            &env1,
        )
        .expect("конверт эпохи 1 открывается после загрузки")
        .epoch,
        PREKEY_EPOCH_FIRST
    );
}

/// Fail-closed на разборе: битые байты дают отказ, а не «сколько разобралось».
#[test]
fn store_bytes_are_fail_closed() {
    let store = OfflinePrekeyStore::new(T0);
    let good = store.to_bytes();
    // Контроль: неиспорченные байты разбираются — прибор жив.
    assert_eq!(
        OfflinePrekeyStore::from_bytes(&good)
            .expect("контроль")
            .live_epoch_count(),
        1
    );

    let mut bad_ver = good.clone();
    bad_ver[0] = PREKEY_STORE_FORMAT_VER.wrapping_add(1);
    assert!(matches!(
        OfflinePrekeyStore::from_bytes(&bad_ver),
        Err(PrekeyStoreError::UnsupportedVersion { .. })
    ));

    let truncated = &good[..good.len() - 1];
    assert!(matches!(
        OfflinePrekeyStore::from_bytes(truncated),
        Err(PrekeyStoreError::BadLength { .. })
    ));

    let mut zero_slots = good.clone();
    zero_slots[2] = 0;
    zero_slots[3] = 0;
    assert!(matches!(
        OfflinePrekeyStore::from_bytes(&zero_slots),
        Err(PrekeyStoreError::Empty)
    ));
}

/// Сроки — те, что решил decided 2026-08-06. Литерал-трипвайр: тест сверяет
/// значения с ЧИСЛАМИ, а не с самими константами, иначе он последует за любой
/// их правкой и от смены решения не покраснеет.
#[test]
fn rotation_period_and_grace_match_the_decision() {
    assert_eq!(PREKEY_ROTATION_PERIOD_SECS, 604_800, "T обязан быть 7 дней");
    assert_eq!(PREKEY_GRACE_SECS, 1_209_600, "G обязан быть 14 дней");
    assert_eq!(PREKEY_OPK_COUNT, 0, "N обязан быть 0 (решение 2)");
}

/// `plans/pq-pair-envelope.md` §3.0 «часы B ушли назад»: слот, выпущенный
/// дальше `PAIR_CLOCK_SKEW_SECS` впереди часов, перевыпускается сразу, а не
/// через `T`. Прежний слот открывает до своего `accept_until` — прямая
/// секретность откладывается на величину сдвига, это названо.
#[test]
fn a_slot_issued_ahead_of_the_clock_past_the_skew_is_reissued_at_once() {
    use min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS;
    let (id, legacy_dk, _ek, _x) = legacy();
    let ahead = T0 + 3 * 24 * 60 * 60;
    let mut store = OfflinePrekeyStore::new(ahead);
    let env1 = seal_to(&store.current(), b"sealed-to-the-future-slot");

    let rotated = store.rotate_if_due(T0);
    assert_eq!(rotated.rotated_to, Some(2), "reissued at once");
    assert!(rotated.pruned.is_empty());
    assert_eq!(
        store.current().valid_until,
        T0 + PREKEY_ROTATION_PERIOD_SECS,
        "the new slot is dated by the clock as it is"
    );
    assert_eq!(store.live_epochs(), vec![1, 2]);
    assert_eq!(
        store
            .open_offline_envelope(
                LegacyEpochZero {
                    me: &id,
                    mlkem_dk: &legacy_dk,
                },
                &env1,
            )
            .expect("the slot from the future still opens")
            .epoch,
        PREKEY_EPOCH_FIRST
    );
    assert!(
        !store.rotate_if_due(T0).rotated(),
        "idempotent: the new slot is not ahead"
    );

    let mut within = OfflinePrekeyStore::new(T0 + PAIR_CLOCK_SKEW_SECS);
    assert!(
        !within.rotate_if_due(T0).rotated(),
        "a slot within the skew is not reissued"
    );
    assert!(
        within.rotate_if_due(T0 - 1).rotated(),
        "one second past it is"
    );
}

/// §7.3 «мёртвый SPK», шаг 4г: эпоха, выпущенная в памяти, пока хранилище
/// было заперто, ложится на диск поверх тех слотов, что там уже были, а не
/// вместо них. Конверты к прежним слотам открываются; выпущенная в памяти
/// эпоха становится текущей под следующим номером.
#[test]
fn slots_issued_in_memory_are_laid_over_the_slots_on_disk() {
    let (id, legacy_dk, _ek, _x) = legacy();
    let mut disk = OfflinePrekeyStore::new(T0);
    disk.rotate_if_due(T0 + PREKEY_ROTATION_PERIOD_SECS);
    let env_disk = seal_to(&disk.current(), b"to-a-slot-on-disk");
    let memory = OfflinePrekeyStore::new(T0 + PREKEY_ROTATION_PERIOD_SECS + 60);
    let env_memory = seal_to(&memory.current(), b"to-the-slot-in-memory");
    let memory_key = memory.current().mlkem_ek;

    let merged = memory.laid_over(disk);
    assert_eq!(merged.live_epochs(), vec![1, 2, 3]);
    assert_eq!(
        merged.current().mlkem_ek,
        memory_key,
        "the memory slot is current"
    );
    assert_eq!(merged.current().epoch, 3, "under the next number");
    for (env, want) in [(&env_disk, 2), (&env_memory, 3)] {
        let opened = merged
            .open_offline_envelope(
                LegacyEpochZero {
                    me: &id,
                    mlkem_dk: &legacy_dk,
                },
                env,
            )
            .expect("opens after the merge");
        assert_eq!(opened.epoch, want);
    }
}
