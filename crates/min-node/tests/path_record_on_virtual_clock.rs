// SPDX-License-Identifier: Apache-2.0
//! `SIM-PATHTABLE-REAL-CLOCK`: отметка `last_seen` в path-таблице обязана
//! лежать на той же шкале, что и `PathTable::gc`.
//!
//! **Что было.** `handle_incoming_announce` звал `PathTable::record`, а тот
//! внутри берёт `std::time::Instant::now()` — системные часы. Сборщик
//! мусора той же таблицы (`node.rs`, ветка `path_gc_tick`) сравнивает
//! отметку с `clock.now()`. Под [`Clock::real`] это одно и то же, а под
//! [`Clock::virtual_paused`] — две разные оси: виртуальная уходит вперёд на
//! всю длительность сцены за доли реальной секунды. Инвариант, записанный в
//! докблоке самого `Clock` («под Virtual ВСЕ mono-значения узла обязаны
//! происходить из `clock.now()`»), нарушался ровно здесь.
//!
//! **Почему это ловится не сценой, а этой рукой.** Расхождение шкал в сцене
//! почти не видно: `DEFAULT_PATH_TTL` — неделя, и на её фоне даже полностью
//! неверный возраст записи не приводит к вытеснению. Наблюдаемым оно
//! становится либо на длинной сцене с укороченным TTL, либо при
//! `MAX_KNOWN_DESTINATIONS`-вытеснении (там порядок LRU задаётся именно
//! `last_seen`). Поэтому сторож стоит на шкале, а не на последствии: он
//! спрашивает у отметки, из каких часов она взята.
//!
//! Обе половины руки обязательны. Первая («отметка близка к `clock.now()`»)
//! зеленела бы и на часах, которые вообще не идут; вторая утверждает, что
//! виртуальное время в прогоне реально сдвинулось на час, то есть что
//! различитель у первой половины был.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::handlers::handle_incoming_announce;
use min_node::Clock;
use min_path::PathTable;

/// Насколько уводим виртуальные часы до записи. Час заведомо больше любой
/// правдоподобной задержки прогона, поэтому расхождение шкал ни с чем не
/// спутать.
const VIRTUAL_SKEW: Duration = Duration::from_secs(3600);

/// Допуск на «та же шкала». Виртуальные часы под `start_paused` двигаются
/// целыми миллисекундами, а обработчик announce между `clock.now()` и
/// проверкой ничего не ждёт.
const SAME_SCALE_TOLERANCE: Duration = Duration::from_millis(50);

#[tokio::test(start_paused = true)]
async fn announce_record_lands_on_the_node_clock_not_the_wall_clock() {
    let clock = Clock::virtual_paused(1_700_000_000_000);
    let started_at = clock.now();

    // Уводим ВИРТУАЛЬНОЕ время вперёд, не тратя реального: ровно та ситуация,
    // в которой живёт любая сцена симулятора.
    tokio::time::sleep(VIRTUAL_SKEW).await;
    let now = clock.now();
    assert!(
        now.duration_since(started_at) >= VIRTUAL_SKEW,
        "виртуальные часы не сдвинулись — сторож ниже сторожил бы пустоту"
    );

    let peer = PrivateIdentity::generate();
    let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
        .expect("destination строится");
    let announce =
        // Zero high stamp byte: an emission stamp in the past (TASK-205).
        min_packet::AnnouncePacket::build(&peer, &dest, [7, 7, 7, 7, 7, 0, 7, 7, 7, 7], b"");

    let mut table = PathTable::new();
    let outcome = handle_incoming_announce(clock, &announce, &mut table, None)
        .expect("визитка принята: подпись своя, адрес свой");
    assert_eq!(outcome.destination_hash, dest.hash);

    let entry = table
        .get(&dest.hash)
        .expect("путь записан — иначе мерить нечего");
    // Справка об исполнении: отметка сравнима с часами узла. С сырым
    // `Instant::now()` разрыв здесь равен VIRTUAL_SKEW.
    let age = clock.now().saturating_duration_since(entry.last_seen);
    assert!(
        age <= SAME_SCALE_TOLERANCE,
        "last_seen отстаёт от clock.now() на {age:?} — отметка снята НЕ часами \
         узла. Под виртуальными часами это значит, что возраст пути в \
         PathTable::gc считается по двум разным осям"
    );
    assert!(
        entry.last_seen >= started_at,
        "last_seen раньше старта часов узла: {:?}",
        started_at.saturating_duration_since(entry.last_seen)
    );
}
