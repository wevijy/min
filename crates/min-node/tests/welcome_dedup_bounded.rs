// SPDX-License-Identifier: Apache-2.0
//! `WELCOME-DEDUP-GC-NEVER-CALLED`: дедуп-окно Welcome'ов росло на всё время
//! жизни процесса.
//!
//! Единственный чистильщик из продакшна не звался ни разу (греп по всем
//! `*.rs` давал определение и два вызова внутри его собственного unit-теста),
//! потолка у карты не было, а сама карта целиком уезжает в sealed-blob
//! `group_prejoin` на каждом write-through — то есть её размер это ещё и цена
//! каждой записи снимка. Замер соседней руки: 500 001 запись, RSS +42 МБ.
//!
//! Two halves of the fix, two arms: the cap is checked by behaviour, and the
//! wiring of the cleaner into `node_loop` by the text of `node_loop`'s sources,
//! `node.rs` and `node/ticks.rs` (the compiler does not require the call, so
//! removing it would otherwise go unnoticed again).

use min_node::group_session::{GroupRegistry, MAX_WELCOME_DEDUP_ENTRIES, WELCOME_DEDUP_TTL_MS};

/// Различных Welcome'ов подаём заведомо больше потолка — так, чтобы обрезка
/// сработала не один раз. Все в пределах TTL: обрезка по сроку годности
/// на этой сцене недостижима, и работает именно потолок.
const FLOOD: usize = MAX_WELCOME_DEDUP_ENTRIES * 5;

#[test]
fn distinct_welcomes_do_not_grow_the_dedup_window_without_bound() {
    let mut reg = GroupRegistry::new();
    let now_ms = 1_000_000;

    let mut seen_as_duplicate = 0usize;
    for i in 0..FLOOD {
        // Сырые байты, а не валидный Welcome: хеш считается до всякой
        // проверки, и атакующему валидность не нужна.
        let bytes = format!("welcome-{i}").into_bytes();
        if reg.is_welcome_duplicate(&bytes, now_ms) {
            seen_as_duplicate += 1;
        }
    }

    // Справка об исполнении: все FLOOD штук реально прошли путь вставки.
    assert_eq!(
        seen_as_duplicate, 0,
        "все {FLOOD} payload'ов различны ⇒ ни один не должен читаться дублем"
    );
    assert!(
        reg.welcome_dedup_count() <= MAX_WELCOME_DEDUP_ENTRIES,
        "дедуп-окно {} записей при потолке {MAX_WELCOME_DEDUP_ENTRIES} — карта не ограничена",
        reg.welcome_dedup_count()
    );
}

/// Положительный контроль: обрезка не ломает саму дедупликацию. Свежая
/// запись, сделанная последней, читается дублем — то есть «зелёное» выше не
/// объясняется тем, что окно перестало помнить что-либо вовсе.
#[test]
fn dedup_still_recognises_a_repeat_within_the_window() {
    let mut reg = GroupRegistry::new();
    let now_ms = 1_000_000;
    let bytes = b"the-same-welcome".to_vec();

    assert!(!reg.is_welcome_duplicate(&bytes, now_ms), "первый раз");
    assert!(
        reg.is_welcome_duplicate(&bytes, now_ms + 1),
        "повтор в окне TTL обязан читаться дублем"
    );
    assert!(
        !reg.is_welcome_duplicate(&bytes, now_ms + WELCOME_DEDUP_TTL_MS),
        "за границей окна — снова первый раз"
    );
}

/// Провязка чистильщика в `node_loop`. Компилятор её не требует: функция
/// `pub`, и её единственными вызывающими три года были собственные тесты.
/// The discriminator is the text of `node_loop`'s sources, not behaviour: the
/// tick runs on a 60-second interval, and running a full `node_loop` for it
/// costs more than reading a line. It pairs with the behavioural arm above and
/// does not replace it.
///
/// `NODE-LOOP-IS-THE-ONLY-HUB` moves the bodies of `node_loop`'s timer arms
/// out of `node.rs` into `node/ticks.rs`, one function per arm, and the
/// `group_pending` arm calls both cleaners. So the count runs over both files.
#[test]
fn node_loop_calls_the_dedup_gc() {
    const NODE_LOOP_SOURCES: [&str; 2] = [
        include_str!("../src/node.rs"),
        include_str!("../src/node/ticks.rs"),
    ];
    let count = |needle: &str| -> usize {
        NODE_LOOP_SOURCES
            .iter()
            .map(|source| source.matches(needle).count())
            .sum()
    };
    // The neighbouring cleaner is the control of the instrument itself, checked
    // first: if its count is zero, what changed is where to look, not the GC.
    assert!(
        count("gc_expired_buffered(") >= 1,
        "the instrument reads the wrong files: the neighbouring \
         gc_expired_buffered is not found in node.rs or node/ticks.rs either"
    );
    assert!(
        count("gc_expired_welcome_dedup(") >= 1,
        "no call to gc_expired_welcome_dedup in node.rs or node/ticks.rs: \
         the dedup window is again trimmed only by its cap"
    );
}
