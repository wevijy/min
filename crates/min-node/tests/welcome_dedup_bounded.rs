//! `WELCOME-DEDUP-GC-NEVER-CALLED`: дедуп-окно Welcome'ов росло на всё время
//! жизни процесса.
//!
//! Единственный чистильщик из продакшна не звался ни разу (греп по всем
//! `*.rs` давал определение и два вызова внутри его собственного unit-теста),
//! потолка у карты не было, а сама карта целиком уезжает в sealed-blob
//! `group_prejoin` на каждом write-through — то есть её размер это ещё и цена
//! каждой записи снимка. Замер соседней руки: 500 001 запись, RSS +42 МБ.
//!
//! Две половины лечения — две руки: потолок проверяется поведением, провязка
//! чистильщика в `node_loop` — по тексту `node.rs` (компилятор вызова не
//! требует, поэтому иначе её снятие снова осталось бы незамеченным).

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
/// Различитель — текст `node.rs`, а не поведение: тик стоит на 60-секундном
/// интервале, и гонять ради него полный `node_loop` дороже, чем прочитать
/// строку. Пара к поведенческой руке выше, не замена ей.
#[test]
fn node_loop_calls_the_dedup_gc() {
    const NODE_RS: &str = include_str!("../src/node.rs");
    let calls = NODE_RS.matches("gc_expired_welcome_dedup(").count();
    assert!(
        calls >= 1,
        "в node.rs нет ни одного вызова gc_expired_welcome_dedup — \
         дедуп-окно снова чистит только потолок"
    );
    // Соседний чистильщик — контроль самого прибора: если счёт по нему
    // обнулился, значит поменялся не GC, а способ его искать.
    assert!(
        NODE_RS.matches("gc_expired_buffered(").count() >= 1,
        "прибор считает не то: соседний gc_expired_buffered тоже не найден"
    );
}
