//! SIM-2 P0.5 — риск «paused-часы ↔ `spawn_blocking`»: **закрыт по механизму**.
//!
//! Симулятор гоняет настоящий `node_loop`, а тот уносит SQLite и часть крипты
//! в `tokio::task::spawn_blocking` (28 мест в `min-node/src/node.rs`).
//! Блокирующий пул работает на НАСТОЯЩИХ потоках, а часы симулятора
//! виртуальные и **сами перематываются**, когда рантайм простаивает. Опасение
//! было такое: чем больше узлов, тем чаще рантайм застаёт себя «простаивающим»
//! в ожидании блокирующей работы — и виртуальное время уезжает вперёд, ставя
//! потолок Tier A раньше, чем память.
//!
//! Замер (эти тесты) показал обратное: tokio **учитывает незавершённые
//! `spawn_blocking`** и при них перемотку не делает — прыжок ровно 0.
//! Опасен не блокирующий пул, а пробуждение МИМО него: сырой
//! `std::thread::spawn` + канал даёт прыжок на весь ближайший дедлайн
//! (в контроле ниже — час).
//!
//! **Отсюда инвариант симулятора:** любая блокирующая работа на пути узла
//! обязана идти через `spawn_blocking`. Сырой поток, чей результат ждёт
//! задача рантайма, превращает все задержки в прогоне в вымысел — молча,
//! без единого предупреждения. На момент P0.5 в `min-node`/`min-store`/
//! `min-transport` сырых `thread::spawn` нет.

use std::time::Duration;

/// Час виртуального времени: заведомо больше любой правдоподобной задержки
/// в сценарии, поэтому прыжок на него ни с чем не спутать.
const FAR_DEADLINE: Duration = Duration::from_secs(3600);
/// Сколько блокирующая работа занимает НАСТОЯЩИЙ поток.
const BLOCKING_WORK: Duration = Duration::from_millis(50);

/// Повесить единственный далёкий таймер — это тот дедлайн, на который часы
/// перемотаются, если рантайм сочтёт себя простаивающим.
async fn arm_far_timer() -> tokio::task::JoinHandle<()> {
    let h = tokio::spawn(async {
        tokio::time::sleep(FAR_DEADLINE).await;
    });
    // Дать задаче дойти до своего таймера — иначе дедлайна ещё нет.
    tokio::task::yield_now().await;
    h
}

/// Главный инвариант: ожидание `spawn_blocking` НЕ двигает виртуальные часы.
/// Пока он держится, задержкам в больших прогонах можно верить.
#[tokio::test(start_paused = true)]
async fn awaiting_spawn_blocking_does_not_advance_virtual_clock() {
    let far = arm_far_timer().await;

    let t0 = tokio::time::Instant::now();
    tokio::task::spawn_blocking(|| std::thread::sleep(BLOCKING_WORK))
        .await
        .unwrap();
    let jumped = t0.elapsed();
    far.abort();

    assert_eq!(
        jumped,
        Duration::ZERO,
        "виртуальные часы ушли на {jumped:?}, пока шла блокирующая работа — \
         значит все задержки в прогонах симулятора недостоверны"
    );
}

/// Контроль вырожденности. Без него предыдущий тест ничего не доказывает:
/// «прыжка нет» могло бы означать, что перемотка не срабатывает вообще.
///
/// Тот же расклад, но пробуждение приходит от СЫРОГО потока через oneshot —
/// про такой источник рантайм ничего не знает и считает себя простаивающим.
/// Здесь прыжок обязан быть, и он же — цена нарушения инварианта модуля.
#[tokio::test(start_paused = true)]
async fn control_raw_thread_wakeup_does_advance_virtual_clock() {
    let far = arm_far_timer().await;

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(BLOCKING_WORK);
        let _ = tx.send(());
    });

    let t0 = tokio::time::Instant::now();
    rx.await.unwrap();
    let jumped = t0.elapsed();
    far.abort();

    assert!(
        jumped >= FAR_DEADLINE,
        "контроль не сработал: прыжок {jumped:?} < {FAR_DEADLINE:?}. \
         Перемотка вообще не воспроизводится — значит соседний тест \
         про spawn_blocking ничего не доказывает, пробу надо чинить"
    );
}

/// Вторая линия защиты: пока в рантайме есть ГОТОВАЯ работа, перемотки нет
/// независимо от источника пробуждения. Именно поэтому многоузловой прогон
/// искажается МЕНЬШЕ малого — сеть почти всегда имеет что исполнять.
/// Полагаться на это нельзя (в паузах между волнами announce рантайм пуст),
/// но масштаб риск не усиливает — вопреки исходной гипотезе P0.5.
#[tokio::test(start_paused = true)]
async fn busy_runtime_does_not_advance_virtual_clock() {
    let far = arm_far_timer().await;
    let spin = tokio::spawn(async {
        for _ in 0..100_000 {
            tokio::task::yield_now().await;
        }
    });

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(BLOCKING_WORK);
        let _ = tx.send(());
    });

    let t0 = tokio::time::Instant::now();
    rx.await.unwrap();
    let jumped = t0.elapsed();
    far.abort();
    spin.abort();

    assert_eq!(
        jumped,
        Duration::ZERO,
        "часы ушли на {jumped:?} при занятом рантайме"
    );
}
