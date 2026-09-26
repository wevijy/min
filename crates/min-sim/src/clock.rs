// SPDX-License-Identifier: Apache-2.0
//! Виртуальные часы симулятора.
//!
//! Опираются на `tokio::time::Instant`. Под `#[tokio::test(start_paused = true)]`
//! tokio-часы уже паузнуты и детерминированы (сдвигаются только по срабатыванию
//! таймеров/`tokio::time::advance`) — `VirtualClock` не дублирует свою
//! event-очередь, а лишь конвертирует их в монотонный `now_ms` для метрик и
//! `SimNet`-расписания. Ручной advance ("двигать вручную" в терминах SIM-1
//! задачи) не нужен для S1: единственный потребитель (`SimNet::schedule_delivery`)
//! использует `tokio::time::sleep` напрямую, которая под paused-clock
//! эквивалентна ручному продвижению очереди событий.

use tokio::time::Instant;

/// Гранулярность виртуальных часов под `#[tokio::test(start_paused = true)]`,
/// мкс.
///
/// **Замерено, не выведено** (`quantises_sub_millisecond_sleeps` ниже): tokio
/// двигает паузнутое время целыми миллисекундами, поэтому `sleep` короче
/// миллисекунды просыпается на ближайшей миллисекундной границе, а несколько
/// разных суб-миллисекундных отсрочек просыпаются В ОДНОМ И ТОМ ЖЕ моменте.
///
/// Константа существует затем, чтобы модель среды могла спросить у себя,
/// представимо ли её окно конкуренции на этих часах
/// ([`crate::MediumModel::contention_below_clock_tick`]), — без этого вопроса
/// коллизии `wifi_adhoc` четыре месяца публиковались как свойство CSMA, хотя
/// были подписью квантования (`SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`).
pub const VIRTUAL_CLOCK_TICK_US: u64 = 1_000;

/// Монотонные виртуальные часы, отсчитывающие миллисекунды от момента
/// создания (`start()`).
#[derive(Debug, Clone)]
pub struct VirtualClock {
    epoch: Instant,
}

impl VirtualClock {
    /// Завести часы от текущего tokio-time (paused под `start_paused = true`,
    /// иначе — реальный wall-clock).
    pub fn start() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }

    /// Сколько виртуальных миллисекунд прошло с `start()`.
    pub fn now_ms(&self) -> u64 {
        Instant::now()
            .saturating_duration_since(self.epoch)
            .as_millis() as u64
    }

    /// То же в микросекундах. Нужно модели среды (P1): эфирное время кадра
    /// на быстрых каналах — доли миллисекунды (100 Б на 20 Мбит/с = 40 мкс),
    /// и округление до мс превратило бы занятость канала в ноль.
    pub fn now_us(&self) -> u64 {
        Instant::now()
            .saturating_duration_since(self.epoch)
            .as_micros() as u64
    }
}

impl Default for VirtualClock {
    fn default() -> Self {
        Self::start()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Прибор под [`VIRTUAL_CLOCK_TICK_US`]: суб-миллисекундные отсрочки
    /// схлопываются в ДВА момента времени, а не в шестнадцать.
    ///
    /// Рука исполняет ровно тот путь, на котором стоит CSMA-backoff
    /// (`SimNet::carrier_sense` спит
    /// `tokio::time::sleep(Duration::from_micros(..))`), и проверяет оба
    /// исхода, названные до прогона: отсрочки внутри тика неразличимы,
    /// отсрочки крупнее тика различимы. Без второй половины тест зеленел бы и
    /// на часах, которые вообще не идут.
    ///
    /// **Замер 2026-09-01 поправил предсказание.** Ожидалось «все четыре
    /// отсрочки просыпаются в одном моменте», получено `[0, 1000, 1000,
    /// 1000]` мкс: нулевой сон часов не двигает вовсе, а любой НЕнулевой
    /// суб-тиковый прыгает ровно на тик. Для `wifi_adhoc` (`cw_min = 16`,
    /// `slot_us = 9`) это значит, что всё окно конкуренции даёт **два**
    /// различимых момента старта вместо шестнадцати, причём в поздний из них
    /// попадают 15 розыгрышей из 16.
    #[tokio::test(start_paused = true)]
    async fn quantises_sub_millisecond_sleeps() {
        async fn wake_at_us(sleep_us: u64) -> u64 {
            let clock = VirtualClock::start();
            tokio::time::sleep(Duration::from_micros(sleep_us)).await;
            clock.now_us()
        }

        // Всё начальное окно конкуренции `wifi_adhoc`: cw_min = 16, slot = 9 мкс,
        // то есть отсрочка = k × 9 мкс при k ∈ 0..16.
        let window_us: Vec<u64> = (0..16u64).map(|slots| slots * 9).collect();
        let mut woke_at = Vec::new();
        for us in &window_us {
            woke_at.push(wake_at_us(*us).await);
        }
        let mut distinct: Vec<u64> = woke_at.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(
            distinct,
            vec![0, VIRTUAL_CLOCK_TICK_US],
            "окно конкуренции {window_us:?} мкс обязано схлопнуться ровно в два \
             момента (нулевой розыгрыш и тик), получено {woke_at:?}"
        );
        assert_eq!(
            woke_at.iter().filter(|t| **t == 0).count(),
            1,
            "не двигает часы только нулевая отсрочка: {woke_at:?}"
        );

        // Вторая половина: за тиком часы различают отсрочки нормально —
        // значит первая половина про квантование, а не про стоящие часы.
        let mut over_tick = Vec::new();
        for us in [1_000u64, 9_000, 90_000] {
            over_tick.push(wake_at_us(us).await);
        }
        assert!(
            over_tick.windows(2).all(|w| w[0] < w[1]),
            "надтиковые отсрочки обязаны различаться: {over_tick:?}"
        );
    }
}
