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
