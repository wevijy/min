// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P1 — модель ОБЩЕЙ СРЕДЫ: эфирное время, CSMA, коллизии, half-duplex,
//! конечная очередь передатчика.
//!
//! ## Зачем
//!
//! До P1 канал симулятора имел **бесконечную ёмкость**: широковещание к `k`
//! соседям порождало `k` независимых доставок, каждая со своей полной
//! serialization-задержкой, параллельно и бесплатно. Загрузка выше 100%
//! проходила молча. Любая цифра «сколько пользователей выдержит сеть»,
//! снятая на такой модели, была бы ложно-оптимистичной — не приблизительной,
//! а именно неверной по знаку: модель не умела деградировать.
//!
//! ## Что моделируем
//!
//! Классическая **протокольная модель интерференции** поверх уже имеющейся
//! связности [`crate::SimNet`] (ребро = «слышат друг друга»):
//!
//! - **Эфирное время.** Одна передача занимает среду на
//!   [`MediumModel::airtime_us`] независимо от числа получателей — радио
//!   вещательное. Это и есть главная правка: раньше 30 соседей стоили как
//!   30 передач, теперь как одна.
//! - **CSMA / listen-before-talk.** Перед передачей узел слушает: если
//!   передаёт хоть один сосед — отсрочка на случайное число слотов
//!   (экспоненциальное окно `cw_min`..`cw_max`).
//! - **Коллизии — у ПОЛУЧАТЕЛЯ, не у отправителя.** Кадр гибнет, если во
//!   время его приёма у получателя началась другая передача. Отсюда даром
//!   получается эффект скрытого терминала: два узла, не слышащие друг друга,
//!   спокойно проходят carrier sense и глушат общего соседа.
//! - **Half-duplex.** Узел не принимает, пока передаёт сам.
//! - **Очередь передатчика** конечной глубины, drop-tail: переполнение —
//!   ВИДИМАЯ потеря ([`crate::trace::PktOutcome::QueueDrop`]), а не молчание.
//!
//! ## Чего НЕ моделируем (сознательно)
//!
//! Capture effect (сильный кадр переживает слабый), RTS/CTS, адаптацию
//! битрейта, затухание и SNR. Для вопроса «где потолок» они дают поправку,
//! а не порядок; протокольная модель — общепринятая нижняя планка честности.
//!
//! ## Статус чисел (P2 S5: провенанс)
//!
//! Пресеты ниже — **модельные**, но не выдуманные: у каждой константы ниже
//! расписано, из какой арифметики спецификации она взята. Провенанс важнее
//! точности, потому что спорить можно только с выведенным числом — с
//! «просто константой» спорить нечем.
//!
//! Полная калибровка по железу (замер эфира двух телефонов) остаётся
//! задачей с 2 устройствами. До неё держим разделение, проверенное
//! чувствительностью (`ble_crowd.toml`, развёртка `cw_min` 4/16/64):
//!
//! - **Свойство сети** (робастно к параметрам): провал доставки с ростом
//!   толпы — при изменении окна конкуренции в 16 раз доставка держится
//!   0.467/0.517/0.510, то есть кривая та же.
//! - **Параметр модели** (цитировать как замер НЕЛЬЗЯ): доля коллизий —
//!   те же прогоны дают 29.4%/10.7%/2.1%.
//!
//! Проверить чувствительность любого вывода — кампанией по параметру:
//! ```text
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml \
//!     --seeds 5 --sweep medium.cw_min=4,16,64 --set nodes=20
//! ```
//! Если дельта вывода меньше разброса точки — вывода нет.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rand::rngs::StdRng;
use rand::RngExt;
use serde::Serialize;

use crate::clock::VIRTUAL_CLOCK_TICK_US;
use crate::net::{NodeId, PktMeta};
use crate::trace::{PktClass, PktCtx};

/// Параметры общей радиосреды. `None` в [`crate::Scenario::medium`] =
/// поведение до P1 (бесконечная ёмкость) — так сохраняется сопоставимость
/// со старыми прогонами на проводных пресетах.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct MediumModel {
    /// Физическая скорость радио, бит/с. Заменяет
    /// `LinkModel::bandwidth_bps` как источник serialization-времени:
    /// эфир общий, а не «свой на каждое ребро».
    pub bitrate_bps: u64,
    /// Фиксированные накладные на кадр (преамбула, заголовок, turnaround,
    /// подтверждение канального уровня), мкс. Для мелких кадров именно они,
    /// а не битрейт, определяют цену передачи.
    pub overhead_us: u64,
    /// Длительность одного слота отсрочки, мкс.
    pub slot_us: u64,
    /// Начальное окно конкуренции, слотов.
    pub cw_min: u32,
    /// Потолок окна конкуренции, слотов.
    pub cw_max: u32,
    /// Сколько раз отступать, прежде чем передать «вслепую». Конечное
    /// число: реальные радио не откладывают кадр бесконечно, они его
    /// теряют — и это должно быть видно как коллизия, а не как зависание.
    pub max_backoff: u32,
    /// Глубина очереди передатчика, кадров. Переполнение = drop-tail.
    pub queue_depth: usize,
}

impl MediumModel {
    /// Эфирное время кадра длиной `len` байт, мкс.
    pub fn airtime_us(&self, len: usize) -> u64 {
        if self.bitrate_bps == 0 {
            return self.overhead_us;
        }
        let bits = (len as u128) * 8;
        let serial_us = (bits * 1_000_000 / self.bitrate_bps as u128) as u64;
        self.overhead_us.saturating_add(serial_us)
    }

    /// Окно конкуренции на попытке `attempt` (0-based): `cw_min * 2^attempt`,
    /// срезанное `cw_max`.
    pub fn contention_window(&self, attempt: u32) -> u32 {
        let cw = self
            .cw_min
            .max(1)
            .saturating_mul(1u32.checked_shl(attempt.min(31)).unwrap_or(u32::MAX));
        cw.min(self.cw_max.max(self.cw_min.max(1)))
    }

    /// Максимальная НАЧАЛЬНАЯ отсрочка, мкс: `(cw_min − 1) × slot_us`.
    ///
    /// Именно она отвечает за разъезд станций, стартовавших в один момент
    /// виртуального времени: перед первой попыткой станция всегда отсиживает
    /// случайное число слотов из `0..cw_min` (см. `SimNet::carrier_sense`).
    pub fn max_initial_backoff_us(&self) -> u64 {
        u64::from(self.contention_window(0).max(1) - 1).saturating_mul(self.slot_us)
    }

    /// `SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`: помещается ли ВСЁ начальное
    /// окно конкуренции внутрь одного тика виртуальных часов
    /// ([`VIRTUAL_CLOCK_TICK_US`]).
    ///
    /// `true` означает, что разъезд станций по слотам на этих часах
    /// **непредставим**: сколько бы слотов ни было в окне, различимых моментов
    /// старта остаётся два — «нулевой розыгрыш» и «тик»
    /// (замер — `clock::tests::quantises_sub_millisecond_sleeps`). Коллизии и
    /// [`MediumReport::collision_rate`] такого прогона — функция гранулярности
    /// часов, а не модели CSMA, и цитировать их как замер нельзя.
    ///
    /// Развёртка по `slot_us` на `announce_storm.toml` (2026-08-31), которая
    /// это и вскрыла: **9 мкс (шиппится) → 1192 коллизии (rate 0.2635)**,
    /// 90 → **0**, 900 → 0, 9000 → 0 при неизменных кадрах 240/241 и эфире
    /// 65/66 мс. Это обрыв, а не кривая — подпись квантования: вдесятеро более
    /// широкое окно снижало бы коллизии примерно вдесятеро, а не до нуля.
    pub fn contention_below_clock_tick(&self) -> bool {
        self.max_initial_backoff_us() < VIRTUAL_CLOCK_TICK_US
    }

    /// Длительность отсрочки на попытке `attempt`, мкс: случайное число
    /// слотов из `0..cw`. RNG — отдельный сидированный поток среды
    /// [`crate::SimNet`] (`MEDIUM_SEED_SALT`), поэтому отсрочки воспроизводимы
    /// и не пере-фазируют поток потерь канала.
    pub fn backoff_us(&self, attempt: u32, rng: &mut StdRng) -> u64 {
        let cw = self.contention_window(attempt);
        let slots = rng.random_range(0..cw.max(1)) as u64;
        slots.saturating_mul(self.slot_us)
    }

    /// BLE-подобная среда. Мешевый обмен поверх BLE — не CSMA в буквальном
    /// смысле (там связи и частотные скачки), но конкуренция за общий
    /// радиоресурс и половинный дуплекс воспроизводятся именно так;
    /// для вопроса о потолке это верная первая аппроксимация.
    ///
    /// **Откуда числа (LE 1M PHY):**
    /// - `bitrate_bps = 700_000` — символьная скорость 1 Мбит/с минус
    ///   канальное обрамление: LL-пакет = преамбула 1 Б, access address 4 Б,
    ///   заголовок 2 Б, payload ≤ 251 Б, MIC 4 Б, CRC 3 Б, плюс T_IFS
    ///   150 мкс между пакетами ⇒ ≈ 885 кбит/с на полном payload'е, с учётом
    ///   служебных событий соединения — ~700 кбит/с. Согласован с
    ///   [`crate::LinkModel::preset_ble`] (инвариант закреплён тестом: разойдись
    ///   они, serialization-задержка и эфирное время противоречили бы друг
    ///   другу в одном прогоне).
    /// - `slot_us = 625` — слот адвертайзинга BLE (0.625 мс), штатная
    ///   гранулярность планирования.
    /// - `overhead_us = 1_000` — планирование широковещания (событие
    ///   адвертайзинга + окно сканирования). **Здесь есть сознательный
    ///   двойной счёт:** канальное обрамление уже вычтено из битрейта,
    ///   поэтому для МЕЛКИХ кадров этот 1 мс доминирует (сообщение 128 Б:
    ///   1.5 мс serialization + 1 мс накладных). Для прежнего announce 5428 Б (62 мс)
    ///   поправка 1.6% и роли не играет. Практический вывод: «цена мелкого
    ///   сообщения» — параметр модели, «цена announce» — почти арифметика.
    /// - `cw_min/cw_max = 4..64` — у BLE нет CSMA; окно моделирует
    ///   конкуренцию за каналы адвертайзинга. Самый мягкий по обоснованию
    ///   параметр, поэтому именно его проверяем на чувствительность.
    pub fn preset_ble() -> Self {
        Self {
            bitrate_bps: 700_000,
            overhead_us: 1_000,
            slot_us: 625,
            cw_min: 4,
            cw_max: 64,
            max_backoff: 6,
            queue_depth: 32,
        }
    }

    /// Wi-Fi adhoc / AutoInterface.
    ///
    /// **Откуда числа (802.11g/n, 2.4 ГГц):** `slot_us = 9` — aSlotTime
    /// стандарта; `overhead_us = 200` — DIFS 28 мкс, преамбула/PLCP ~20 мкс,
    /// SIFS 10 мкс, ACK ~30 мкс плюс запас на служебные заголовки;
    /// `cw_min = 16`/`cw_max = 1024` — aCWmin=15/aCWmax=1023 (округлено до
    /// степеней двойки); `bitrate_bps = 20_000_000` — эффективная доля от
    /// PHY 54-72 Мбит/с при мультикасте (без агрегации и rate-adaptation).
    pub fn preset_wifi_adhoc() -> Self {
        Self {
            bitrate_bps: 20_000_000,
            overhead_us: 200,
            slot_us: 9,
            cw_min: 16,
            cw_max: 1_024,
            max_backoff: 7,
            queue_depth: 64,
        }
    }

    /// LoRa: длинная преамбула, крошечный битрейт, дорогая отсрочка.
    ///
    /// **Откуда числа (SF9/BW125, типовой для мешей режим):**
    /// `bitrate_bps = 5_000` — ≈ 5.4 кбит/с по формуле
    /// `SF · BW / 2^SF · CR`; `overhead_us = 12_000` — преамбула 12.25
    /// символов при длительности символа ~4 мс… ~1 мс в зависимости от SF,
    /// взят порядок 12 мс; `slot_us = 10_000` — отсрочка соизмерима с
    /// символом, дешёвых слотов у LoRa нет.
    pub fn preset_lora() -> Self {
        Self {
            bitrate_bps: 5_000,
            overhead_us: 12_000,
            slot_us: 10_000,
            cw_min: 2,
            cw_max: 16,
            max_backoff: 5,
            queue_depth: 8,
        }
    }

    /// Пресет по имени (TOML `[medium] preset = "..."`).
    pub fn preset_by_name(name: &str) -> Option<Self> {
        match name {
            "ble" => Some(Self::preset_ble()),
            "wifi_adhoc" => Some(Self::preset_wifi_adhoc()),
            "lora" => Some(Self::preset_lora()),
            _ => None,
        }
    }
}

/// Кадр, ждущий эфира. Одна передача — один кадр, сколько бы получателей у
/// него ни было (радио вещательное).
pub(crate) struct Frame {
    pub bytes: Vec<u8>,
    pub meta: PktMeta,
    pub targets: Vec<NodeId>,
}

/// Приём, идущий прямо сейчас. `collided` делится с задачей доставки:
/// коллизию обнаруживает тот, кто начал передачу ПОЗЖЕ, а погибают оба
/// кадра — значит флаг надо уметь выставить задним числом.
pub(crate) struct InFlightRx {
    pub end_us: u64,
    pub collided: Arc<AtomicBool>,
}

/// Состояние радио одного узла: очередь, занятость эфира, идущие приёмы и
/// счётчики для отчёта.
#[derive(Default)]
pub(crate) struct RadioState {
    pub queue: VecDeque<Frame>,
    /// Крутится ли уже задача-передатчик этого узла.
    pub tx_running: bool,
    /// До какого момента узел ПЕРЕДАЁТ (мкс виртуального времени).
    pub tx_busy_until_us: u64,
    pub rx_inflight: Vec<InFlightRx>,

    // --- метрики ---
    /// Кадров, реально ушедших в эфир.
    pub tx_frames: u64,
    /// Суммарное эфирное время собственных передач, мкс.
    pub tx_airtime_us: u64,
    /// Время, в течение которого узел СЛЫШАЛ эфир (своё + соседей), мкс —
    /// **объединение** интервалов передач, а не их сумма.
    ///
    /// `SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`: до 2026-09-01 здесь копилась
    /// сумма `airtime_us`, поэтому перекрывающиеся передачи складывались, и
    /// величина не была ограничена единицей. Подпись успела попасть в
    /// публикацию — `tests/capacity_gate.rs` и a design doc
    /// приводили **занятость 113%**, то есть арифметику метрики, а не
    /// перегрузку эфира. Поле переименовано, а не «поправлено на месте»,
    /// намеренно: у него изменился СМЫСЛ, и компилятор обязан привести к
    /// каждому call-сайту.
    pub heard_union_us: u64,
    /// Момент, до которого эфир у узла уже учтён занятым, мкс — водораздел
    /// объединения. См. [`RadioState::note_heard`].
    pub heard_until_us: u64,
    /// Собственное эфирное время в разбивке по классу кадра. Считается
    /// здесь, а не по трейсу: трейс пишет строку на КАЖДОГО получателя, а
    /// эфир платится один раз на передачу — по трейсу доля служебного
    /// трафика завышается пропорционально степени узла.
    pub airtime_by_class: BTreeMap<PktClass, u64>,
    /// То же, но по МЕХАНИЗМУ ([`PktCtx`]). Класс `Data` — один мешок, в
    /// котором лежит и тело сообщения, и Resource-парты PQ-бандла, и
    /// keepalive; вопрос «сколько эфира стоят связки ключей» на уровне
    /// класса неразрешим, и до `SIM-FIND-13-S4` на него отвечали разбором
    /// одиночного `--trace packets`, то есть без медианы по seed'ам.
    pub airtime_by_ctx: BTreeMap<PktCtx, u64>,
    /// Кадров, отброшенных переполнением очереди.
    pub queue_drops: u64,
    /// Кадров, предложенных передатчику (до drop-tail).
    pub offered_frames: u64,
    /// Суммарное время, проведённое кадрами в ожидании свободного эфира,
    /// мкс: и досиживание чужой передачи, и случайная отсрочка. Считаем
    /// целиком, потому что цена конкуренции для отправителя — это всё
    /// ожидание, а не только его случайная часть.
    pub deferral_us: u64,
    /// Приёмов, погибших в коллизии (считается у получателя).
    pub collisions: u64,
    /// Замеры глубины очереди в момент постановки кадра — **только у тех
    /// кадров, которые в очередь встали** (`QUEUE-DEPTH-SAMPLE-SATURATES`).
    ///
    /// Диапазон значения поэтому `[0, MediumModel::queue_depth)`: потолок
    /// недостижим по построению. Прежняя редакция писала замер до отсечки
    /// переполнения, и каждый отброшенный кадр добавлял замер, равный
    /// потолку, — распределение описывало число отказов, а не занятость
    /// очереди. Отказы считает [`RadioState::queue_drops`], предложенную
    /// нагрузку — [`RadioState::offered_frames`]; здесь именно глубина.
    pub queue_depth_samples: Vec<u64>,
}

impl RadioState {
    /// Учесть услышанную передачу `[start_us, end_us)` как ОБЪЕДИНЕНИЕ
    /// с уже услышанным, а не как слагаемое.
    ///
    /// Точность держится на том, что передачи регистрируются в порядке
    /// неубывания `start_us`: `SimNet::begin_transmission` берёт `start_us`
    /// из монотонных виртуальных часов и вызывается из единственного потока
    /// планирования. При нарушении этого порядка водораздел даст **занижение**
    /// (интервал, начавшийся раньше уже учтённого конца, пропадёт целиком) —
    /// сторожит `medium_tests::busy_fraction_unions_overlapping_transmissions`.
    pub fn note_heard(&mut self, start_us: u64, end_us: u64) {
        let start = start_us.max(self.heard_until_us);
        if end_us > start {
            self.heard_union_us += end_us - start;
        }
        self.heard_until_us = self.heard_until_us.max(end_us);
    }

    /// Убрать завершившиеся приёмы. Вызывается перед проверкой перекрытия,
    /// чтобы список не рос неограниченно.
    pub fn prune_rx(&mut self, now_us: u64) {
        self.rx_inflight.retain(|rx| rx.end_us > now_us);
    }

    /// Зарегистрировать приём `[now_us, end_us)` и вернуть флаг коллизии,
    /// который увидит задача доставки.
    ///
    /// Коллизия объявляется, если узел в этот момент передаёт сам
    /// (half-duplex) или у него уже идёт другой приём. Во втором случае
    /// помечаются **оба** кадра — столкновение симметрично.
    pub fn begin_rx(&mut self, now_us: u64, end_us: u64) -> Arc<AtomicBool> {
        self.prune_rx(now_us);
        let flag = Arc::new(AtomicBool::new(false));

        let half_duplex_busy = self.tx_busy_until_us > now_us;
        let overlapping = !self.rx_inflight.is_empty();
        if half_duplex_busy || overlapping {
            flag.store(true, Ordering::Relaxed);
            for rx in &self.rx_inflight {
                rx.collided.store(true, Ordering::Relaxed);
            }
        }

        self.rx_inflight.push(InFlightRx {
            end_us,
            collided: Arc::clone(&flag),
        });
        flag
    }
}

/// Сводка модели среды за прогон. В отчёте `None`, если среда выключена.
#[derive(Debug, Clone, Serialize)]
pub struct MediumReport {
    /// Параметры, с которыми шёл прогон — без них цифры занятости не с чем
    /// сопоставить.
    pub model: MediumModel,
    /// Кадров, ушедших в эфир (сумма по узлам).
    pub tx_frames: u64,
    /// Кадров, предложенных передатчикам (до drop-tail).
    pub offered_frames: u64,
    /// Отброшено переполнением очереди.
    pub queue_drops: u64,
    /// Приёмов, погибших в коллизии.
    ///
    /// ⚠️ Читать только вместе с [`MediumReport::contention_below_clock_tick`]:
    /// при `true` это число — артефакт гранулярности виртуальных часов.
    pub collisions: u64,
    /// `collisions / (collisions + доставленные приёмы)`.
    ///
    /// ⚠️ Та же оговорка, что у [`MediumReport::collisions`].
    pub collision_rate: f64,
    /// `SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`: окно конкуренции этой
    /// модели не представимо на виртуальных часах
    /// ([`MediumModel::contention_below_clock_tick`]).
    ///
    /// Поле лежит в ОТЧЁТЕ, а не только в предупреждении раннера, ровно
    /// потому, что предупреждение уже один раз никто не прочёл
    /// (`SIM-RADIO-WITHOUT-MEDIUM`: четыре радио-сцены шли без `[medium]`, а
    /// `run_scenario` кричал об этом в stderr на каждом прогоне). Здесь
    /// недостоверность едет вместе с числом — в `summary.json`, — и молча
    /// процитировать `collisions` уже нельзя.
    pub contention_below_clock_tick: bool,
    /// Суммарное эфирное время всех передач, мс.
    pub airtime_ms: u64,
    /// Средняя по узлам доля времени, когда канал был занят (своё + соседей).
    ///
    /// Объединение интервалов, поэтому величина лежит в `[0, 1]`
    /// (`SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`). Прежняя редакция
    /// складывала перекрывающиеся передачи и могла превысить единицу.
    pub busy_fraction_mean: f64,
    /// Максимальная по узлам — узкое место сети. Та же оговорка.
    pub busy_fraction_max: f64,
    /// Суммарное ожидание свободного эфира, мс — цена конкуренции.
    pub deferral_ms: u64,
    /// Доля эфира по классу кадра, %. Прямой ответ на вопрос «сколько
    /// ёмкости толпы съедает служебный трафик» — в первую очередь announce.
    pub airtime_share_pct: BTreeMap<PktClass, f64>,
    /// Доля эфира по механизму, %. Разбирает мешок `Data` на слагаемые:
    /// `lxmf` — тело сообщения, `resource_part`/`resource_req`/… — подтяжка
    /// PQ-бандла, `ratchet` — handshake. Ключ появляется только у механизма,
    /// который сцена реально исполняла: отсутствие ключа означает «не было»,
    /// а не «не видно».
    pub airtime_share_by_ctx_pct: BTreeMap<PktCtx, f64>,
    /// Перцентили глубины очереди на момент постановки кадра.
    pub queue_depth: Option<crate::report::LatencyStats>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn airtime_grows_linearly_with_length() {
        let m = MediumModel::preset_ble();
        // 700 кбит/с ⇒ 700 бит/мс ⇒ 5428 Б = 43424 бит ≈ 62.0 мс + накладные
        // (число из до-A5 announce; здесь это просто крупный кадр).
        let announce = m.airtime_us(5_428);
        let empty = m.airtime_us(0);
        assert_eq!(empty, m.overhead_us);
        assert!(
            (61_000..=64_000).contains(&(announce - m.overhead_us)),
            "PQ-announce на BLE ≈ 62 мс эфира, получено {} мкс",
            announce - m.overhead_us
        );
        // Линейность: удвоение длины удваивает serialization-часть
        // (± 1 мкс — целочисленное усечение при делении на битрейт).
        let a = m.airtime_us(1_000) - m.overhead_us;
        let b = m.airtime_us(2_000) - m.overhead_us;
        assert!(b.abs_diff(a * 2) <= 1, "{b} != 2×{a}");
    }

    #[test]
    fn announce_airtime_is_two_orders_above_a_message() {
        // Ради чего вообще нужна модель среды: на BLE один PQ-announce
        // занимает эфир как ~40 сообщений по 128 Б.
        let m = MediumModel::preset_ble();
        let announce = m.airtime_us(5_428);
        let msg = m.airtime_us(128);
        assert!(
            announce / msg > 20,
            "announce/сообщение = {}, ожидалось > 20",
            announce / msg
        );
    }

    #[test]
    fn contention_window_doubles_then_saturates() {
        let m = MediumModel::preset_ble();
        assert_eq!(m.contention_window(0), 4);
        assert_eq!(m.contention_window(1), 8);
        assert_eq!(m.contention_window(4), 64);
        // Потолок cw_max держится и на абсурдной попытке (без переполнения).
        assert_eq!(m.contention_window(31), 64);
        assert_eq!(m.contention_window(u32::MAX), 64);
    }

    #[test]
    fn backoff_is_bounded_by_window_and_deterministic() {
        let m = MediumModel::preset_ble();
        let mut rng = StdRng::seed_from_u64(7);
        let first: Vec<u64> = (0..8).map(|i| m.backoff_us(i, &mut rng)).collect();
        for (attempt, us) in first.iter().enumerate() {
            let max = m.contention_window(attempt as u32) as u64 * m.slot_us;
            assert!(*us < max.max(1), "отсрочка {us} >= окна {max}");
        }
        // Тот же seed — та же последовательность.
        let mut rng2 = StdRng::seed_from_u64(7);
        let again: Vec<u64> = (0..8).map(|i| m.backoff_us(i, &mut rng2)).collect();
        assert_eq!(first, again);
    }

    #[test]
    fn concurrent_receptions_collide_both_ways() {
        let mut radio = RadioState::default();
        // Первый приём идёт до 1000 мкс.
        let a = radio.begin_rx(0, 1_000);
        assert!(!a.load(Ordering::Relaxed), "одиночный приём не коллизия");
        // Второй начинается посреди первого — гибнут оба.
        let b = radio.begin_rx(500, 1_500);
        assert!(
            b.load(Ordering::Relaxed),
            "поздний кадр обязан быть помечен"
        );
        assert!(
            a.load(Ordering::Relaxed),
            "ранний кадр тоже гибнет — столкновение симметрично"
        );
    }

    /// `SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`: водораздел объединяет
    /// интервалы и не считает один и тот же эфир дважды.
    #[test]
    fn note_heard_unions_intervals_instead_of_summing_them() {
        let mut radio = RadioState::default();
        radio.note_heard(0, 100);
        assert_eq!(radio.heard_union_us, 100);
        // Перекрытие: сумма дала бы 250, объединение даёт 200.
        radio.note_heard(50, 200);
        assert_eq!(
            radio.heard_union_us, 200,
            "перекрытие сложилось, а не слилось"
        );
        // Разрыв учитывается целиком.
        radio.note_heard(300, 400);
        assert_eq!(radio.heard_union_us, 300);
        // Интервал внутри уже учтённого не добавляет ничего.
        radio.note_heard(320, 380);
        assert_eq!(radio.heard_union_us, 300);
        // Примыкание встык — тоже целиком.
        radio.note_heard(400, 450);
        assert_eq!(radio.heard_union_us, 350);
        assert_eq!(radio.heard_until_us, 450);
    }

    #[test]
    fn reception_after_previous_ended_is_clean() {
        let mut radio = RadioState::default();
        let a = radio.begin_rx(0, 1_000);
        let b = radio.begin_rx(1_000, 2_000);
        assert!(!a.load(Ordering::Relaxed));
        assert!(!b.load(Ordering::Relaxed));
    }

    #[test]
    fn half_duplex_kills_reception_while_transmitting() {
        let mut radio = RadioState {
            tx_busy_until_us: 5_000,
            ..Default::default()
        };
        let rx = radio.begin_rx(1_000, 2_000);
        assert!(
            rx.load(Ordering::Relaxed),
            "узел не может принимать, пока передаёт"
        );
    }

    #[test]
    fn prune_drops_finished_receptions() {
        let mut radio = RadioState::default();
        radio.begin_rx(0, 1_000);
        radio.begin_rx(2_000, 3_000);
        radio.prune_rx(2_500);
        assert_eq!(radio.rx_inflight.len(), 1);
    }

    /// P2 S5: битрейт среды и полоса одноимённого канального пресета обязаны
    /// совпадать. Разойдись они — в одном прогоне serialization-задержка
    /// пакета считалась бы по одной скорости, а занятость эфира по другой,
    /// и модель противоречила бы сама себе МОЛЧА.
    #[test]
    fn medium_bitrate_matches_link_preset_of_same_name() {
        for name in ["ble", "wifi_adhoc", "lora"] {
            let medium = MediumModel::preset_by_name(name).expect(name);
            let link = crate::LinkModel::preset_by_name(name).expect(name);
            assert_eq!(
                medium.bitrate_bps, link.bandwidth_bps,
                "{name}: среда {} бит/с против канала {} бит/с",
                medium.bitrate_bps, link.bandwidth_bps
            );
        }
    }

    /// Провенанс BLE: 251-байтный кадр обязан укладываться в единицы
    /// миллисекунд, а не в десятки — иначе арифметика в доках разошлась бы
    /// с константами.
    #[test]
    fn ble_full_ll_payload_costs_single_digit_milliseconds() {
        let m = MediumModel::preset_ble();
        let us = m.airtime_us(251);
        assert!(
            (2_000..=5_000).contains(&us),
            "251 Б на BLE = {us} мкс, ожидалось 2-5 мс"
        );
        // Двойной счёт накладных на мелком кадре — известная граница модели:
        // у 128-байтного сообщения фиксированная часть не меньше половины.
        let small = m.airtime_us(128);
        assert!(
            m.overhead_us * 3 > small,
            "накладные {} мкс против полного {} мкс: если их доля упала \
             ниже трети — доки про «цену мелкого сообщения» устарели",
            m.overhead_us,
            small
        );
        // А на announce фиксированная часть уже пренебрежима — вот почему
        // «треть эфира на визитки» цитировать можно, а «цену сообщения» нет.
        let announce = m.airtime_us(5_428);
        assert!(m.overhead_us * 20 < announce, "announce = {announce} мкс");
    }

    /// `SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`: пресет обязан САМ знать,
    /// представимо ли его окно конкуренции на виртуальных часах.
    ///
    /// Предикат сторожит не «правильные числа», а публикацию: пока его не
    /// было, `docs/sim-coverage-matrix.md` четыре месяца печатал
    /// `announce_storm | коллизии | 24.3%` как свойство модели CSMA.
    #[test]
    fn only_wifi_adhoc_contention_falls_below_the_clock_tick() {
        let wifi = MediumModel::preset_wifi_adhoc();
        // cw_min = 16, slot_us = 9 ⇒ максимум 15 × 9 = 135 мкс из 1000.
        assert_eq!(wifi.max_initial_backoff_us(), 135);
        assert!(
            wifi.contention_below_clock_tick(),
            "всё окно wifi_adhoc ({} мкс) помещается в тик {VIRTUAL_CLOCK_TICK_US} мкс",
            wifi.max_initial_backoff_us()
        );

        // Различающая сила: BLE и LoRa миллисекундную границу переходят, и их
        // коллизии артефактом квантования не являются. Строка
        // `announce_storm_lora | 0.0%` в матрице покрытия — верна.
        for name in ["ble", "lora"] {
            let m = MediumModel::preset_by_name(name).expect(name);
            assert!(
                !m.contention_below_clock_tick(),
                "{name}: окно {} мкс обязано быть шире тика {VIRTUAL_CLOCK_TICK_US} мкс",
                m.max_initial_backoff_us()
            );
        }
        assert_eq!(MediumModel::preset_ble().max_initial_backoff_us(), 3 * 625);
        assert_eq!(MediumModel::preset_lora().max_initial_backoff_us(), 10_000);
    }

    /// Порог предиката — ровно тик, и он проверяется с обеих сторон границы.
    /// Без этой руки предикат мог бы вернуться константой и остаться зелёным
    /// на тесте выше.
    #[test]
    fn contention_predicate_flips_exactly_at_the_clock_tick() {
        // cw_min = 11 ⇒ максимум = 10 слотов, и тик делится на них нацело.
        let base = MediumModel {
            cw_min: 11,
            cw_max: 11,
            ..MediumModel::preset_wifi_adhoc()
        };
        // Ровно тик — уже представимо.
        let at_tick = MediumModel {
            slot_us: VIRTUAL_CLOCK_TICK_US / 10,
            ..base
        };
        assert_eq!(at_tick.max_initial_backoff_us(), VIRTUAL_CLOCK_TICK_US);
        assert!(!at_tick.contention_below_clock_tick());

        let below = MediumModel {
            slot_us: at_tick.slot_us - 1,
            ..base
        };
        assert!(below.max_initial_backoff_us() < VIRTUAL_CLOCK_TICK_US);
        assert!(below.contention_below_clock_tick());

        // Вырожденное окно (`cw_min = 1`): отсрочка всегда 0, разъезда нет
        // вовсе — и предикат обязан это признать, а не делить на ноль.
        let degenerate = MediumModel {
            cw_min: 1,
            cw_max: 1,
            ..base
        };
        assert_eq!(degenerate.max_initial_backoff_us(), 0);
        assert!(degenerate.contention_below_clock_tick());
    }

    #[test]
    fn preset_by_name_covers_radio_presets() {
        for name in ["ble", "wifi_adhoc", "lora"] {
            assert!(MediumModel::preset_by_name(name).is_some(), "{name}");
        }
        // Проводные пресеты среды не имеют — общий эфир у них отсутствует.
        assert!(MediumModel::preset_by_name("tcp_lan").is_none());
    }

    #[test]
    fn lora_cannot_carry_pq_announce_in_reasonable_time() {
        // Наглядность границы: 5428 Б на 5 кбит/с — это ~8.7 с эфира.
        let m = MediumModel::preset_lora();
        let s = m.airtime_us(5_428) / 1_000_000;
        assert!(s >= 8, "PQ-announce на LoRa = {s} с эфира");
    }
}
