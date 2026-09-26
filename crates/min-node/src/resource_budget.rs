// SPDX-License-Identifier: Apache-2.0
//! `LINK-BUDGET-PRODUCT`: глобальный потолок объявленных байт входящих
//! Resource'ов **поверх** per-Link `MAX_INCOMING_BYTES`.
//!
//! Два per-Link капа (`MAX_INCOMING_RESOURCES` на число, `MAX_INCOMING_BYTES`
//! на байты) честны порознь, но их ПРОИЗВЕДЕНИЕ на `MAX_RESPONDER_LINKS`
//! Link'ов = 2 ГиБ объявленных тел и 154.9 МиБ разметки (замерено:
//! `tests/link_markup_budget.rs`, `tests/link_budget_reachability.rs`),
//! достижимо 256 пакетами по 94 Б. Понижать любой из двух капов нельзя — они
//! выведены от независимых величин (`DEFAULT_MAX_QUEUE_BYTES_PER_DEST` и
//! возраст флуд-сессий); неверно их произведение, и сторожа у него не было.
//! Этот потолок — третий, в третьем измерении.
//!
//! # Почему `level` — поле, а не обход
//!
//! `Σ incoming_declared_bytes()` по всем Link'ам считать на каждое объявление
//! значило бы 256 × до 144 приёмников на КАЖДЫЙ ADV — замена памяти-DoS на
//! процессорный. Поэтому `level` инкрементальный, O(1) на пакет. Цена — поле
//! может разойтись с картой; страж — [`GlobalRxBudget::reconcile`], который
//! на `watchdog_tick` (1/с, O(links) — приемлемо) сверяет `level` с
//! фактической суммой и растит `drift`. Ноль `drift` на всех руках замера и
//! есть доказательство, что поле не соврало.
//!
//! # Только responder-линки
//!
//! Бюджет списывают лишь непрошеные (responder) Link'и — тем же аргументом,
//! которым `MAX_RESPONDER_LINKS` считает только их: исходящие Link'и заводит
//! наш код, и их число ограничено его же очередями. Иначе флуд голодал бы наш
//! собственный синк почты.

/// Дефолт глобального потолка: [`crate::config::DEFAULT_MAX_QUEUE_BYTES`] =
/// 64 МиБ. Якорь, а не произвол: принимать ОДНОВРЕМЕННО объявленных байт
/// больше, чем узел вообще готов ХРАНИТЬ (`max_queue_bytes`), для
/// propagation-роли бессмысленно. Обе границы дизайна пройдены: честный пик
/// замерен ≤ 16 МиБ (три сцены `propagation_*`, `accepted` ≤ 16 при телах
/// ≤ 1 МиБ), а 64 МиБ объявленных ⇒ ≈ 4.7 МиБ разметки — телефонно.
pub const DEFAULT_MAX_INCOMING_BYTES_GLOBAL: usize = 64 * 1024 * 1024;

/// Окно пополнения token bucket'а: за столько секунд полный `cap`-burst
/// впитывается заново. Якорь для дефолтной ставки, а не произвол — «полное
/// ведро восстанавливается за минуту».
pub const REFILL_WINDOW_SECS: u64 = 64;

/// Дефолтная ставка впитывания объявленных байт, байт/с
/// (`PROP-TRANSFER-LIMITS-UNPORTED`, накопительная половина): `cap` за
/// [`REFILL_WINDOW_SECS`] = **1 МиБ/с**. Выше честного пика (≤ 16 МиБ на всю
/// сцену за секунды — три сцены `propagation_*`), но конечна: флуд повторными
/// синками ограничен этой ставкой, а не бесконечен. `0` — ставка снята.
pub const DEFAULT_MAX_INCOMING_BYTES_PER_SEC: u64 =
    DEFAULT_MAX_INCOMING_BYTES_GLOBAL as u64 / REFILL_WINDOW_SECS;

/// Глобальный бюджет объявленных байт входящих Resource'ов узла: token bucket.
///
/// Два исчерпания — **одновременное** (памяти) и **накопительное** (ставки) —
/// один механизм:
/// - `level` = сумма объявленных байт ЖИВЫХ приёмников; потолок `cap`
///   ограничивает мгновенную занятость (RAM). Растёт на accept, падает на
///   сборке/отмене/таймауте/смерти Link'а.
/// - `tokens` = ведро ставки, ёмкость `cap` (burst), пополняется `refill_bps`
///   байт/с. Admission ТРАТИТ токены на объявленный размер; сборка их **не
///   возвращает** — потому повторными завершёнными передачами пир больше не
///   вытянет N × 8 МиБ подряд (`incoming_declared_bytes` перестаёт быть чисто
///   одновременным не потому, что переписан, а потому, что над ним встал
///   уровень с пополнением).
///
/// `cap == 0` — потолок снят (контрфактная рука замера и аварийный тумблер).
/// `refill_bps == 0` — ставка снята (контрфакт накопительной руки): остаётся
/// чистое occupancy-поведение шага 2. Дефолт НЕ может быть «снят» ни по одной
/// оси: Android живёт на `Config::default()`, и ноль там означал бы «на
/// телефоне защиты нет».
#[derive(Debug, Clone, Copy)]
pub struct GlobalRxBudget {
    level: usize,
    cap: usize,
    drift: u64,
    refill_bps: u64,
    tokens: f64,
    last_refill: f64,
}

impl GlobalRxBudget {
    /// Бюджет с потолком `cap` байт и снятой ставкой; `0` — без потолка.
    pub fn new(cap: usize) -> Self {
        Self::with_refill(cap, 0)
    }

    /// Бюджет с потолком занятости `cap` и ставкой пополнения `refill_bps`
    /// байт/с (`0` — ставка снята). Ведро стартует полным (`cap` токенов) —
    /// узел загружается готовым впитать burst.
    pub fn with_refill(cap: usize, refill_bps: u64) -> Self {
        Self {
            level: 0,
            cap,
            drift: 0,
            refill_bps,
            tokens: cap as f64,
            last_refill: 0.0,
        }
    }

    /// Бюджет без потолка. Для sans-io тестов per-Link слоя и для делегата
    /// [`crate::resource_session::ResourceLinkContext::on_link_packet`], где
    /// глобальный потолок не рассматривается.
    pub fn unlimited() -> Self {
        Self::new(0)
    }

    /// Снят ли потолок занятости.
    pub fn is_unlimited(&self) -> bool {
        self.cap == 0
    }

    /// Пополнить ведро ставки по монотонным часам `now` (лениво, на access).
    /// No-op при снятой ставке. Токены не превышают `cap` (burst).
    pub fn refill(&mut self, now: f64) {
        if self.refill_bps == 0 {
            return;
        }
        let elapsed = (now - self.last_refill).max(0.0);
        self.tokens = (self.tokens + elapsed * self.refill_bps as f64).min(self.cap as f64);
        self.last_refill = now;
    }

    /// Пустит ли бюджет ещё `bytes` объявленных байт по ОБЕИМ осям: занятость
    /// (`level + bytes <= cap`) И ставка (`tokens >= bytes`). **Не** мутирует;
    /// пополнение — отдельным [`Self::refill`] перед проверкой. Списывает
    /// фактическую дельту карты [`Self::apply_delta`] уже после `route`.
    pub fn can_admit(&self, bytes: usize) -> bool {
        self.occupancy_ok(bytes) && self.rate_ok(bytes)
    }

    fn occupancy_ok(&self, bytes: usize) -> bool {
        self.is_unlimited() || self.level.saturating_add(bytes) <= self.cap
    }

    fn rate_ok(&self, bytes: usize) -> bool {
        self.refill_bps == 0 || self.tokens >= bytes as f64
    }

    /// Применить знаковую дельту объявленных байт (accept растит, сборка/
    /// отмена/таймаут — уменьшают). Насыщается, а не переполняется.
    /// Положительная дельта = новый допуск ⇒ ТРАТИТ токены ставки на ту же
    /// величину; отрицательная (возврат занятости) токены НЕ возвращает —
    /// в этом и состоит накопительный потолок.
    pub fn apply_delta(&mut self, delta: i64) {
        if delta >= 0 {
            self.level = self.level.saturating_add(delta as usize);
            if self.refill_bps != 0 {
                self.tokens = (self.tokens - delta as f64).max(0.0);
            }
        } else {
            self.level = self.level.saturating_sub(delta.unsigned_abs() as usize);
        }
    }

    /// Освободить `bytes` (смерть Link'а целиком — вне пути `route`).
    pub fn release(&mut self, bytes: usize) {
        self.level = self.level.saturating_sub(bytes);
    }

    /// Текущая сумма объявленных байт. O(1); за пик отвечает `fetch_max` по
    /// этому значению на стороне вызывающего.
    pub fn level(&self) -> usize {
        self.level
    }

    /// Потолок занятости (`0` — снят).
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Ставка пополнения, байт/с (`0` — снята).
    pub fn refill_bps(&self) -> u64 {
        self.refill_bps
    }

    /// Текущий остаток токенов ставки (burst-ёмкость = `cap`).
    pub fn tokens(&self) -> f64 {
        self.tokens
    }

    /// Сколько раз `level` расходился с фактом (страж честности поля).
    pub fn drift(&self) -> u64 {
        self.drift
    }

    /// Сверить `level` с фактической суммой по карте. При расхождении —
    /// скорректировать к факту и нарастить `drift`. Возвращает `true`, если
    /// разошлось. Зовётся на `watchdog_tick`, где карта видна целиком.
    pub fn reconcile(&mut self, actual: usize) -> bool {
        if self.level != actual {
            self.level = actual;
            self.drift += 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_admits_everything() {
        let b = GlobalRxBudget::unlimited();
        assert!(b.can_admit(usize::MAX));
        assert!(b.is_unlimited());
    }

    #[test]
    fn cap_admits_up_to_the_edge_and_refuses_past_it() {
        let mut b = GlobalRxBudget::new(1000);
        assert!(b.can_admit(1000));
        b.apply_delta(600);
        assert!(b.can_admit(400), "600 + 400 = 1000 = ровно на краю");
        assert!(!b.can_admit(401), "600 + 401 > 1000");
        b.apply_delta(400);
        assert!(!b.can_admit(1), "бюджет полон");
    }

    #[test]
    fn delta_and_release_are_symmetric_and_saturate() {
        let mut b = GlobalRxBudget::new(1000);
        b.apply_delta(700);
        b.apply_delta(-300);
        assert_eq!(b.level(), 400);
        b.release(1000); // больше, чем есть — насыщение, не паника
        assert_eq!(b.level(), 0);
    }

    #[test]
    fn reconcile_flags_and_corrects_drift() {
        let mut b = GlobalRxBudget::new(1000);
        b.apply_delta(500);
        assert!(!b.reconcile(500), "сошлось — drift не растёт");
        assert_eq!(b.drift(), 0);
        assert!(b.reconcile(480), "разошлось на 20");
        assert_eq!(b.level(), 480, "скорректирован к факту");
        assert_eq!(b.drift(), 1);
    }

    #[test]
    fn refill_disabled_never_touches_rate() {
        // Контрфакт накопительной руки: refill_bps = 0 ⇒ чистое occupancy.
        let mut b = GlobalRxBudget::new(1000); // ставка снята
        for _ in 0..100 {
            assert!(b.can_admit(1000), "занятость свободна — пускает всегда");
            b.apply_delta(1000); // допуск
            b.apply_delta(-1000); // сборка освобождает занятость
        }
        // 100 завершённых передач по 1000 Б прошли — это и есть дыра.
    }

    #[test]
    fn rate_bucket_stops_repeats_even_when_occupancy_is_free() {
        // Ведро: cap = burst = 2000, ставка 100 Б/с. Занятость каждый раз
        // освобождается (сборка), но токены ставки — нет.
        let mut b = GlobalRxBudget::with_refill(2000, 100);
        b.refill(0.0);
        assert!(b.can_admit(1000), "burst свободен");
        b.apply_delta(1000); // токены 2000→1000, занятость 1000
        b.apply_delta(-1000); // сборка: занятость 0, токены ОСТАЛИСЬ 1000
        assert_eq!(b.level(), 0, "занятость освобождена");
        assert_eq!(b.tokens(), 1000.0, "но токены ставки не вернулись");
        b.refill(0.0); // время не прошло — не пополняет
        assert!(b.can_admit(1000), "второй ещё влезает (burst)");
        b.apply_delta(1000);
        b.apply_delta(-1000);
        assert_eq!(b.tokens(), 0.0, "ведро пусто");
        b.refill(0.0);
        assert!(
            !b.can_admit(1000),
            "третий отказан ставкой, хотя занятость 0 — накопительная дыра закрыта"
        );
    }

    #[test]
    fn rate_bucket_refills_over_time_and_resumes() {
        let mut b = GlobalRxBudget::with_refill(2000, 100);
        b.refill(0.0);
        b.apply_delta(2000); // ведро в ноль
        b.apply_delta(-2000);
        assert_eq!(b.tokens(), 0.0);
        b.refill(5.0); // 5 с × 100 Б/с = 500 токенов
        assert_eq!(b.tokens(), 500.0);
        assert!(b.can_admit(500), "пополнилось ровно на 500");
        assert!(!b.can_admit(501), "но не больше");
        b.refill(1_000.0); // много времени — не выше cap (burst)
        assert_eq!(b.tokens(), 2000.0, "потолок ведра = cap");
    }
}
