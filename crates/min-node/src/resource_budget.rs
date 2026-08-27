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

/// Глобальный бюджет объявленных байт входящих Resource'ов узла.
///
/// `cap == 0` — потолок снят (контрфактная рука замера и аварийный тумблер).
/// Дефолт НЕ может быть «снят»: Android живёт на `Config::default()`, и ноль
/// там означал бы «на телефоне защиты нет».
#[derive(Debug, Clone, Copy)]
pub struct GlobalRxBudget {
    level: usize,
    cap: usize,
    drift: u64,
}

impl GlobalRxBudget {
    /// Бюджет с потолком `cap` байт; `0` — без потолка.
    pub fn new(cap: usize) -> Self {
        Self {
            level: 0,
            cap,
            drift: 0,
        }
    }

    /// Бюджет без потолка. Для sans-io тестов per-Link слоя и для делегата
    /// [`crate::resource_session::ResourceLinkContext::on_link_packet`], где
    /// глобальный потолок не рассматривается.
    pub fn unlimited() -> Self {
        Self::new(0)
    }

    /// Снят ли потолок.
    pub fn is_unlimited(&self) -> bool {
        self.cap == 0
    }

    /// Пустит ли бюджет ещё `bytes` объявленных байт. **Не** мутирует —
    /// решение и списание разведены: списывает фактическую дельту карты
    /// [`Self::apply_delta`] уже после `route`, а `can_admit` только гейтит.
    pub fn can_admit(&self, bytes: usize) -> bool {
        self.is_unlimited() || self.level.saturating_add(bytes) <= self.cap
    }

    /// Применить знаковую дельту объявленных байт (accept растит, сборка/
    /// отмена/таймаут — уменьшают). Насыщается, а не переполняется.
    pub fn apply_delta(&mut self, delta: i64) {
        if delta >= 0 {
            self.level = self.level.saturating_add(delta as usize);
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

    /// Потолок (`0` — снят).
    pub fn cap(&self) -> usize {
        self.cap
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
}
