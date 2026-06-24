//! Channel receive-машина (slice S2a). Транскрипт `python-rns/RNS/
//! Channel.py` — номера строк в комментариях = реальный upstream-источник.
//!
//! Sans-io: `receive(raw)` — чистая функция состояния (no I/O, no async),
//! возвращает доставленные in-order сообщения (RORO). Python зовёт
//! callbacks из `_run_callbacks`; sans-io отдаёт `Vec` наверх — драйвер
//! диспатчит. Wire-семантика (порядок/дедуп/drop) тождественна; нити и
//! callback-инверсия убраны как Python-артефакт.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::message::{ChannelMessage, RegisterableMessage};
use crate::outlet::{ChannelOutlet, MessageState, PacketId};

/// `Channel.SEQ_MAX` (:278).
pub const SEQ_MAX: u16 = 0xFFFF;
/// `Channel.SEQ_MODULUS` (:279) = `SEQ_MAX + 1`. u32: 0x10000 > u16::MAX.
pub const SEQ_MODULUS: u32 = 0x1_0000;
/// `Channel.WINDOW_MAX` (:261) — глобальный максимум окна; в receive
/// используется для guard-сегмента window-overflow (:428).
pub const WINDOW_MAX: u16 = 48;
/// `Channel.WINDOW` (:242) — стартовое окно (не-slow Link).
pub const WINDOW: u16 = 2;
/// `Channel.WINDOW_MIN` (:245).
pub const WINDOW_MIN: u16 = 2;
/// `Channel.WINDOW_MAX_SLOW` (:251) — потолок окна на slow-Link
/// (S2b non-adaptive: окно так и не повышается до medium/fast — S2c).
pub const WINDOW_MAX_SLOW: u16 = 5;
/// `Channel.WINDOW_FLEXIBILITY` (:276).
pub const WINDOW_FLEXIBILITY: u16 = 4;
/// `Channel.RTT_SLOW` (:271) сек — выше → стартовое окно схлопывается в 1.
pub const RTT_SLOW: f64 = 1.45;
/// `Channel._max_tries` (:294) — после стольких попыток срабатывает
/// retry-exhausted политика.
pub const MAX_TRIES: u32 = 5;
/// `Channel.mdu` (:622): `outlet.mdu - 6` (msgtype+seq+len заголовок
/// Envelope), но не больше `0xFFFF`.
const ENVELOPE_OVERHEAD: usize = 6;

#[derive(Debug, Error)]
pub enum ChannelError {
    /// Envelope-codec (S1, `min-packet`) не распарсил кадр.
    #[error("envelope decode: {0}")]
    EnvelopeDecode(#[from] min_packet::channel::ChannelCodecError),
    /// `msgtype` не зарегистрирован. `Channel.py` ME_NOT_REGISTERED
    /// (:184): весь `_receive` прерывается, пакет дропается (его
    /// sequence НИКОГДА не доставится — может застопорить contiguous-
    /// поток; это характеристика upstream RNS, воспроизведена точно).
    #[error("msgtype {0:#06x} not registered")]
    NotRegistered(u16),
    /// `RegisterableMessage::decode` упал (тело Envelope битое).
    #[error("message decode (msgtype {msgtype:#06x}): {reason}")]
    MessageDecode { msgtype: u16, reason: String },
    /// Регистрация НЕ-системного типа с `MSGTYPE >= 0xF000`
    /// (`Channel._register_message_type` :335-337).
    #[error("msgtype {0:#06x} is system-reserved (>= 0xF000)")]
    SystemReserved(u16),
    /// `send()` при не-готовом окне. `Channel.py` ME_LINK_NOT_READY
    /// (:591): окно заполнено outstanding-пакетами либо outlet не usable.
    #[error("channel not ready to send (window full or outlet unusable)")]
    NotReady,
    /// Упакованное сообщение больше `Channel.mdu`. `Channel.py`
    /// ME_TOO_BIG (:602).
    #[error("packed message {size} > channel mdu {mdu}")]
    TooBig { size: usize, mdu: usize },
}

type DecodeFn = fn(&[u8]) -> Result<Box<dyn ChannelMessage>, ChannelError>;

struct RxEntry {
    sequence: u16,
    message: Box<dyn ChannelMessage>,
}

/// Запись tx_ring: отправленный, ещё не подтверждённый Envelope.
struct TxEnvelope {
    packet_id: PacketId,
    tries: u32,
    /// Дедлайн повтора (sans-io: вычислен от `now`, проверяется в `tick`,
    /// НЕ sleep). `Channel.py` это `packet.receipt.timeout`.
    deadline: Instant,
}

/// Событие, которое `send`/`tick` отдают драйверу (sans-io: вместо
/// python callback-нитей `_run_callbacks`/`receipt`-колбэков). Драйвер
/// (S3 `node_loop`) реагирует: UI-статус, teardown Link и т.п.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelEvent {
    /// Envelope повторно отправлен (`outlet.resend`), окно сжато.
    Retried(PacketId),
    /// retry-бюджет исчерпан, политика = `FailMessageKeepLink`: это
    /// сообщение признано недоставленным, Link жив.
    DeliveryFailed(PacketId),
    /// retry-бюджет исчерпан, политика = `TeardownLink` (python-паритет):
    /// весь Link рвётся (`outlet.timed_out`), tx_ring очищен.
    LinkTimedOut,
}

/// Политика при исчерпании retry-бюджета (`tries >= MAX_TRIES`) для
/// одного envelope. Reference `Channel.py:551-555`: upstream
/// БЕЗУСЛОВНО рвёт весь Link (`_shutdown` + `outlet.timed_out` →
/// `link.teardown`).
///
/// **Развилка с реальным влиянием на UX мессенджера** (выбор — за
/// пользователем, не молча):
/// - [`TeardownLink`](RetryExhaustedAction::TeardownLink) = python-
///   паритет. Одно недоставленное сообщение убивает ВЕСЬ Link → все
///   in-flight сообщения падают, нужен новый handshake. Просто,
///   RNS-совместимо, но «одно плохое сообщение рвёт сессию».
/// - [`FailMessageKeepLink`](RetryExhaustedAction::FailMessageKeepLink):
///   `DeliveryFailed(id)`, дропнуть только этот envelope, Link жив,
///   остальные сообщения продолжают. Лучше UX (Telegram-референс:
///   красный «!» у сообщения, чат жив), но осознанная девиация от
///   RNS-семантики (документируется в IMPROVEMENTS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryExhaustedAction {
    TeardownLink,
    FailMessageKeepLink,
}

/// RNS `Channel` поверх [`ChannelOutlet`]. S2a receive + S2b send/window/
/// retry (sans-io: `tick(now)` вместо watchdog-нити; non-adaptive окно —
/// adaptive RTT-тиры = S2c).
pub struct Channel<O: ChannelOutlet> {
    outlet: O,
    /// `_rx_ring` (:289) — отсортирован по sequence правилом
    /// `_emplace_envelope` (:388-409, wrap-aware).
    rx_ring: VecDeque<RxEntry>,
    /// `_next_rx_sequence` (:292).
    next_rx_sequence: u16,
    /// `_message_factories` (:293): msgtype → конструктор.
    factories: HashMap<u16, DecodeFn>,
    /// `_tx_ring` (:288) — отправленные, не подтверждённые. tx-sequence
    /// монотонна (++mod) → `_emplace_envelope` всегда append'ит
    /// (`push_back`; ordered-insert вырождается).
    tx_ring: VecDeque<TxEnvelope>,
    /// `_next_sequence` (:291).
    next_sequence: u16,
    /// `window`/`window_min`/`window_max`/`window_flexibility`
    /// (:298-307). S2b non-adaptive: `window_max` не растёт до
    /// medium/fast (S2c), но сжимается в retry (:568-571).
    window: u16,
    window_min: u16,
    window_max: u16,
    window_flexibility: u16,
    /// Политика retry-exhausted (см. [`RetryExhaustedAction`]) — выбор
    /// пользователя (UX-развилка), не молчаливый дефолт.
    retry_policy: RetryExhaustedAction,
}

impl<O: ChannelOutlet> Channel<O> {
    /// `Channel.__init__` (:281, :298-307). Окно зависит от RTT outlet'а:
    /// slow-Link (`rtt > RTT_SLOW`) → всё в 1; иначе стартовые
    /// WINDOW/WINDOW_MIN/WINDOW_MAX_SLOW/WINDOW_FLEXIBILITY.
    /// retry-policy по умолчанию = `FailMessageKeepLink` (решение
    /// пользователя 2026-05-17: messenger-UX, goal-референс Telegram —
    /// **осознанная девиация от RNS** `TeardownLink`, см. IMPROVEMENTS
    /// [RNS-C2-S2b-DEV]); python-паритет доступен через
    /// [`with_retry_policy`](Channel::with_retry_policy).
    pub fn new(outlet: O) -> Self {
        let slow = outlet.rtt() > RTT_SLOW;
        let (window, window_min, window_max, window_flexibility) = if slow {
            (1, 1, 1, 1)
        } else {
            (WINDOW, WINDOW_MIN, WINDOW_MAX_SLOW, WINDOW_FLEXIBILITY)
        };
        Self {
            outlet,
            rx_ring: VecDeque::new(),
            next_rx_sequence: 0,
            factories: HashMap::new(),
            tx_ring: VecDeque::new(),
            next_sequence: 0,
            window,
            window_min,
            window_max,
            window_flexibility,
            retry_policy: RetryExhaustedAction::FailMessageKeepLink,
        }
    }

    /// Выбрать [`RetryExhaustedAction`] (UX-развилка — решение
    /// пользователя). Builder-стиль.
    pub fn with_retry_policy(mut self, policy: RetryExhaustedAction) -> Self {
        self.retry_policy = policy;
        self
    }

    /// `self._outlet` (Buffer S4: `channel._outlet.link.rtt`). Также
    /// снимает «поле не используется» в S2a-only сборке честно (а не
    /// `#[allow(dead_code)]`): это документированный seam, не мусор.
    pub fn outlet(&self) -> &O {
        &self.outlet
    }

    pub fn outlet_mut(&mut self) -> &mut O {
        &mut self.outlet
    }

    /// `register_message_type` (:317) — пользовательский тип.
    pub fn register_message_type<T: RegisterableMessage>(&mut self) -> Result<(), ChannelError> {
        self.register_internal::<T>(false)
    }

    /// `_register_message_type(.., is_system_type=True)` (:327) —
    /// системный тип (разрешён `MSGTYPE >= 0xF000`, напр.
    /// `StreamDataMessage` 0xFF00, Buffer S4).
    pub fn register_system_message_type<T: RegisterableMessage>(
        &mut self,
    ) -> Result<(), ChannelError> {
        self.register_internal::<T>(true)
    }

    fn register_internal<T: RegisterableMessage>(
        &mut self,
        is_system: bool,
    ) -> Result<(), ChannelError> {
        // :335-337 — единственная runtime-проверка; subclass и
        // no-arg-конструируемость в Rust гарантирует система типов.
        if T::MSGTYPE >= 0xF000 && !is_system {
            return Err(ChannelError::SystemReserved(T::MSGTYPE));
        }
        // :344 — перерегистрация тихо перезаписывает (как python dict).
        self.factories.insert(T::MSGTYPE, |raw| {
            T::decode(raw).map(|m| Box::new(m) as Box<dyn ChannelMessage>)
        });
        Ok(())
    }

    /// `_receive(raw)` (:421-465). Возвращает доставленные in-order
    /// сообщения (0..N). `Err` = пакет дропнут (severity-mapping:
    /// `NotRegistered`/`MessageDecode` — python LOG_ERROR; stale/dup —
    /// LOG_EXTREME → здесь `Ok(vec![])`, не ошибка протокола).
    pub fn receive(&mut self, raw: &[u8]) -> Result<Vec<Box<dyn ChannelMessage>>, ChannelError> {
        // Envelope.unpack (:180-186): decode + поиск конструктора.
        let env = min_packet::channel::Envelope::from_bytes(raw)?;
        let sequence = env.sequence;
        let decode = *self
            .factories
            .get(&env.msgtype)
            .ok_or(ChannelError::NotRegistered(env.msgtype))?;
        let message = decode(&env.data)?;

        // Window-overflow / stale guard (:427-435). Вход только если
        // sequence «позади» next_rx_sequence (обычный int-compare, как
        // python — sequences 0..0xFFFF).
        if sequence < self.next_rx_sequence {
            let window_overflow =
                ((self.next_rx_sequence as u32 + WINDOW_MAX as u32) % SEQ_MODULUS) as u16;
            if window_overflow < self.next_rx_sequence {
                // +WINDOW_MAX перескочил 0: дроп только в «мёртвой зоне»
                // (window_overflow, next_rx_sequence). seq <= overflow —
                // легитимный wrap-around внутри окна → проваливаемся.
                if sequence > window_overflow {
                    return Ok(vec![]);
                }
            } else {
                // Нет wrap: sequence < next_rx и не в окне → stale, дроп.
                return Ok(vec![]);
            }
        }

        // _emplace_envelope в rx_ring (:388-409): ordered insert + dedup.
        if !self.emplace(sequence, message) {
            return Ok(vec![]); // is_new == False → дубликат, дроп (:439).
        }

        // Contiguous in-order extraction (:443-462). Эквивалент single-
        // pass+nested-rescan: «слить максимальный непрерывный модульный
        // префикс от next_rx_sequence». Кольца крошечные (window <= 48).
        let mut delivered: Vec<Box<dyn ChannelMessage>> = Vec::new();
        while let Some(idx) = self
            .rx_ring
            .iter()
            .position(|e| e.sequence == self.next_rx_sequence)
        {
            let entry = self.rx_ring.remove(idx).expect("idx valid");
            delivered.push(entry.message);
            // (seq + 1) % SEQ_MODULUS == u16 wrapping_add (SEQ_MODULUS
            // = u16::MAX + 1).
            self.next_rx_sequence = self.next_rx_sequence.wrapping_add(1);
        }
        Ok(delivered)
    }

    /// `_emplace_envelope` (:388-409) для rx_ring. `true` = добавлено,
    /// `false` = дубликат sequence. Поддерживает wrap-aware порядок.
    fn emplace(&mut self, sequence: u16, message: Box<dyn ChannelMessage>) -> bool {
        let nrs = self.next_rx_sequence as i32;
        let seq = sequence as i32;
        // SEQ_MAX//2 = 32767 (целочисленное деление, как python `//`).
        let half = (SEQ_MAX as i32) / 2;
        for (i, existing) in self.rx_ring.iter().enumerate() {
            if sequence == existing.sequence {
                return false; // :394-396 дубликат.
            }
            // :398 — insert-before: seq < existing И НЕ (nrs - seq > half).
            // `(nrs-seq) <= half` тождественно python `not (... > ...)`
            // (clippy-clean форма; семантика wrap-aware та же).
            if sequence < existing.sequence && (nrs - seq) <= half {
                self.rx_ring.insert(i, RxEntry { sequence, message });
                return true;
            }
        }
        self.rx_ring.push_back(RxEntry { sequence, message }); // :407
        true
    }

    /// `Channel.mdu` (:612-625): сколько байт доступно сообщению в одном
    /// send (`outlet.mdu - ENVELOPE_OVERHEAD`, cap `0xFFFF`).
    pub fn mdu(&self) -> usize {
        let mdu = self.outlet.mdu().saturating_sub(ENVELOPE_OVERHEAD);
        mdu.min(0xFFFF)
    }

    /// `is_ready_to_send` (:467-486): outlet usable И outstanding
    /// (= размер tx_ring; доставленные оттуда удалены `on_delivered`)
    /// меньше окна.
    pub fn is_ready_to_send(&self) -> bool {
        self.outlet.is_usable() && (self.tx_ring.len() as u16) < self.window
    }

    /// `_get_packet_timeout_time(tries)` (:545-547):
    /// `1.5^(tries-1) * max(rtt*2.5, 0.025) * (len(tx_ring)+1.5)` сек.
    fn packet_timeout(&self, tries: u32) -> Duration {
        let base = (self.outlet.rtt() * 2.5).max(0.025);
        let secs = 1.5_f64.powi(tries as i32 - 1) * base * (self.tx_ring.len() as f64 + 1.5);
        Duration::from_secs_f64(secs)
    }

    /// `send(message)` (:581-610). **Осознанная девиация (не wire):**
    /// python emplace'ит в tx_ring ДО size-check (:595→:601-602) →
    /// при ME_TOO_BIG остаётся orphan-envelope. Мы проверяем размер
    /// ДО мутации состояния — байты на проводе те же, без orphan.
    pub fn send(
        &mut self,
        message: &dyn ChannelMessage,
        now: Instant,
    ) -> Result<PacketId, ChannelError> {
        if !self.is_ready_to_send() {
            return Err(ChannelError::NotReady); // :591 ME_LINK_NOT_READY.
        }
        let data = message.pack();
        let size = ENVELOPE_OVERHEAD + data.len();
        let outlet_mdu = self.outlet.mdu();
        if size > outlet_mdu {
            // :601-602 ME_TOO_BIG (проверка против outlet.mdu, не
            // Channel.mdu — faithful).
            return Err(ChannelError::TooBig {
                size,
                mdu: outlet_mdu,
            });
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1); // (+1)%MOD.
        let raw = min_packet::channel::Envelope {
            msgtype: message.msgtype(),
            sequence,
            data,
        }
        .to_bytes();
        let packet_id = self.outlet.send(&raw);
        // tx-sequence монотонна → append (:407, ordered-insert вырожд.).
        self.tx_ring.push_back(TxEnvelope {
            packet_id,
            tries: 1,      // :605 tries += 1 (с 0).
            deadline: now, // перезапишем ниже (timeout от len с этим env).
        });
        let timeout = self.packet_timeout(1);
        self.tx_ring.back_mut().expect("just pushed").deadline = now + timeout;
        Ok(packet_id)
    }

    /// `_packet_delivered`/`_packet_tx_op(op=true)` (:535-536, :488-528):
    /// убрать envelope из tx_ring, окно растёт (`window < window_max`).
    /// adaptive RTT-rate-tracking = S2c (здесь нет).
    pub fn on_delivered(&mut self, packet_id: PacketId) {
        if let Some(idx) = self.tx_ring.iter().position(|e| e.packet_id == packet_id) {
            self.tx_ring.remove(idx);
            if self.window < self.window_max {
                self.window += 1; // :498-499.
            }
        }
        // не найдено → spurious (:533), игнор.
    }

    /// Sans-io watchdog: проверить дедлайны (вместо python receipt-
    /// callback-нити, :549-579). Возвращает события драйверу.
    pub fn tick(&mut self, now: Instant) -> Vec<ChannelEvent> {
        let mut events = Vec::new();
        // Снимок просроченных id (immutable read до мутаций).
        let expired: Vec<PacketId> = self
            .tx_ring
            .iter()
            .filter(|e| e.deadline <= now)
            .map(|e| e.packet_id)
            .collect();

        for pid in expired {
            let Some(idx) = self.tx_ring.iter().position(|e| e.packet_id == pid) else {
                continue; // уже убран (teardown/доставка) в этом тике.
            };
            // :578 guard — outlet говорит «доставлен» → как доставка.
            if self.outlet.packet_state(pid) == MessageState::Delivered {
                self.tx_ring.remove(idx);
                if self.window < self.window_max {
                    self.window += 1;
                }
                continue;
            }
            let tries = self.tx_ring[idx].tries;
            if tries >= MAX_TRIES {
                // :551-555 retry-бюджет исчерпан → политика-развилка.
                match self.retry_policy {
                    RetryExhaustedAction::TeardownLink => {
                        self.tx_ring.clear(); // _shutdown (:553).
                        self.outlet.timed_out(); // → link.teardown (:554).
                        events.push(ChannelEvent::LinkTimedOut);
                        break; // Link мёртв — дальше не обрабатываем.
                    }
                    RetryExhaustedAction::FailMessageKeepLink => {
                        self.tx_ring.remove(idx);
                        events.push(ChannelEvent::DeliveryFailed(pid));
                        continue;
                    }
                }
            }
            // :557-576 retry: ++tries, resend, новый дедлайн, окно ↓.
            self.tx_ring[idx].tries += 1;
            self.outlet.resend(pid);
            let new_tries = self.tx_ring[idx].tries;
            let timeout = self.packet_timeout(new_tries);
            self.tx_ring[idx].deadline = now + timeout;
            if self.window > self.window_min {
                self.window -= 1; // :563-564.
                if self.window_max > self.window_min + self.window_flexibility {
                    self.window_max -= 1; // :568-569.
                }
            }
            events.push(ChannelEvent::Retried(pid));
        }
        events
    }
}

/// Test-only интроспекция (как S2a-сеттер: тест-каркас, не prod-API).
#[cfg(test)]
impl<O: ChannelOutlet> Channel<O> {
    fn window(&self) -> u16 {
        self.window
    }
    fn window_max(&self) -> u16 {
        self.window_max
    }
    fn tx_len(&self) -> usize {
        self.tx_ring.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::ChannelMessage;
    use crate::outlet::{MessageState, PacketId};
    use core::any::Any;

    /// Минимальный outlet — receive его не зовёт, нужен для `new`.
    struct MockOutlet;
    impl ChannelOutlet for MockOutlet {
        fn send(&mut self, _raw: &[u8]) -> PacketId {
            PacketId(0)
        }
        fn resend(&mut self, _p: PacketId) {}
        fn mdu(&self) -> usize {
            465
        }
        fn rtt(&self) -> f64 {
            0.1
        }
        fn is_usable(&self) -> bool {
            true
        }
        fn packet_state(&self, _p: PacketId) -> MessageState {
            MessageState::New
        }
        fn timed_out(&mut self) {}
    }

    #[derive(Debug)]
    struct TestMsg {
        payload: Vec<u8>,
    }
    impl ChannelMessage for TestMsg {
        fn msgtype(&self) -> u16 {
            0x0042
        }
        fn pack(&self) -> Vec<u8> {
            self.payload.clone()
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
    }
    impl RegisterableMessage for TestMsg {
        const MSGTYPE: u16 = 0x0042;
        fn decode(raw: &[u8]) -> Result<Self, ChannelError> {
            Ok(TestMsg {
                payload: raw.to_vec(),
            })
        }
    }

    /// Системный тип (MSGTYPE >= 0xF000) — для теста гейта.
    #[derive(Debug)]
    struct SysMsg;
    impl ChannelMessage for SysMsg {
        fn msgtype(&self) -> u16 {
            0xFF00
        }
        fn pack(&self) -> Vec<u8> {
            vec![]
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
    }
    impl RegisterableMessage for SysMsg {
        const MSGTYPE: u16 = 0xFF00;
        fn decode(_raw: &[u8]) -> Result<Self, ChannelError> {
            Ok(SysMsg)
        }
    }

    fn frame(sequence: u16, payload: &[u8]) -> Vec<u8> {
        min_packet::channel::Envelope {
            msgtype: 0x0042,
            sequence,
            data: payload.to_vec(),
        }
        .to_bytes()
    }

    fn ch() -> Channel<MockOutlet> {
        let mut c = Channel::new(MockOutlet);
        c.register_message_type::<TestMsg>().unwrap();
        c
    }

    fn payloads(v: Vec<Box<dyn ChannelMessage>>) -> Vec<Vec<u8>> {
        v.into_iter()
            .map(|m| {
                m.as_any()
                    .downcast_ref::<TestMsg>()
                    .unwrap()
                    .payload
                    .clone()
            })
            .collect()
    }

    #[test]
    fn in_order_delivers_immediately() {
        let mut c = ch();
        assert_eq!(
            payloads(c.receive(&frame(0, b"a")).unwrap()),
            vec![b"a".to_vec()]
        );
        assert_eq!(
            payloads(c.receive(&frame(1, b"b")).unwrap()),
            vec![b"b".to_vec()]
        );
        assert_eq!(
            payloads(c.receive(&frame(2, b"c")).unwrap()),
            vec![b"c".to_vec()]
        );
    }

    #[test]
    fn out_of_order_buffers_then_flushes_contiguous() {
        let mut c = ch();
        // seq 1 раньше seq 0 — буферизуется, ничего не доставлено.
        assert!(payloads(c.receive(&frame(1, b"b")).unwrap()).is_empty());
        // приходит 0 — доставляется [0,1] одним contiguous-сливом.
        assert_eq!(
            payloads(c.receive(&frame(0, b"a")).unwrap()),
            vec![b"a".to_vec(), b"b".to_vec()]
        );
    }

    #[test]
    fn gap_stalls_until_filled() {
        let mut c = ch();
        assert_eq!(
            payloads(c.receive(&frame(0, b"0")).unwrap()),
            vec![b"0".to_vec()]
        );
        assert!(payloads(c.receive(&frame(2, b"2")).unwrap()).is_empty());
        assert!(payloads(c.receive(&frame(3, b"3")).unwrap()).is_empty());
        // дыра seq=1 закрыта → слив [1,2,3].
        assert_eq!(
            payloads(c.receive(&frame(1, b"1")).unwrap()),
            vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec()]
        );
    }

    #[test]
    fn duplicate_sequence_dropped() {
        let mut c = ch();
        assert_eq!(
            payloads(c.receive(&frame(0, b"x")).unwrap()),
            vec![b"x".to_vec()]
        );
        // повтор seq=0 → is_new False → drop (пусто, не ошибка).
        assert!(c.receive(&frame(0, b"x-dup")).unwrap().is_empty());
        // буферизованный дубликат тоже: 2 пришёл, повтор 2 — drop.
        assert!(c.receive(&frame(2, b"2")).unwrap().is_empty());
        assert!(c.receive(&frame(2, b"2-dup")).unwrap().is_empty());
    }

    #[test]
    fn stale_sequence_no_wrap_dropped() {
        let mut c = ch();
        // Продвигаем next_rx_sequence до 5.
        for s in 0..5 {
            c.receive(&frame(s, b"x")).unwrap();
        }
        // seq=2 < 5; window_overflow=(5+48)%65536=53 >= 5 → else → drop.
        assert!(c.receive(&frame(2, b"stale")).unwrap().is_empty());
        // следующий ожидаемый (5) всё ещё доставляется нормально.
        assert_eq!(
            payloads(c.receive(&frame(5, b"ok")).unwrap()),
            vec![b"ok".to_vec()]
        );
    }

    #[test]
    fn emplace_orders_arbitrary_arrival() {
        let mut c = ch();
        // приход 3,1,2,0 — финальная доставка строго [0,1,2,3].
        assert!(c.receive(&frame(3, b"3")).unwrap().is_empty());
        assert!(c.receive(&frame(1, b"1")).unwrap().is_empty());
        assert!(c.receive(&frame(2, b"2")).unwrap().is_empty());
        assert_eq!(
            payloads(c.receive(&frame(0, b"0")).unwrap()),
            vec![b"0".to_vec(), b"1".to_vec(), b"2".to_vec(), b"3".to_vec()]
        );
    }

    #[test]
    fn unregistered_msgtype_is_error_and_dropped() {
        let mut c = Channel::new(MockOutlet); // без register
        let err = c.receive(&frame(0, b"x")).unwrap_err();
        assert!(matches!(err, ChannelError::NotRegistered(0x0042)));
    }

    #[test]
    fn system_reserved_msgtype_gate() {
        let mut c = Channel::new(MockOutlet);
        // не-системная регистрация >= 0xF000 → SystemReserved.
        assert!(matches!(
            c.register_message_type::<SysMsg>().unwrap_err(),
            ChannelError::SystemReserved(0xFF00)
        ));
        // системная регистрация того же типа — ок.
        assert!(c.register_system_message_type::<SysMsg>().is_ok());
    }

    #[test]
    fn wrap_around_contiguous_across_zero() {
        let mut c = ch();
        // Доводим next_rx_sequence до 0xFFFF, доставляя 0..=0xFFFE будет
        // 65535 итераций — дорого, но детерминированно и проверяет
        // именно wrap (SEQ_MODULUS). Делаем компактно через loop.
        for s in 0..=0xFFFEu16 {
            c.receive(&frame(s, b"x")).unwrap();
        }
        // next_rx_sequence сейчас 0xFFFF. Принять 0xFFFF → доставка,
        // next wrap-ает в 0.
        assert_eq!(
            payloads(c.receive(&frame(0xFFFF, b"max")).unwrap()),
            vec![b"max".to_vec()]
        );
        // seq=0 теперь «следующий» (wrap), не stale → доставляется.
        assert_eq!(
            payloads(c.receive(&frame(0, b"wrap0")).unwrap()),
            vec![b"wrap0".to_vec()]
        );
        assert_eq!(
            payloads(c.receive(&frame(1, b"wrap1")).unwrap()),
            vec![b"wrap1".to_vec()]
        );
    }

    // ───────────────────────── S2b: send / window / retry ─────────────

    use std::time::{Duration, Instant};

    /// Outlet с уникальными PacketId, записью resend/timed_out/raw и
    /// форсируемым packet_state (для :578-guard теста).
    struct SeqOutlet {
        next: u64,
        rtt: f64,
        mdu: usize,
        usable: bool,
        resent: Vec<PacketId>,
        timed_out: bool,
        sent_raw: Vec<Vec<u8>>,
        forced: Option<(PacketId, MessageState)>,
    }
    impl SeqOutlet {
        fn new() -> Self {
            Self {
                next: 1,
                rtt: 0.1,
                mdu: 465,
                usable: true,
                resent: Vec::new(),
                timed_out: false,
                sent_raw: Vec::new(),
                forced: None,
            }
        }
    }
    impl ChannelOutlet for SeqOutlet {
        fn send(&mut self, raw: &[u8]) -> PacketId {
            let id = PacketId(self.next);
            self.next += 1;
            self.sent_raw.push(raw.to_vec());
            id
        }
        fn resend(&mut self, p: PacketId) {
            self.resent.push(p);
        }
        fn mdu(&self) -> usize {
            self.mdu
        }
        fn rtt(&self) -> f64 {
            self.rtt
        }
        fn is_usable(&self) -> bool {
            self.usable
        }
        fn packet_state(&self, p: PacketId) -> MessageState {
            match self.forced {
                Some((fp, st)) if fp == p => st,
                _ => MessageState::New,
            }
        }
        fn timed_out(&mut self) {
            self.timed_out = true;
        }
    }

    fn msg(payload: &[u8]) -> TestMsg {
        TestMsg {
            payload: payload.to_vec(),
        }
    }

    /// Принудительно «просрочить» всё: now далеко в будущем.
    fn far(t0: Instant, n: u64) -> Instant {
        t0 + Duration::from_secs(1_000_000 * (n + 1))
    }

    #[test]
    fn s2b_send_returns_unique_ids_and_advances_sequence() {
        let mut c = Channel::new(SeqOutlet::new());
        let t0 = Instant::now();
        let a = c.send(&msg(b"a"), t0).unwrap();
        let b = c.send(&msg(b"b"), t0).unwrap();
        assert_ne!(a, b);
        // sequence закодирован в Envelope: raw[2..4] BE.
        let s0 = u16::from_be_bytes([c.outlet().sent_raw[0][2], c.outlet().sent_raw[0][3]]);
        let s1 = u16::from_be_bytes([c.outlet().sent_raw[1][2], c.outlet().sent_raw[1][3]]);
        assert_eq!((s0, s1), (0, 1));
    }

    #[test]
    fn s2b_window_blocks_when_full() {
        let mut c = Channel::new(SeqOutlet::new()); // non-slow → window=2.
        let t0 = Instant::now();
        c.send(&msg(b"1"), t0).unwrap();
        c.send(&msg(b"2"), t0).unwrap();
        assert!(matches!(
            c.send(&msg(b"3"), t0).unwrap_err(),
            ChannelError::NotReady
        ));
    }

    #[test]
    fn s2b_delivered_grows_window_and_frees_slot() {
        let mut c = Channel::new(SeqOutlet::new());
        let t0 = Instant::now();
        let a = c.send(&msg(b"1"), t0).unwrap();
        c.send(&msg(b"2"), t0).unwrap(); // ring full (window=2).
        assert!(c.send(&msg(b"3"), t0).is_err());
        c.on_delivered(a); // -1 из ring, window 2→3.
        assert_eq!(c.window(), 3);
        assert_eq!(c.tx_len(), 1);
        c.send(&msg(b"3"), t0).unwrap(); // снова есть место.
    }

    #[test]
    fn s2b_too_big_rejected_without_sequence_burn() {
        let mut o = SeqOutlet::new();
        o.mdu = 20;
        let mut c = Channel::new(o);
        let t0 = Instant::now();
        let err = c.send(&msg(&[0u8; 100]), t0).unwrap_err();
        assert!(matches!(err, ChannelError::TooBig { size: 106, mdu: 20 }));
        // Осознанная девиация: НЕ сожжён sequence и нет orphan —
        // следующий валидный send имеет sequence 0.
        c.send(&msg(b"ok"), t0).unwrap();
        let s = u16::from_be_bytes([c.outlet().sent_raw[0][2], c.outlet().sent_raw[0][3]]);
        assert_eq!(s, 0);
        assert_eq!(c.tx_len(), 1);
    }

    #[test]
    fn s2b_slow_link_window_is_one() {
        let mut o = SeqOutlet::new();
        o.rtt = 2.0; // > RTT_SLOW (1.45) → окно схлопывается в 1.
        let mut c = Channel::new(o);
        let t0 = Instant::now();
        c.send(&msg(b"1"), t0).unwrap();
        assert_eq!(c.window(), 1);
        assert!(matches!(
            c.send(&msg(b"2"), t0).unwrap_err(),
            ChannelError::NotReady
        ));
    }

    #[test]
    fn s2b_tick_before_deadline_is_noop() {
        let mut c = Channel::new(SeqOutlet::new());
        let t0 = Instant::now();
        c.send(&msg(b"x"), t0).unwrap();
        assert!(c.tick(t0).is_empty()); // дедлайн в будущем.
        assert!(c.outlet().resent.is_empty());
    }

    #[test]
    fn s2b_tick_retries_resends_and_shrinks_window() {
        let mut c = Channel::new(SeqOutlet::new());
        let t0 = Instant::now();
        let a = c.send(&msg(b"a"), t0).unwrap();
        let b = c.send(&msg(b"b"), t0).unwrap();
        c.on_delivered(a); // window 2→3, ring=[b].
        assert_eq!(c.window(), 3);
        let ev = c.tick(far(t0, 0)); // b просрочен → retry.
        assert_eq!(ev, vec![ChannelEvent::Retried(b)]);
        assert_eq!(c.outlet().resent, vec![b]);
        assert_eq!(c.window(), 2); // 3>window_min(2) → ↓.
        assert_eq!(c.window_max(), 5); // 5 > 2+4 не выполнено → без ↓.
        assert_eq!(c.tx_len(), 1); // b остался (retried, не удалён).
    }

    #[test]
    fn s2b_tick_treats_outlet_delivered_as_delivery() {
        // :578 guard — outlet рапортует Delivered к тику дедлайна.
        let mut c = Channel::new(SeqOutlet::new());
        let t0 = Instant::now();
        let a = c.send(&msg(b"a"), t0).unwrap();
        c.outlet_mut().forced = Some((a, MessageState::Delivered));
        let ev = c.tick(far(t0, 0));
        assert!(ev.is_empty()); // как доставка — без события (python silent).
        assert_eq!(c.tx_len(), 0);
        assert_eq!(c.window(), 3); // выросло как on_delivered.
        assert!(c.outlet().resent.is_empty()); // НЕ переотправлен.
    }

    /// Прогнать envelope до исчерпания retry-бюджета (tries → MAX_TRIES).
    fn drive_to_exhaustion(c: &mut Channel<SeqOutlet>, t0: Instant) -> Vec<ChannelEvent> {
        // send: tries=1. Нужно MAX_TRIES-1 retry'ев, затем тик-исчерпание.
        for i in 0..(MAX_TRIES - 1) {
            let ev = c.tick(far(t0, i as u64));
            assert!(matches!(ev.as_slice(), [ChannelEvent::Retried(_)]));
        }
        c.tick(far(t0, MAX_TRIES as u64)) // tries >= MAX_TRIES → политика.
    }

    #[test]
    fn s2b_teardown_policy_on_exhaustion() {
        let mut c =
            Channel::new(SeqOutlet::new()).with_retry_policy(RetryExhaustedAction::TeardownLink);
        let t0 = Instant::now();
        c.send(&msg(b"a"), t0).unwrap();
        let ev = drive_to_exhaustion(&mut c, t0);
        assert_eq!(ev, vec![ChannelEvent::LinkTimedOut]);
        assert_eq!(c.tx_len(), 0); // _shutdown очистил ring.
        assert!(c.outlet().timed_out); // → link.teardown.
    }

    #[test]
    fn s2b_fail_message_keep_link_policy_on_exhaustion() {
        let mut c = Channel::new(SeqOutlet::new())
            .with_retry_policy(RetryExhaustedAction::FailMessageKeepLink);
        let t0 = Instant::now();
        let a = c.send(&msg(b"a"), t0).unwrap();
        let ev = drive_to_exhaustion(&mut c, t0);
        assert_eq!(ev, vec![ChannelEvent::DeliveryFailed(a)]);
        assert_eq!(c.tx_len(), 0); // только этот envelope убран.
        assert!(!c.outlet().timed_out); // Link ЖИВ.
        assert!(c.is_ready_to_send()); // можно слать дальше.
    }

    #[test]
    fn s2b_default_policy_is_fail_message_keep_link() {
        // Решение пользователя 2026-05-17: дефолт new() = keep-link
        // (девиация от RNS TeardownLink). Лочим, чтобы не «съехало».
        let mut c = Channel::new(SeqOutlet::new()); // БЕЗ with_retry_policy.
        let t0 = Instant::now();
        let a = c.send(&msg(b"a"), t0).unwrap();
        let ev = drive_to_exhaustion(&mut c, t0);
        assert_eq!(ev, vec![ChannelEvent::DeliveryFailed(a)]);
        assert!(!c.outlet().timed_out, "дефолт НЕ должен рвать Link");
    }
}
