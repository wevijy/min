//! Channel receive-машина (slice S2a). Транскрипт `python-rns/RNS/
//! Channel.py` — номера строк в комментариях = реальный upstream-источник.
//!
//! Sans-io: `receive(raw)` — чистая функция состояния (no I/O, no async),
//! возвращает доставленные in-order сообщения (RORO). Python зовёт
//! callbacks из `_run_callbacks`; sans-io отдаёт `Vec` наверх — драйвер
//! диспатчит. Wire-семантика (порядок/дедуп/drop) тождественна; нити и
//! callback-инверсия убраны как Python-артефакт.

use std::collections::{HashMap, VecDeque};

use thiserror::Error;

use crate::message::{ChannelMessage, RegisterableMessage};
use crate::outlet::ChannelOutlet;

/// `Channel.SEQ_MAX` (:278).
pub const SEQ_MAX: u16 = 0xFFFF;
/// `Channel.SEQ_MODULUS` (:279) = `SEQ_MAX + 1`. u32: 0x10000 > u16::MAX.
pub const SEQ_MODULUS: u32 = 0x1_0000;
/// `Channel.WINDOW_MAX` (:261) — глобальный максимум окна; в receive
/// используется для guard-сегмента window-overflow (:428).
pub const WINDOW_MAX: u16 = 48;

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
}

type DecodeFn = fn(&[u8]) -> Result<Box<dyn ChannelMessage>, ChannelError>;

struct RxEntry {
    sequence: u16,
    message: Box<dyn ChannelMessage>,
}

/// RNS `Channel` поверх [`ChannelOutlet`]. S2a — receive-сторона.
///
/// `outlet` хранится (faithful к `Channel.__init__(self, outlet)`;
/// Buffer-слой S4 читает `_outlet`), но receive-путь его не вызывает.
pub struct Channel<O: ChannelOutlet> {
    outlet: O,
    /// `_rx_ring` (:289) — отсортирован по sequence правилом
    /// `_emplace_envelope` (:388-409, wrap-aware).
    rx_ring: VecDeque<RxEntry>,
    /// `_next_rx_sequence` (:292).
    next_rx_sequence: u16,
    /// `_message_factories` (:293): msgtype → конструктор.
    factories: HashMap<u16, DecodeFn>,
}

impl<O: ChannelOutlet> Channel<O> {
    /// `Channel.__init__` (:281). Окно/ring/seq в стартовом состоянии;
    /// window-поля — S2b (send-сторона), здесь не нужны.
    pub fn new(outlet: O) -> Self {
        Self {
            outlet,
            rx_ring: VecDeque::new(),
            next_rx_sequence: 0,
            factories: HashMap::new(),
        }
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
    pub fn register_message_type<T: RegisterableMessage>(
        &mut self,
    ) -> Result<(), ChannelError> {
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
    pub fn receive(
        &mut self,
        raw: &[u8],
    ) -> Result<Vec<Box<dyn ChannelMessage>>, ChannelError> {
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
            let window_overflow = ((self.next_rx_sequence as u32
                + WINDOW_MAX as u32)
                % SEQ_MODULUS) as u16;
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
            .map(|m| m.as_any().downcast_ref::<TestMsg>().unwrap().payload.clone())
            .collect()
    }

    #[test]
    fn in_order_delivers_immediately() {
        let mut c = ch();
        assert_eq!(payloads(c.receive(&frame(0, b"a")).unwrap()), vec![b"a".to_vec()]);
        assert_eq!(payloads(c.receive(&frame(1, b"b")).unwrap()), vec![b"b".to_vec()]);
        assert_eq!(payloads(c.receive(&frame(2, b"c")).unwrap()), vec![b"c".to_vec()]);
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
        assert_eq!(payloads(c.receive(&frame(0, b"0")).unwrap()), vec![b"0".to_vec()]);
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
        assert_eq!(payloads(c.receive(&frame(0, b"x")).unwrap()), vec![b"x".to_vec()]);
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
        assert_eq!(payloads(c.receive(&frame(5, b"ok")).unwrap()), vec![b"ok".to_vec()]);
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
        assert_eq!(payloads(c.receive(&frame(0, b"wrap0")).unwrap()), vec![b"wrap0".to_vec()]);
        assert_eq!(payloads(c.receive(&frame(1, b"wrap1")).unwrap()), vec![b"wrap1".to_vec()]);
    }
}
