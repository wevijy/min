//! `A5-OPPORTUNISTIC-HOLD-LIMITS`: входящие, придержанные до привязки
//! отправителя.
//!
//! Приём придерживает сообщение, когда отправителя нечем проверить: его
//! подпись сверяется через `lxmf_source_hash`, а тот выводится из ПОЛНОЙ
//! identity, которой у нас ещё нет. Отпустить придержанное можно только после
//! `PqBundleBound` — тогда сообщение разбирается заново
//! (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`).
//!
//! Раньше это была голая `HashMap<адрес, Vec<u8>>` в `node_loop`, и у неё было
//! три границы, ни одна из которых не называлась вслух:
//!
//! 1. **глубина на отправителя = 1, и лишнее уничтожалось перезаписью.**
//!    `insert` затирал придержанное молча. Число здесь не произвольное:
//!    очередь отправителя к нам (`MAX_BLOCKED_SENDS_PER_PEER`) держит до
//!    восьми и выпускает их ЗАЛПОМ в момент, когда он привязал нас.
//!    Восемь пришедших подряд писем оставляли у нас одно — последнее, то есть
//!    приглашение в группу проигрывало сообщению, которое без него не
//!    открывается;
//! 2. **потолок отправителей 64 без срока годности.** Занявший слот
//!    незнакомец, который так и не покажет визитку, держал его до конца
//!    процесса. Шестьдесят четыре таких — и приём переставал придерживать
//!    ЧТО-ЛИБО от новых собеседников, без единой записи в логе;
//! 3. **отказ был молчалив.** У симметричной очереди отправки отказ считается
//!    и пишется (`QUEUE-1`/`QUEUE-3`), у приёма — нет: ноль в отчёте значил
//!    «не видно», а не «не было».
//!
//! Все три границы теперь названы константами, отказ и срок годности —
//! наблюдаемы, а порядок придержанного сохраняется (Welcome обязан
//! разбираться раньше сообщения, которое им открывается).

use std::collections::HashMap;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

/// Сколько отправителей одновременно могут ждать своего бандла. Каждая запись —
/// расшифрованный LXMF (единицы КБ).
pub const MAX_HELD_SENDERS: usize = 64;

/// Глубина придержанного НА ОДНОГО отправителя.
///
/// Величина не выбрана «с запасом», а взята с другого конца того же провода:
/// `MAX_BLOCKED_SENDS_PER_PEER` = 8 — столько отправитель имеет право держать
/// для нас, пока не сможет нас зашифровать, и все восемь он выпускает разом.
/// Меньше здесь означало бы уничтожать то, что он законно накопил.
pub const MAX_HELD_PER_SENDER: usize = 8;

/// Сколько ждём визитку отправителя, прежде чем признать придержанное
/// потерянным.
///
/// Ждём мы именно визитку: пока о пире не известно ничего, тянуть бандл не с
/// чего (`PqReadiness::Unknown` — нет ни адреса, ни core-ключа). Период
/// собственных визиток по умолчанию — `DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`
/// = 240 с, поэтому срок годности взят в две таких периода: одна потерянная
/// визитка не должна стоить сообщения.
pub const HELD_INBOUND_TTL: Duration = Duration::from_secs(480);

/// Потолок ОДНОГО придержанного сообщения.
///
/// Считать границу картой «отправители × глубина» было бы враньём, пока
/// придерживается только одиночный пакет: у него тело и так ≤ ~470 Б
/// (`ORIGINATOR_WIRE_MAX`). Но то же правило теперь стоит и на
/// Resource-over-Link, а там тело — до `MAX_EFFICIENT_SIZE` = 1 МБ, и
/// «64 × 8» превратилось бы в **512 МБ**, которые вправе занять кто угодно
/// без единой проверенной подписи.
///
/// 8 КБ — это всё, ради чего удержание существует (kp_req, Welcome, Commit,
/// первое app-сообщение группы, первое 1-1 письмо), с запасом; вложение от
/// неизвестного отправителя буферизовать мы не подписывались.
pub const MAX_HELD_WIRE: usize = 8 * 1024;

/// Потолок ВСЕГО придержанного, поверх поштучных капов.
///
/// Без него `MAX_HELD_WIRE × MAX_HELD_SENDERS × MAX_HELD_PER_SENDER` = 4 МБ,
/// и все четыре занимает поток незнакомцев. Мегабайт — это ~2000 первых
/// контактов одиночными пакетами, то есть с многократным запасом над
/// сценой, ради которой очередь заведена.
pub const MAX_HELD_BYTES: usize = 1024 * 1024;

/// Что стало с попыткой придержать. Отличать отказы обязательно: «полна
/// очередь этого отправителя» и «полна карта отправителей» лечатся разным, а
/// одним счётчиком неразличимы (`QUEUE-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldOutcome {
    /// Придержано.
    Held,
    /// Отказ: у этого отправителя уже [`MAX_HELD_PER_SENDER`] придержанных.
    RefusedDepth,
    /// Отказ: карта держит уже [`MAX_HELD_SENDERS`] отправителей, а этот —
    /// новый.
    RefusedSenders,
    /// Отказ: одно сообщение больше [`MAX_HELD_WIRE`] — вложение от
    /// непроверяемого отправителя.
    RefusedTooBig,
    /// Отказ: суммарно придержано уже [`MAX_HELD_BYTES`].
    RefusedBytes,
}

#[derive(Debug)]
struct HeldQueue {
    wires: Vec<Vec<u8>>,
    /// Момент ПЕРВОГО придержанного этого отправителя. Срок годности считается
    /// от него, а не от последнего: иначе поток от одного незнакомца продлевал
    /// бы слот сам себе бесконечно.
    since: Instant,
}

/// Карта придержанных входящих.
#[derive(Debug, Default)]
pub struct HeldInbound {
    by_sender: HashMap<[u8; ADDRESS_LEN], HeldQueue>,
}

impl HeldInbound {
    /// Придержать `wire` от `sender`.
    ///
    /// При переполнении ОТКАЗЫВАЕМ, а не вытесняем — ни на уровне отправителя,
    /// ни на уровне карты. Вытеснение меняло бы уже принятое в работу
    /// сообщение на ещё не принятое, и под потоком незнакомцев приём вырождался
    /// бы в «доходит только последнее».
    pub fn hold(&mut self, sender: [u8; ADDRESS_LEN], wire: Vec<u8>, now: Instant) -> HoldOutcome {
        if wire.len() > MAX_HELD_WIRE {
            return HoldOutcome::RefusedTooBig;
        }
        if self.bytes() + wire.len() > MAX_HELD_BYTES {
            return HoldOutcome::RefusedBytes;
        }
        match self.by_sender.get_mut(&sender) {
            Some(q) => {
                if q.wires.len() >= MAX_HELD_PER_SENDER {
                    return HoldOutcome::RefusedDepth;
                }
                q.wires.push(wire);
                HoldOutcome::Held
            }
            None => {
                if self.by_sender.len() >= MAX_HELD_SENDERS {
                    return HoldOutcome::RefusedSenders;
                }
                self.by_sender.insert(
                    sender,
                    HeldQueue {
                        wires: vec![wire],
                        since: now,
                    },
                );
                HoldOutcome::Held
            }
        }
    }

    /// Забрать всё придержанное от `sender` в порядке поступления.
    pub fn take(&mut self, sender: &[u8; ADDRESS_LEN]) -> Vec<Vec<u8>> {
        self.by_sender
            .remove(sender)
            .map(|q| q.wires)
            .unwrap_or_default()
    }

    /// Отправители, чьи сообщения ждут привязки. Нужны двигателю: пока о пире
    /// не было известно ничего, подтяжку запустить было не с чего, и повторить
    /// попытку обязан кто-то, кроме самого приёма.
    pub fn senders(&self) -> Vec<[u8; ADDRESS_LEN]> {
        self.by_sender.keys().copied().collect()
    }

    /// Выбросить придержанное, чей срок годности вышел. Возвращает
    /// `(отправитель, сколько сообщений выброшено)` — счётчик СООБЩЕНИЙ, а не
    /// отправителей: «истёк один слот» и «истёк один слот с восемью письмами»
    /// иначе неразличимы.
    pub fn expire(&mut self, now: Instant, ttl: Duration) -> Vec<([u8; ADDRESS_LEN], usize)> {
        let dead: Vec<[u8; ADDRESS_LEN]> = self
            .by_sender
            .iter()
            .filter(|(_, q)| now.saturating_duration_since(q.since) >= ttl)
            .map(|(k, _)| *k)
            .collect();
        dead.into_iter()
            .filter_map(|k| self.by_sender.remove(&k).map(|q| (k, q.wires.len())))
            .collect()
    }

    /// Сколько отправителей сейчас в карте.
    pub fn len(&self) -> usize {
        self.by_sender.len()
    }

    /// Сколько байт придержано суммарно. Считается обходом, а не полем-
    /// аккумулятором: карта мала по построению (≤ 64 × 8), а расходящийся
    /// счётчик — это тот же класс ошибок, из-за которого пишется вся эта
    /// единица.
    pub fn bytes(&self) -> usize {
        self.by_sender
            .values()
            .flat_map(|q| q.wires.iter())
            .map(Vec::len)
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_sender.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u8) -> [u8; ADDRESS_LEN] {
        [n; ADDRESS_LEN]
    }

    /// До этого слайса второе письмо от того же незнакомца ЗАТИРАЛО первое
    /// (`insert` по одному ключу), и порядок был обратный смыслу: приглашение
    /// в группу проигрывало сообщению, которое без него не открывается.
    #[test]
    fn a_second_message_no_longer_erases_the_first() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        assert_eq!(
            held.hold(addr(1), b"welcome".to_vec(), t0),
            HoldOutcome::Held
        );
        assert_eq!(
            held.hold(addr(1), b"app-msg".to_vec(), t0),
            HoldOutcome::Held
        );
        assert_eq!(
            held.take(&addr(1)),
            vec![b"welcome".to_vec(), b"app-msg".to_vec()],
            "порядок поступления обязан сохраниться: Welcome разбирается первым"
        );
        assert!(held.is_empty(), "забранное не остаётся в карте");
    }

    /// Залп отправителя — ровно `MAX_BLOCKED_SENDS_PER_PEER`, поэтому влезать
    /// обязаны все восемь, а девятое — осознанный отказ, а не перезапись.
    #[test]
    fn the_whole_senders_burst_fits_and_the_ninth_is_refused() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_PER_SENDER {
            assert_eq!(
                held.hold(addr(1), vec![i as u8], t0),
                HoldOutcome::Held,
                "залп отправителя обязан влезать целиком"
            );
        }
        assert_eq!(held.hold(addr(1), vec![99], t0), HoldOutcome::RefusedDepth);
        let taken = held.take(&addr(1));
        assert_eq!(taken.len(), MAX_HELD_PER_SENDER);
        assert_eq!(taken[0], vec![0], "отказ не тронул уже придержанное");
    }

    /// Контрольная рука к потолку отправителей: он обязан отказывать НОВОМУ,
    /// но не тому, кто уже в карте, — иначе «карта полна» читалось бы как
    /// «приём умер целиком».
    #[test]
    fn the_sender_cap_refuses_a_newcomer_but_not_a_held_one() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_SENDERS {
            assert_eq!(held.hold(addr(i as u8), vec![0], t0), HoldOutcome::Held);
        }
        assert_eq!(
            held.hold(addr(200), vec![0], t0),
            HoldOutcome::RefusedSenders
        );
        assert_eq!(
            held.hold(addr(0), vec![1], t0),
            HoldOutcome::Held,
            "уже придержанный отправитель не должен упираться в потолок КАРТЫ"
        );
        assert_eq!(held.len(), MAX_HELD_SENDERS);
    }

    /// Тот самый тупик: незнакомец, который так и не показал визитку, держал
    /// слот до конца процесса. Шестьдесят четыре таких — и приём переставал
    /// придерживать что-либо от новых собеседников НАВСЕГДА.
    #[test]
    fn a_sender_who_never_shows_up_stops_holding_the_slot() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_SENDERS {
            held.hold(addr(i as u8), vec![0], t0);
        }
        assert_eq!(
            held.hold(addr(200), vec![0], t0),
            HoldOutcome::RefusedSenders,
            "контроль: до срока годности карта действительно полна"
        );

        let expired = held.expire(t0 + HELD_INBOUND_TTL, HELD_INBOUND_TTL);
        assert_eq!(expired.len(), MAX_HELD_SENDERS);
        assert!(held.is_empty());
        assert_eq!(
            held.hold(addr(200), vec![0], t0 + HELD_INBOUND_TTL),
            HoldOutcome::Held,
            "после срока годности приём обязан снова придерживать"
        );
    }

    /// Срок годности считается от ПЕРВОГО придержанного: иначе поток от одного
    /// незнакомца продлевал бы себе слот бесконечно.
    #[test]
    fn the_deadline_is_measured_from_the_first_message_not_the_last() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        held.hold(addr(1), vec![0], t0);
        let late = t0 + HELD_INBOUND_TTL - Duration::from_secs(1);
        held.hold(addr(1), vec![1], late);
        assert!(
            held.expire(late, HELD_INBOUND_TTL).is_empty(),
            "контроль: до срока ничего не выбрасывается"
        );
        let expired = held.expire(t0 + HELD_INBOUND_TTL, HELD_INBOUND_TTL);
        assert_eq!(
            expired,
            vec![(addr(1), 2)],
            "выброшенное считается СООБЩЕНИЯМИ, а не отправителями"
        );
    }

    /// Правило удержания теперь стоит и на Resource-over-Link, а там тело —
    /// до мегабайта. Без поштучного потолка «64 отправителя × 8» означало бы
    /// **512 МБ**, которые вправе занять кто угодно без единой проверенной
    /// подписи.
    #[test]
    fn an_attachment_sized_body_from_a_stranger_is_not_buffered() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        assert_eq!(
            held.hold(addr(1), vec![0u8; MAX_HELD_WIRE + 1], t0),
            HoldOutcome::RefusedTooBig
        );
        assert!(held.is_empty());
        // Контроль: ровно потолок — влезает. Иначе тест мерил бы «не держим
        // ничего», а не «не держим вложения».
        assert_eq!(
            held.hold(addr(1), vec![0u8; MAX_HELD_WIRE], t0),
            HoldOutcome::Held
        );
        assert_eq!(held.bytes(), MAX_HELD_WIRE);
    }

    /// Поштучного потолка мало: `MAX_HELD_WIRE × 64 × 8` = 4 МБ, и все четыре
    /// занимает поток незнакомцев.
    #[test]
    fn the_whole_map_has_a_byte_budget_too() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        let mut n = 0usize;
        for i in 0..MAX_HELD_SENDERS {
            for _ in 0..MAX_HELD_PER_SENDER {
                if held.hold(addr(i as u8), vec![0u8; MAX_HELD_WIRE], t0) == HoldOutcome::Held {
                    n += 1;
                }
            }
        }
        assert!(held.bytes() <= MAX_HELD_BYTES, "бюджет обязан держаться");
        assert_eq!(
            n,
            MAX_HELD_BYTES / MAX_HELD_WIRE,
            "влезть обязано ровно столько, сколько помещается в бюджет"
        );
        assert_eq!(
            held.hold(addr(0), vec![0u8; MAX_HELD_WIRE], t0),
            HoldOutcome::RefusedBytes
        );
    }

    /// Двигателю нужен список тех, по кому подтяжку ещё не с чего было
    /// запустить.
    #[test]
    fn senders_lists_everyone_waiting() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        held.hold(addr(1), vec![0], t0);
        held.hold(addr(2), vec![0], t0);
        let mut got = held.senders();
        got.sort();
        assert_eq!(got, vec![addr(1), addr(2)]);
    }
}
