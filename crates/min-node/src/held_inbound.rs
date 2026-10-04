// SPDX-License-Identifier: Apache-2.0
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

/// `HELD-INBOUND-KEYED-ON-UNVERIFIED-SOURCE`: доля карты, доступная
/// отправителям, чей адрес мы **не видели ни в одной визитке**.
///
/// # Зачем доля, а не общий потолок
///
/// Ключ карты — `lxmf.source_hash`, прочитанный из wire'а, чью подпись
/// проверить не удалось (именно поэтому и придерживаем). Значит ключ выбирает
/// **отправитель**, и цена подделки нулевая: замер
/// (`tests/held_inbound_forged_source_flood.rs`) — **64 различных ключа карты
/// от ОДНОГО ключа атакующего**, 64 пакетами, без единой пересчитанной
/// подписи; хватает знать наш адрес, а он в каждой визитке. После этого
/// карта полна на `HELD_INBOUND_TTL` = 480 с, и лог узла сам называет цену:
/// «входящее НЕ придержано — сообщение ПОТЕРЯНО».
///
/// # Что доля защищает, а что нет — честно
///
/// Различитель — **слышали ли мы визитку этого адреса и сходится ли подпись
/// письма с её ключом** ([`sender_knowledge`]). Одного «путь есть» мало
/// (TASK-196): адреса из нашей path table видит любой сосед, и поток писем с
/// такими `source_hash` занимал бы долю известных; восемь подделок на адрес X
/// выбирали бы глубину очереди X. Подпись LXMF — Ed25519 core-ключом, а он в
/// визитке есть, так что подделка под известный адрес требует его закрытого
/// ключа, а письмо с несошедшейся подписью не придерживается вовсе.
///
/// Отправитель, чей адрес нам **вовсе неизвестен**, этой долей не защищён, и
/// защищён быть не может: от анонима его не отличает ничто. Строка лечится
/// в той части, в какой лечится, — поток подделанных `source_hash` больше не
/// съедает слоты тех, чью визитку мы слышали.
pub const MAX_HELD_UNKNOWN_SENDERS: usize = 48;

/// Та же доля для байтового бюджета.
///
/// Одних слотов мало: `hold` проверяет байты ПЕРВЫМ, и на Resource-плече
/// (тело до [`MAX_HELD_WIRE`]) 128 сообщений выбирают весь
/// [`MAX_HELD_BYTES`] раньше, чем кончатся 64 слота. Разделять поэтому надо
/// обе оси, иначе вторая обходит первую.
pub const MAX_HELD_UNKNOWN_BYTES: usize = MAX_HELD_BYTES / 4 * 3;

/// Известен ли нам адрес отправителя — то есть слышали ли мы его визитку.
///
/// Отдельный тип, а не `bool`: у вызывающего рядом стоят другие булевы флаги
/// («придержать», «проверен»), и перепутанный аргумент компилятор не поймал
/// бы (страж, привязанный не к той
/// половине).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderKnowledge {
    /// Путь к адресу есть: визитку этого отправителя мы слышали и проверили.
    /// Не значит «проверен» — PQ-бандла у нас всё ещё нет, потому и держим.
    PathKnown,
    /// Об адресе не известно ничего. Ровно тот случай, в котором ключ карты
    /// выбирает отправитель.
    Unknown,
    /// TASK-196: ключ адреса известен из визитки, а подпись письма с ним не
    /// сходится. Это подделка, и слота она не получает никакого.
    Forged,
}

impl SenderKnowledge {
    /// Потолки, действующие для этого отправителя: `(отправителей, байт)`.
    /// `None` — придерживать нельзя вовсе.
    fn caps(self) -> Option<(usize, usize)> {
        match self {
            SenderKnowledge::PathKnown => Some((MAX_HELD_SENDERS, MAX_HELD_BYTES)),
            SenderKnowledge::Unknown => Some((MAX_HELD_UNKNOWN_SENDERS, MAX_HELD_UNKNOWN_BYTES)),
            SenderKnowledge::Forged => None,
        }
    }
}

/// TASK-196: что мы знаем об отправителе придержанного письма `wire`.
///
/// Путь к `source` есть — подпись письма сверяется с core-ключом из визитки:
/// сошлась — [`SenderKnowledge::PathKnown`], нет — [`SenderKnowledge::Forged`].
/// Адрес тем самым к ключу не привязан (это делает только PQ-бандл), но
/// выбрать чужой известный адрес ключом карты больше нельзя даром.
pub fn sender_knowledge(
    table: &min_path::PathTable,
    source: &[u8; ADDRESS_LEN],
    wire: &[u8],
) -> SenderKnowledge {
    let Some(entry) = table.get(source) else {
        return SenderKnowledge::Unknown;
    };
    let claims_source = wire
        .get(min_lxmf::DESTINATION_LEN..min_lxmf::DESTINATION_LEN + ADDRESS_LEN)
        == Some(&source[..]);
    if claims_source && min_lxmf::verify_signature(wire, &entry.public_identity).is_ok() {
        SenderKnowledge::PathKnown
    } else {
        SenderKnowledge::Forged
    }
}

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
    /// Отказ: подпись не сходится с ключом из визитки адреса
    /// ([`SenderKnowledge::Forged`]).
    RefusedForged,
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
    pub fn hold(
        &mut self,
        sender: [u8; ADDRESS_LEN],
        wire: Vec<u8>,
        now: Instant,
        known: SenderKnowledge,
    ) -> HoldOutcome {
        // `HELD-INBOUND-KEYED-ON-UNVERIFIED-SOURCE`: потолки — не одни на всех.
        // Ключ карты выбирает отправитель, поэтому тому, о чьём адресе не
        // известно ничего, доступна лишь ДОЛЯ обеих осей.
        let Some((sender_cap, byte_cap)) = known.caps() else {
            return HoldOutcome::RefusedForged;
        };
        if wire.len() > MAX_HELD_WIRE {
            return HoldOutcome::RefusedTooBig;
        }
        if self.bytes() + wire.len() > byte_cap {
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
                if self.by_sender.len() >= sender_cap {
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

    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: вернуть очередь отправителя из
    /// долговечного зеркала при подъёме узла.
    ///
    /// Отдельный вход, а не [`Self::hold`] в цикле, по двум причинам, и обе
    /// молчаливые:
    ///
    /// * `hold` датирует слот МОМЕНТОМ ВЫЗОВА — восстановление через него
    ///   дарило бы пережившей рестарт очереди полный срок годности заново, и
    ///   «пережило рестарт» стало бы неотличимо от «живёт вечно, если узел
    ///   перезапускают чаще `HELD_INBOUND_TTL`»;
    /// * отказ `hold` — это событие о ВХОДЯЩЕМ потоке, и вызывающий считает
    ///   его в `note_held_inbound_refused`. Отказ на подъёме входящим потоком
    ///   не является: посчитанный тем же счётчиком, он выдал бы «нас завалили
    ///   незнакомцы» за «спул накопился за прошлые жизни процесса».
    ///
    /// Потолки соблюдаются те же, что на приёме: лишнее ОТБРАСЫВАЕТСЯ, а не
    /// вытесняет уже принятое. Возвращает, сколько сообщений реально легло, —
    /// и это число не для отчёта: им вызывающий усекает зеркало до ровно того
    /// префикса, что оказался в ОЗУ.
    pub fn restore(
        &mut self,
        sender: [u8; ADDRESS_LEN],
        wires: Vec<Vec<u8>>,
        since: Instant,
    ) -> usize {
        if wires.is_empty() || self.by_sender.contains_key(&sender) {
            return 0;
        }
        if self.by_sender.len() >= MAX_HELD_SENDERS {
            return 0;
        }
        // На первой не влезшей записи ОСТАНАВЛИВАЕМСЯ, а не перескакиваем её.
        // Перескок оставил бы подмножество вместо начала, и зеркало стало бы
        // нечем усечь: `held_inbound_trim_sender` умеет «оставить первые N по
        // `id`», а «оставить вот эти пять из восьми» не умеет ни один
        // `DELETE`, которому не передали список.
        //
        // Цена остановки — НЕ отсрочка. Вызывающий усекает зеркало до ровно
        // того префикса, что лёг в ОЗУ, поэтому хвост удаляется НАВСЕГДА, а не
        // ждёт следующего подъёма. Разложим, где это правильно, а где размен:
        //
        // * `kept.len() >= MAX_HELD_PER_SENDER` — отказ структурный и совпадает
        //   с потолком на приёме: сверх восьми этот отправитель и так не имел
        //   бы права придержать. Удалять правильно;
        // * `wire.len() > MAX_HELD_WIRE` — отказ постоянный: эта запись не
        //   поднимется никогда, сколько раз узел ни перезапусти. Удалять её
        //   правильно; мелкие ПОСЛЕ неё — чистая потеря, и она принята ради
        //   того, чтобы остаток оставался префиксом;
        // * бюджет `MAX_HELD_BYTES` исчерпан — отказ ТРАНЗИЕНТНЫЙ и зависит от
        //   порядка загрузки: при меньшем числе отправителей ровно эти записи
        //   влезли бы. Здесь удаление теряет то, что при другой раскладке
        //   уцелело бы.
        //
        // Третий подслучай оставлен как названный размен, а не как дефект:
        // лечение (второй проход по остатку либо порядок загрузки, при котором
        // бюджет тратится предсказуемо) стоит дороже самого исхода, а
        // незамеренным класть его сюда значило бы обменять одно молчаливое
        // свойство на другое.
        let mut budget = MAX_HELD_BYTES.saturating_sub(self.bytes());
        let mut kept: Vec<Vec<u8>> = Vec::new();
        for wire in wires {
            if kept.len() >= MAX_HELD_PER_SENDER || wire.len() > MAX_HELD_WIRE {
                break;
            }
            let Some(left) = budget.checked_sub(wire.len()) else {
                break;
            };
            budget = left;
            kept.push(wire);
        }
        if kept.is_empty() {
            return 0;
        }
        let n = kept.len();
        self.by_sender
            .insert(sender, HeldQueue { wires: kept, since });
        n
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

    /// When `sender`'s first held message came: how long its bundle has
    /// been waited for (TASK-170 (е), the stall that sends the wait on to
    /// the storage node).
    pub fn since(&self, sender: &[u8; ADDRESS_LEN]) -> Option<Instant> {
        self.by_sender.get(sender).map(|q| q.since)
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
            held.hold(addr(1), b"welcome".to_vec(), t0, SenderKnowledge::Unknown),
            HoldOutcome::Held
        );
        assert_eq!(
            held.hold(addr(1), b"app-msg".to_vec(), t0, SenderKnowledge::Unknown),
            HoldOutcome::Held
        );
        assert_eq!(
            held.take(&addr(1)),
            vec![b"welcome".to_vec(), b"app-msg".to_vec()],
            "порядок поступления обязан сохраниться: Welcome разбирается первым"
        );
        assert!(held.is_empty(), "забранное не остаётся в карте");
    }

    /// Подъём соблюдает потолок глубины и возвращает ЧИСЛО легших: им
    /// вызывающий усекает зеркало. Возврат проверяется вместе с содержимым —
    /// `restore`, положивший восемь и сказавший «двенадцать», оставил бы в
    /// зеркале четыре записи, которых нет в ОЗУ.
    #[test]
    fn restore_keeps_a_prefix_and_reports_its_length() {
        let mut held = HeldInbound::default();
        let wires: Vec<Vec<u8>> = (0..MAX_HELD_PER_SENDER + 4)
            .map(|i| vec![i as u8; 4])
            .collect();
        let got = held.restore(addr(1), wires, Instant::now());
        assert_eq!(got, MAX_HELD_PER_SENDER);
        let taken = held.take(&addr(1));
        assert_eq!(taken.len(), got, "сказано одно, положено другое");
        assert_eq!(
            taken[0],
            vec![0u8; 4],
            "уцелеть обязано НАЧАЛО очереди: усечь зеркало можно только по \
             первым `id`, и подмножество вместо префикса нечем описать"
        );
    }

    /// Не влезшее по байтовому бюджету ОБРЫВАЕТ очередь, а не пропускается:
    /// иначе оставленное было бы подмножеством. Контроль — первая запись,
    /// которая влезть обязана.
    #[test]
    fn restore_stops_at_the_first_wire_that_does_not_fit() {
        let mut held = HeldInbound::default();
        let big = vec![0u8; MAX_HELD_WIRE + 1];
        let got = held.restore(
            addr(1),
            vec![b"small".to_vec(), big, b"tail".to_vec()],
            Instant::now(),
        );
        assert_eq!(got, 1, "после негодной записи хвост браться не должен");
        assert_eq!(held.take(&addr(1)), vec![b"small".to_vec()]);
    }

    /// Возраст восстановленной очереди — ЕЁ, а не момента подъёма. Иначе
    /// «пережила рестарт» стало бы неотличимо от «живёт вечно, если узел
    /// перезапускают чаще срока годности».
    #[test]
    fn restore_does_not_reset_the_expiry_clock() {
        let mut held = HeldInbound::default();
        let now = Instant::now();
        let since = now.checked_sub(HELD_INBOUND_TTL).unwrap();
        assert_eq!(held.restore(addr(1), vec![b"old".to_vec()], since), 1);
        let expired = held.expire(now, HELD_INBOUND_TTL);
        assert_eq!(
            expired,
            vec![(addr(1), 1)],
            "восстановленная очередь пережила свой срок — отметка не перенесена"
        );
    }

    /// Залп отправителя — ровно `MAX_BLOCKED_SENDS_PER_PEER`, поэтому влезать
    /// обязаны все восемь, а девятое — осознанный отказ, а не перезапись.
    #[test]
    fn the_whole_senders_burst_fits_and_the_ninth_is_refused() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_PER_SENDER {
            assert_eq!(
                held.hold(addr(1), vec![i as u8], t0, SenderKnowledge::Unknown),
                HoldOutcome::Held,
                "залп отправителя обязан влезать целиком"
            );
        }
        assert_eq!(
            held.hold(addr(1), vec![99], t0, SenderKnowledge::Unknown),
            HoldOutcome::RefusedDepth
        );
        let taken = held.take(&addr(1));
        assert_eq!(taken.len(), MAX_HELD_PER_SENDER);
        assert_eq!(taken[0], vec![0], "отказ не тронул уже придержанное");
    }

    /// Контрольная рука к потолку отправителей: он обязан отказывать НОВОМУ,
    /// но не тому, кто уже в карте, — иначе «карта полна» читалось бы как
    /// «приём умер целиком».
    ///
    /// Плечо `PathKnown` — это потолок КАРТЫ целиком; долю неизвестных
    /// проверяет `tests/held_inbound_forged_source_flood.rs`.
    #[test]
    fn the_sender_cap_refuses_a_newcomer_but_not_a_held_one() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_SENDERS {
            assert_eq!(
                held.hold(addr(i as u8), vec![0], t0, SenderKnowledge::PathKnown),
                HoldOutcome::Held
            );
        }
        assert_eq!(
            held.hold(addr(200), vec![0], t0, SenderKnowledge::PathKnown),
            HoldOutcome::RefusedSenders
        );
        assert_eq!(
            held.hold(addr(0), vec![1], t0, SenderKnowledge::PathKnown),
            HoldOutcome::Held,
            "уже придержанный отправитель не должен упираться в потолок КАРТЫ"
        );
        assert_eq!(held.len(), MAX_HELD_SENDERS);
    }

    /// Тот самый тупик: незнакомец, который так и не показал визитку, держал
    /// слот до конца процесса. Достаточно занять долю незнакомцев — и приём
    /// переставал придерживать что-либо от новых собеседников НАВСЕГДА.
    ///
    /// Рука мерит именно долю неизвестных: доля и есть то, что забивает поток
    /// с подделанным `source_hash`, а срок годности — единственное, что её
    /// освобождает.
    #[test]
    fn a_sender_who_never_shows_up_stops_holding_the_slot() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        for i in 0..MAX_HELD_UNKNOWN_SENDERS {
            held.hold(addr(i as u8), vec![0], t0, SenderKnowledge::Unknown);
        }
        assert_eq!(
            held.hold(addr(200), vec![0], t0, SenderKnowledge::Unknown),
            HoldOutcome::RefusedSenders,
            "контроль: до срока годности доля незнакомцев действительно полна"
        );

        let expired = held.expire(t0 + HELD_INBOUND_TTL, HELD_INBOUND_TTL);
        assert_eq!(expired.len(), MAX_HELD_UNKNOWN_SENDERS);
        assert!(held.is_empty());
        assert_eq!(
            held.hold(
                addr(200),
                vec![0],
                t0 + HELD_INBOUND_TTL,
                SenderKnowledge::Unknown
            ),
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
        held.hold(addr(1), vec![0], t0, SenderKnowledge::Unknown);
        let late = t0 + HELD_INBOUND_TTL - Duration::from_secs(1);
        held.hold(addr(1), vec![1], late, SenderKnowledge::Unknown);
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
            held.hold(
                addr(1),
                vec![0u8; MAX_HELD_WIRE + 1],
                t0,
                SenderKnowledge::Unknown
            ),
            HoldOutcome::RefusedTooBig
        );
        assert!(held.is_empty());
        // Контроль: ровно потолок — влезает. Иначе тест мерил бы «не держим
        // ничего», а не «не держим вложения».
        assert_eq!(
            held.hold(
                addr(1),
                vec![0u8; MAX_HELD_WIRE],
                t0,
                SenderKnowledge::Unknown
            ),
            HoldOutcome::Held
        );
        assert_eq!(held.bytes(), MAX_HELD_WIRE);
    }

    /// Поштучного потолка мало: `MAX_HELD_WIRE × 64 × 8` = 4 МБ заявки против
    /// мегабайта бюджета.
    ///
    /// Плечо `PathKnown` — бюджет КАРТЫ целиком; долю неизвестных (3/4)
    /// проверяет `tests/held_inbound_forged_source_flood.rs`.
    #[test]
    fn the_whole_map_has_a_byte_budget_too() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        let mut n = 0usize;
        for i in 0..MAX_HELD_SENDERS {
            for _ in 0..MAX_HELD_PER_SENDER {
                if held.hold(
                    addr(i as u8),
                    vec![0u8; MAX_HELD_WIRE],
                    t0,
                    SenderKnowledge::PathKnown,
                ) == HoldOutcome::Held
                {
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
            held.hold(
                addr(0),
                vec![0u8; MAX_HELD_WIRE],
                t0,
                SenderKnowledge::PathKnown
            ),
            HoldOutcome::RefusedBytes
        );
    }

    /// Двигателю нужен список тех, по кому подтяжку ещё не с чего было
    /// запустить.
    #[test]
    fn senders_lists_everyone_waiting() {
        let mut held = HeldInbound::default();
        let t0 = Instant::now();
        held.hold(addr(1), vec![0], t0, SenderKnowledge::Unknown);
        held.hold(addr(2), vec![0], t0, SenderKnowledge::Unknown);
        let mut got = held.senders();
        got.sort();
        assert_eq!(got, vec![addr(1), addr(2)]);
    }
}
