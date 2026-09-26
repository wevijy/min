// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-ABSENT`, слой 2: состояние соседней propagation-ноды.
//!
//! Слой 1 ([`crate::config::PropagationConfig::peers`]) даёт сырой список
//! оператора. Здесь он превращается в таблицу, которую можно опрашивать: кто
//! сосед, отвечал ли он в последний раз, и когда к нему идти снова.
//!
//! Pure logic: ни сокетов, ни tokio, ни часов внутри. Время приходит
//! аргументом `now_ms` — той же осью, которой пользуется остальной узел
//! (`min_store::now_ms()`), и под `Clock::virtual_paused` сравнение остаётся
//! между одними часами.
//!
//! # Пир не выбывает из списка НИКОГДА, и это следствие решения автора
//!
//! У эталона есть `MAX_UNREACHABLE` (14 суток, `LXMPeer.py:39`), по истечении
//! которых пир удаляется. Но удаление там стоит под явным условием
//! **`if not peer_id in self.static_peers`** (`LXMRouter.py:2034-2035`): пира,
//! вписанного оператором руками, эталон не выбрасывает ни при какой
//! недостижимости. Он выбрасывает только НАБРАННЫХ автопирингом — то есть
//! ровно ту половину, которой у нас по решению автора 2026-09-03 нет.
//!
//! Поэтому аналога `MAX_UNREACHABLE` здесь нет и заводить его нельзя: при
//! списке-от-оператора он не гейтил бы ничего и был бы надгробием. Удаление
//! пира из таблицы — правка `config.toml`, а не таймер. Единственное, что
//! делает недостижимость, — разводит попытки во времени
//! ([`backoff_ms`]).
//!
//! Различитель, если это когда-нибудь станет неверно: появится источник пиров,
//! отличный от конфига. Тогда вернётся и вопрос о сроке жизни записи.
//!
//! # Чего здесь нет намеренно
//!
//! - **`peering_key` / `peering_cost`** — PoW-ключ, которым эталон ограничивает
//!   автопиринг (`LXMPeer.py:227-265`). Ограничивать список, набранный руками,
//!   работой незачем: допуск задан тем, что оператор вписал строку.
//! - **`max_peers`** — защита от автонабора, см. докблок поля `peers`.
//! - **`unhandled_messages` / `peer_distribution`** — очередь «что этому пиру
//!   ещё не отдано». Это слой 3 (сам синк), и он упирается в блокеры, названные
//!   в строке бэклога: направления «узел→узел» на проводе нет ни одного, а
//!   второго слоя дедупа (`locally_processed_transient_ids`) нет вовсе.

use min_identity::{Destination, PublicIdentity, ADDRESS_LEN};

/// App name of a propagation node's destination. With [`PROPAGATION_ASPECT`]
/// it is the pair a node builds its own `my_propagation_dest` from, and the one
/// the reference uses to recompute a peer's address from its identity
/// (`LXMRouter.py:2098,2149`).
pub const LXMF_APP_NAME: &str = "lxmf";

/// Aspect of a propagation node's destination, see [`LXMF_APP_NAME`].
pub const PROPAGATION_ASPECT: &str = "propagation";

/// Aspect of a node's own delivery destination (`my_lxmf_dest`), see
/// [`LXMF_APP_NAME`].
pub const DELIVERY_ASPECT: &str = "delivery";

/// `PROP-PEER-KEY-FROM-BUNDLE`: the `lxmf.propagation` address of a proved
/// identity.
///
/// `None` for a core-only identity: without the ML-DSA key its hash is not an
/// address ([`PublicIdentity::hash`]), and an address recomputed from it would
/// name nobody. Such an identity has to be proved by part A of its bundle
/// first.
pub fn propagation_dest_of(identity: &PublicIdentity) -> Option<[u8; ADDRESS_LEN]> {
    if !identity.is_pq_bound() {
        return None;
    }
    Destination::single_input(identity, LXMF_APP_NAME, &[PROPAGATION_ASPECT])
        .ok()
        .map(|d| d.hash)
}

/// What an incoming node is to this table, judged by the identity it proved
/// (`PROP-PEER-KEY-FROM-BUNDLE`, side B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAdmission {
    /// Its propagation address, recomputed from its keys, is on the list.
    Peer([u8; ADDRESS_LEN]),
    /// Proved, but its propagation address is not on the list.
    NotListed([u8; ADDRESS_LEN]),
    /// Core-only: there is no address to recompute until part A binds it.
    Unproved,
}

/// Шаг разведения попыток после каждого подряд идущего отказа.
///
/// Паритет с эталоном: `LXMPeer.SYNC_BACKOFF_STEP = 12*60` секунд
/// (`LXMPeer.py:45`), рост линейный — `sync_backoff += STEP` на каждый
/// неудавшийся Link (`LXMPeer.py:321-322`), сброс в ноль при успехе
/// (`LXMPeer.py:330`).
pub const PEER_SYNC_BACKOFF_STEP_MS: u64 = 12 * 60 * 1_000;

/// Потолок интервала между попытками. **У эталона потолка нет** — там
/// линейный рост ничем не ограничен.
///
/// # Почему потолок появился именно у нас
///
/// Он появился вместе с решением «пиры только из конфига». Без потолка
/// линейный рост — это и есть механизм отставки: пир, лежавший сутки,
/// опрашивается дальше раз в сутки, и вернувшегося соседа узел замечает через
/// сутки. У эталона это терпимо, потому что там недостижимый пир в конце
/// концов удаляется (`MAX_UNREACHABLE`); у нас он не удаляется никогда, и
/// неограниченный рост означал бы тихую вечную ссылку вместо отставки.
///
/// Цена потолка — одна попытка Link в час на пира. Список пиров написан руками
/// и потому мал, так что цена не масштабируется; при автопиринге, где список
/// растёт сам, тот же потолок был бы неверен.
///
/// **Число выбрано под свойство, а не снято прибором:** свойство — «время
/// заметить вернувшегося соседа ограничено сверху», и оно верно при любом
/// конечном потолке. Конкретный час опровергается наблюдением оператора
/// «сосед вернулся, а очередь стояла дольше, чем терпимо»; прибора, который
/// назвал бы терпимое, сегодня нет.
pub const PEER_SYNC_BACKOFF_MAX_MS: u64 = 60 * 60 * 1_000;

/// Через сколько идти к пиру после `consecutive_failures` отказов подряд.
///
/// `0` отказов — идти немедленно: это либо новый пир, либо только что
/// ответивший.
pub fn backoff_ms(consecutive_failures: u32) -> u64 {
    u64::from(consecutive_failures)
        .saturating_mul(PEER_SYNC_BACKOFF_STEP_MS)
        .min(PEER_SYNC_BACKOFF_MAX_MS)
}

/// Что узел помнит про соседнюю propagation-ноду.
///
/// Поля закрыты не из вкуса: `next_attempt_ms` — производная от
/// `consecutive_failures`, и пересчитывается она ровно в двух переходах
/// ([`PropPeer::record_reachable`] / [`PropPeer::record_unreachable`]).
/// Открытое поле позволило бы сдвинуть срок, не тронув счётчик, и тогда
/// «сколько раз подряд не ответил» перестало бы отвечать за «когда пойдём».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropPeer {
    dest_hash: [u8; ADDRESS_LEN],
    alive: bool,
    last_heard_ms: Option<u64>,
    consecutive_failures: u32,
    next_attempt_ms: u64,
    serving: bool,
}

impl PropPeer {
    /// Новый пир: ещё ни разу не слышан, идти к нему можно немедленно.
    ///
    /// `alive = false`, а не `true`: «не проверяли» и «отвечает» — разные
    /// вещи, и оптимистичный старт соврал бы оператору в первом же отчёте.
    pub fn new(dest_hash: [u8; ADDRESS_LEN]) -> Self {
        Self {
            dest_hash,
            alive: false,
            last_heard_ms: None,
            consecutive_failures: 0,
            next_attempt_ms: 0,
            // Пока визитка не пришла, пир считается работающим: иначе узел,
            // поднятый раньше соседа, не пошёл бы к нему никогда, а «не
            // объявлял себя выключенным» и «объявил себя выключенным» —
            // разные вещи.
            serving: true,
        }
    }

    /// Destination-hash пира — то, куда к нему дозваниваться.
    pub fn dest_hash(&self) -> &[u8; ADDRESS_LEN] {
        &self.dest_hash
    }

    /// Отвечал ли пир в последнюю попытку. `false` у нового пира означает
    /// «не проверяли», а не «лежит»; различает их [`Self::last_heard_ms`].
    pub fn is_alive(&self) -> bool {
        self.alive
    }

    /// Когда пир отвечал в последний раз. `None` — не отвечал ни разу за всё
    /// время жизни таблицы.
    pub fn last_heard_ms(&self) -> Option<u64> {
        self.last_heard_ms
    }

    /// Сколько отказов подряд. Это и есть счётчик недостижимости: он гейтит
    /// [`Self::next_attempt_ms`], а не срок жизни записи — из списка оператора
    /// пир не выбывает (см. шапку модуля).
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Не раньше какого момента идти к пиру снова.
    pub fn next_attempt_ms(&self) -> u64 {
        self.next_attempt_ms
    }

    /// Пора ли идти к пиру.
    pub fn is_due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_attempt_ms
    }

    /// Пир ответил: backoff снимается целиком, следующая попытка не отложена.
    pub fn record_reachable(&mut self, now_ms: u64) {
        self.alive = true;
        self.last_heard_ms = Some(now_ms);
        self.consecutive_failures = 0;
        self.next_attempt_ms = now_ms;
    }

    /// Пир не ответил: счётчик растёт, следующая попытка отодвигается на
    /// [`backoff_ms`] от текущего момента.
    pub fn record_unreachable(&mut self, now_ms: u64) {
        self.alive = false;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.next_attempt_ms = now_ms.saturating_add(backoff_ms(self.consecutive_failures));
    }

    /// `PROP-PEER-SYNC-DRIVER`: пир ответил `Throttled` — «слишком частишь».
    ///
    /// Третий переход, меняющий [`Self::next_attempt_ms`], и он намеренно НЕ
    /// трогает [`Self::consecutive_failures`]: пир ответил, то есть достижим,
    /// и счётчик недостижимости здесь соврал бы. Пауза — паритет
    /// `PN_STAMP_THROTTLE` (`LXMRouter.py:60`, реакция `LXMPeer.py:417-421`),
    /// и она не про этот конверт, а про этот момент.
    pub fn record_throttled(&mut self, now_ms: u64, pause_ms: u64) {
        self.alive = true;
        self.last_heard_ms = Some(now_ms);
        self.consecutive_failures = 0;
        self.next_attempt_ms = now_ms.saturating_add(pause_ms);
    }

    /// Шаг 9 плана: пришла визитка пира (announce его `lxmf.propagation`).
    ///
    /// Две половины, и обе из паритета с эталоном
    /// (`LXMRouter.py:1904-1918` через `Handlers.py:68-77`):
    ///
    /// 1. **Backoff обнуляется.** Пир слышен в эфире, значит разводить попытки
    ///    больше незачем: сосед, вернувшийся через минуту, иначе ждал бы
    ///    своего часа ([`PEER_SYNC_BACKOFF_MAX_MS`]).
    /// 2. **Флаг работы запоминается** ([`Self::is_serving`]): визитка с
    ///    `enabled = false` значит «почту сейчас не принимаю», и ходить к
    ///    такому пиру нечего. Из таблицы он при этом не выбывает — список
    ///    правит оператор, а не эфир (см. шапку модуля).
    ///
    /// [`Self::alive`] здесь НЕ ставится: визитка доказывает, что пир говорит,
    /// а не что наш Link к нему поднимается, — а `alive` отвечает именно за
    /// последнюю попытку.
    ///
    /// Цена штампа из визитки (`pn_announce::PnAnnounce::stamp_cost`)
    /// намеренно не хранится: A пересылает чужой конверт как есть и штамп
    /// пира не пересчитывает (решение F2 — платит автор конверта, проверяет
    /// приёмник по своей цене). Поле, которое никто не читает, было бы
    /// надгробием.
    pub fn note_card(&mut self, now_ms: u64, enabled: bool) {
        self.serving = enabled;
        self.consecutive_failures = 0;
        self.next_attempt_ms = now_ms;
    }

    /// Объявил ли пир последней визиткой, что принимает почту. `true` у пира,
    /// чьей визитки мы ещё не слышали (см. [`Self::new`]).
    pub fn is_serving(&self) -> bool {
        self.serving
    }

    /// Сколько пир молчит к моменту `now_ms`.
    ///
    /// `None` — либо пир жив, либо не был слышан ни разу: «молчит 0 мс» и
    /// «никогда не отвечал» — разные ответы, и складывать их в одно число
    /// значило бы потерять тот, который интересен оператору.
    pub fn unreachable_for_ms(&self, now_ms: u64) -> Option<u64> {
        if self.alive {
            return None;
        }
        Some(now_ms.saturating_sub(self.last_heard_ms?))
    }
}

/// Соседи, с которыми оператор разрешил синхронизировать очередь.
///
/// Порядок — как в конфиге: список написан руками, и переставлять его значило
/// бы затруднить оператору сверку с тем, что он вписал.
#[derive(Debug, Clone, Default)]
pub struct PeerTable {
    peers: Vec<PropPeer>,
}

impl PeerTable {
    /// Собрать таблицу из разобранного [`crate::config::PropagationConfig::peer_hashes`].
    ///
    /// Два решения, которые разбор конфига принять не мог, потому что своего
    /// адреса не знает:
    ///
    /// 1. **Собственный адрес узла отбрасывается.** Он попадает в список не по
    ///    невнимательности, а при раскатке одного `config.toml` на парк нод.
    ///    Оставленный, он дал бы узлу синк с самим собой: Link в собственный
    ///    `lxmf.propagation`, и каждая своя же запись — «новая» для пира,
    ///    которым узел сам и является.
    /// 2. **Дубликаты снимаются.** Один сосед, вписанный дважды, получил бы две
    ///    независимые записи состояния: два счётчика отказов, два срока
    ///    следующей попытки, вдвое больше Link'ов к одному адресу.
    ///
    /// `own_propagation_dest` = `None` означает «узел propagation-нодой не
    /// работает». Тогда отбрасывать нечего — но и таблица ему не нужна;
    /// решение «строить ли её вообще» принимает вызывающий.
    pub fn from_config(
        entries: &[[u8; ADDRESS_LEN]],
        own_propagation_dest: Option<&[u8; ADDRESS_LEN]>,
    ) -> Self {
        let mut peers: Vec<PropPeer> = Vec::with_capacity(entries.len());
        for hash in entries {
            if own_propagation_dest.is_some_and(|own| own == hash) {
                tracing::warn!(
                    entry = %hex::encode(hash),
                    "propagation.peers: собственный адрес узла — запись игнорируется"
                );
                continue;
            }
            if peers.iter().any(|p| p.dest_hash() == hash) {
                tracing::warn!(
                    entry = %hex::encode(hash),
                    "propagation.peers: адрес повторён — запись игнорируется"
                );
                continue;
            }
            peers.push(PropPeer::new(*hash));
        }
        Self { peers }
    }

    /// Сколько соседей в таблице.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Пуста ли таблица — то есть выключен ли пиринг.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Числится ли адрес соседом. Это же — приёмный различитель для слоя 3:
    /// входящий, предъявивший личность, становится пиром, только если его
    /// propagation-destination стоит в списке оператора (аналог
    /// `from_static_only`, `LXMRouter.py:2101`).
    pub fn contains(&self, dest_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.peers.iter().any(|p| p.dest_hash() == dest_hash)
    }

    /// Side B of `PROP-PEER-KEY-FROM-BUNDLE`: admit an incoming node by the
    /// identity it proved, as the reference does (`LXMRouter.py:2098,2149`) —
    /// recompute its propagation address from its keys and look that up in
    /// the list, never an address the node names itself.
    ///
    /// `presented` must be an identity the node has shown it holds (the peer
    /// session's job); this only maps proved keys to the operator's list. A
    /// core-only identity is [`PeerAdmission::Unproved`], even when its core
    /// keys belong to a listed node.
    pub fn admit(&self, presented: &PublicIdentity) -> PeerAdmission {
        let Some(dest) = propagation_dest_of(presented) else {
            return PeerAdmission::Unproved;
        };
        if self.contains(&dest) {
            PeerAdmission::Peer(dest)
        } else {
            PeerAdmission::NotListed(dest)
        }
    }

    /// Соседи в порядке конфига.
    pub fn iter(&self) -> impl Iterator<Item = &PropPeer> {
        self.peers.iter()
    }

    /// Сосед под запись исхода попытки.
    pub fn get_mut(&mut self, dest_hash: &[u8; ADDRESS_LEN]) -> Option<&mut PropPeer> {
        self.peers.iter_mut().find(|p| p.dest_hash() == dest_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; ADDRESS_LEN] = [0xAA; ADDRESS_LEN];
    const B: [u8; ADDRESS_LEN] = [0xBB; ADDRESS_LEN];

    #[test]
    fn new_peer_is_due_immediately_and_not_claimed_alive() {
        let p = PropPeer::new(A);
        assert!(p.is_due(0), "к новому пиру идём сразу");
        assert!(!p.is_alive(), "«не проверяли» не равно «отвечает»");
        assert_eq!(p.last_heard_ms(), None);
        assert_eq!(p.consecutive_failures(), 0);
        assert_eq!(
            p.unreachable_for_ms(1_000),
            None,
            "не слышанный ни разу пир молчит не «0 мс», а неизвестно сколько"
        );
    }

    /// Справка об исполнении для перехода «не ответил»: проверяется не то, что
    /// вызов не упал, а что счётчик ВЫРОС и срок следующей попытки СДВИНУЛСЯ,
    /// причём ровно на шаг эталона.
    #[test]
    fn each_failure_grows_the_counter_and_moves_the_deadline() {
        let mut p = PropPeer::new(A);
        let mut seen = Vec::new();
        for step in 1..=3u64 {
            let now = step * 1_000;
            p.record_unreachable(now);
            seen.push((p.consecutive_failures(), p.next_attempt_ms() - now));
            assert!(!p.is_alive());
            assert!(!p.is_due(now), "сразу после отказа идти рано");
        }
        assert_eq!(
            seen,
            vec![
                (1, PEER_SYNC_BACKOFF_STEP_MS),
                (2, 2 * PEER_SYNC_BACKOFF_STEP_MS),
                (3, 3 * PEER_SYNC_BACKOFF_STEP_MS),
            ],
            "рост линейный и с шагом эталона — три перехода реально исполнены"
        );
    }

    /// Шаг 9: визитка пира снимает backoff, а не ждёт своего часа. Рука
    /// утверждает, что переход ИСПОЛНЕН: пир загнан в потолок (час), и после
    /// визитки идти к нему можно прямо сейчас.
    #[test]
    fn a_card_clears_the_backoff_of_a_peer_that_was_in_the_hour_long_wait() {
        let mut p = PropPeer::new(A);
        for step in 1..=10u64 {
            p.record_unreachable(step * 1_000);
        }
        let now = 10_000;
        assert_eq!(
            p.next_attempt_ms() - now,
            PEER_SYNC_BACKOFF_MAX_MS,
            "сцена: пир сидит в максимальном интервале"
        );
        assert!(!p.is_due(now));

        p.note_card(now, true);
        assert!(p.is_due(now), "визитка вернула пира в очередь немедленно");
        assert_eq!(p.consecutive_failures(), 0);
        assert!(p.is_serving());
        assert!(
            !p.is_alive(),
            "визитка — это «пир говорит», а не «наш Link поднялся»"
        );
    }

    /// Визитка с `enabled = false` не удаляет пира — она его пропускает.
    /// Различитель: запись на месте, а флаг работы снят.
    #[test]
    fn a_card_that_says_not_serving_skips_the_peer_without_removing_it() {
        let mut table = PeerTable::from_config(&[A, B], None);
        assert_eq!(table.len(), 2);
        table
            .get_mut(&A)
            .expect("пир A в таблице")
            .note_card(5_000, false);
        assert!(!table.get_mut(&A).expect("A на месте").is_serving());
        assert!(
            table.get_mut(&B).expect("B на месте").is_serving(),
            "контроль: соседа визитка A не трогает"
        );
        assert_eq!(table.len(), 2, "из списка оператора пир не выбывает");
    }

    /// `Throttled` — это пауза, а не отказ: срок следующей попытки уезжает на
    /// названную паузу, а счётчик недостижимости остаётся нулём, потому что
    /// пир ОТВЕТИЛ.
    #[test]
    fn a_throttled_peer_waits_without_being_called_unreachable() {
        let mut p = PropPeer::new(A);
        p.record_unreachable(1_000);
        assert_eq!(p.consecutive_failures(), 1, "сцена: один отказ уже был");

        p.record_throttled(2_000, crate::peer_sync::PEER_SYNC_THROTTLE_PAUSE_MS);
        assert_eq!(p.consecutive_failures(), 0);
        assert!(p.is_alive(), "ответивший пир достижим");
        assert!(!p.is_due(2_000 + crate::peer_sync::PEER_SYNC_THROTTLE_PAUSE_MS - 1));
        assert!(p.is_due(2_000 + crate::peer_sync::PEER_SYNC_THROTTLE_PAUSE_MS));
    }

    #[test]
    fn backoff_is_capped_and_the_cap_is_reached() {
        let uncapped = PEER_SYNC_BACKOFF_MAX_MS / PEER_SYNC_BACKOFF_STEP_MS;
        assert!(uncapped >= 2, "сцена: потолок выше одного шага");
        assert_eq!(
            backoff_ms(u32::try_from(uncapped).expect("шагов до потолка мало")),
            PEER_SYNC_BACKOFF_MAX_MS
        );
        assert_eq!(backoff_ms(u32::MAX), PEER_SYNC_BACKOFF_MAX_MS);
        assert_eq!(backoff_ms(0), 0);
    }

    /// Ответивший пир снимает backoff целиком: следующая попытка не отложена,
    /// счётчик обнулён. Иначе один ответ посреди долгого молчания оставлял бы
    /// пира в часовом интервале навсегда.
    #[test]
    fn answer_clears_the_whole_backoff() {
        let mut p = PropPeer::new(A);
        for step in 1..=5u64 {
            p.record_unreachable(step * 1_000);
        }
        assert_eq!(
            p.consecutive_failures(),
            5,
            "сцена: backoff действительно набран"
        );
        assert!(!p.is_due(6_000));

        p.record_reachable(6_000);
        assert!(p.is_alive());
        assert_eq!(p.consecutive_failures(), 0);
        assert_eq!(p.last_heard_ms(), Some(6_000));
        assert!(p.is_due(6_000), "после ответа идти можно немедленно");
        assert_eq!(p.unreachable_for_ms(6_000), None);
    }

    /// Пир, молчавший дольше эталонного `MAX_UNREACHABLE`, остаётся в таблице:
    /// удаляет его правка конфига, а не таймер. Рука сторожит именно то
    /// свойство, которым наша ветка развилки отличается от автопиринга.
    #[test]
    fn long_silent_peer_stays_in_the_table() {
        const REFERENCE_MAX_UNREACHABLE_MS: u64 = 14 * 24 * 60 * 60 * 1_000;
        let mut table = PeerTable::from_config(&[A], None);
        let p = table.get_mut(&A).expect("пир заведён");
        p.record_reachable(0);
        p.record_unreachable(1_000);

        let long_after = REFERENCE_MAX_UNREACHABLE_MS + 1_000;
        let p = table.get_mut(&A).expect("пир на месте");
        assert_eq!(
            p.unreachable_for_ms(long_after),
            Some(long_after),
            "молчание считается от последнего ответа"
        );
        assert_eq!(table.len(), 1, "срок молчания не удаляет пира из списка");
        assert!(table.contains(&A));
        assert!(
            table.get_mut(&A).expect("пир на месте").is_due(long_after),
            "к молчащему пиру всё равно идём — потолок backoff'а не даёт ссылке стать вечной"
        );
    }

    #[test]
    fn table_drops_own_address_and_duplicates_keeping_order() {
        let table = PeerTable::from_config(&[B, A, B, A], Some(&A));
        assert_eq!(table.len(), 1);
        assert!(table.contains(&B));
        assert!(!table.contains(&A), "собственный адрес не сосед");
        assert_eq!(
            table.iter().map(|p| *p.dest_hash()).collect::<Vec<_>>(),
            vec![B]
        );
    }

    #[test]
    fn table_without_own_address_keeps_config_order() {
        let table = PeerTable::from_config(&[B, A], None);
        assert_eq!(
            table.iter().map(|p| *p.dest_hash()).collect::<Vec<_>>(),
            vec![B, A],
            "порядок оператора сохранён"
        );
        assert!(!table.is_empty());
        assert!(PeerTable::default().is_empty());
    }

    fn core_only(id: &min_identity::PrivateIdentity) -> PublicIdentity {
        PublicIdentity::from_bytes(&id.public().to_bytes()).expect("core keys parse")
    }

    /// `PROP-PEER-KEY-FROM-BUNDLE`, side B: the address is recomputed from the
    /// proved keys with the app name and aspect a node builds its own
    /// `my_propagation_dest` from, and only a listed one is a peer.
    #[test]
    fn admit_recomputes_the_propagation_address_from_proved_keys() {
        let listed = min_identity::PrivateIdentity::generate();
        let stranger = min_identity::PrivateIdentity::generate();
        let listed_prop = Destination::single_input(&listed.public(), "lxmf", &["propagation"])
            .expect("destination builds")
            .hash;
        let stranger_prop = Destination::single_input(&stranger.public(), "lxmf", &["propagation"])
            .expect("destination builds")
            .hash;
        assert_eq!(propagation_dest_of(&listed.public()), Some(listed_prop));

        let table = PeerTable::from_config(&[listed_prop], None);
        assert_eq!(
            table.admit(&listed.public()),
            PeerAdmission::Peer(listed_prop)
        );
        assert_eq!(
            table.admit(&stranger.public()),
            PeerAdmission::NotListed(stranger_prop),
            "a proved identity whose address is not on the list is not a peer"
        );
    }

    /// Core keys alone recompute no address: a core-only identity is
    /// `Unproved` even when those keys are a listed node's. The core-only
    /// announce binding is TOFU, and admitting on it is what F7 rules out.
    #[test]
    fn admit_refuses_a_core_only_identity_of_a_listed_node() {
        let listed = min_identity::PrivateIdentity::generate();
        let listed_prop = propagation_dest_of(&listed.public()).expect("proved identity");
        let table = PeerTable::from_config(&[listed_prop], None);

        assert_eq!(propagation_dest_of(&core_only(&listed)), None);
        assert_eq!(table.admit(&core_only(&listed)), PeerAdmission::Unproved);
    }

    /// The operator lists propagation addresses. A node's delivery address on
    /// the list does not make it a peer: the aspect of the recomputation is
    /// fixed, not taken from whatever the list happens to hold.
    #[test]
    fn admit_does_not_take_a_listed_delivery_address_for_a_peer() {
        let node = min_identity::PrivateIdentity::generate();
        let delivery = Destination::single_input(&node.public(), "lxmf", &["delivery"])
            .expect("destination builds")
            .hash;
        let prop = propagation_dest_of(&node.public()).expect("proved identity");
        let table = PeerTable::from_config(&[delivery], None);

        assert_eq!(table.admit(&node.public()), PeerAdmission::NotListed(prop));
    }
}
