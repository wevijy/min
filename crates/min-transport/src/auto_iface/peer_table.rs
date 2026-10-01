// SPDX-License-Identifier: Apache-2.0
//! Peer table: in-memory state пиров услышанных через [`DiscoveryEvent::PeerAlive`].
//!
//! Pure logic — без сокетов, без I/O, без tokio. Это позволяет unit-тестировать
//! полностью с manual `Instant` injection.
//!
//! Reference: `RNS/Interfaces/AutoInterface.py:peer_jobs` (вокруг строки 540).
//!
//! Два правила peer_jobs:
//! 1. **timeout** — peer с `last_heard > PEERING_TIMEOUT (22s)` назад удаляется.
//! 2. **reverse_announce** — unicast peering_hash к каждому живому peer'у каждые
//!    `REVERSE_PEERING_INTERVAL (5.2s)`. Это страховка от asymmetric reachability:
//!    multicast TX мог дойти от пира к нам, но не от нас к пиру (типично для Wi-Fi).
//!
//! Семантика first-seen reverse: при появлении пира `last_reverse_sent = Some(now)`,
//! т.е. **фиктивно** считаем что мы только что отправили — первый реальный реверс
//! уйдёт через 5.2s после first_seen. Зеркало reference RNS (`peer.last_reverse = time.time()`).

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use super::discovery::DiscoveryEvent;

/// Состояние одного пира. Минимальный набор: только то что нужно для двух правил.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerState {
    pub addr: Ipv6Addr,
    /// IPv6 scope_id (= ifindex для link-local). Сохраняем чтобы посылать
    /// unicast реверсы на правильный интерфейс.
    pub scope_id: u32,
    pub last_heard: Instant,
    pub last_reverse_sent: Option<Instant>,
}

/// `TASK-204`: what the table keeps about a peer beyond [`PeerState`].
#[derive(Debug)]
struct Entry {
    state: PeerState,
    /// A data frame from this peer passed the data plane's gates. Only an
    /// unconfirmed entry can be displaced by a newcomer.
    confirmed: bool,
    /// Admission order. The displaced entry is the OLDEST unconfirmed one, not
    /// the least recently heard: a spoofer refreshes its sources faster than
    /// any real peer announces, so recency would always pick the real one.
    admitted: u64,
}

/// Событие peer table'а наружу (для CLI logging / observability).
#[derive(Clone, Debug)]
pub enum PeerEvent {
    Connected(PeerState),
    Disconnected(Ipv6Addr),
}

/// `IFACE-AUTO-LIMITS` п.4: что случилось с несущей за этот тик.
///
/// Три исхода, а не два, и третий — тот, ради которого всё делается.
/// `NeverHeard` означает «своего же multicast'а мы не услышали НИ РАЗУ с
/// самого старта», и это единственное машинное свидетельство того самого
/// симптома `FT-net-1-discovery`: два устройства не видят друг друга по Wi-Fi.
/// Сегодня он невидим — эхо приходит (`IPV6_MULTICAST_LOOP=1`,
/// `discovery.rs:104`), но потребитель его выбрасывал.
///
/// Отличать `NeverHeard` от `Lost` обязательно: первое чинится роутером или
/// firewall'ом, второе — сменой сети или пробуждением интерфейса.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierEvent {
    /// Эха не было ни разу с момента старта — multicast, вероятно, режется
    /// железом или firewall'ом. Эмитится ОДИН раз, а не каждый тик.
    NeverHeard,
    /// Эхо было, но пропало дольше чем на `mcast_echo_timeout`.
    Lost,
    /// Эхо вернулось после `Lost`.
    Recovered,
}

/// Результат одного тика peer_jobs.
#[derive(Default, Debug)]
pub struct TickOutcome {
    /// Пиры удалённые по timeout — caller должен эмитнуть [`PeerEvent::Disconnected`].
    pub disconnected: Vec<Ipv6Addr>,
    /// Пиры готовые к unicast реверсу — caller должен послать peering_hash на
    /// `[addr%scope_id]:DEFAULT_DISCOVERY_PORT` и потом вызвать [`PeerTable::mark_reverse_sent`].
    pub reverse_targets: Vec<(Ipv6Addr, u32)>,
    /// `IFACE-AUTO-LIMITS` п.4: смена состояния несущей, если она была.
    ///
    /// One entry per interface whose carrier changed this tick, as
    /// `(position in DiscoveryHandle::adopted, event)` —
    /// `IFACE-AUTO-MULTI-REMAINDER` (4): each interface keeps its own echo
    /// clock, so a loss is reported where it happened.
    pub carrier: Vec<(usize, CarrierEvent)>,
}

/// `IFACE-AUTO-LIMITS` п.4: the carrier detector of ONE interface — when its
/// own multicast was last heard back, and what has been reported about it.
///
/// `IFACE-AUTO-MULTI-REMAINDER` (4): split out of [`PeerTable`] unchanged, so
/// that each adopted interface gets its own.
#[derive(Debug)]
struct CarrierDetector {
    /// `IFACE-AUTO-LIMITS` п.4: когда последний раз слышали СВОЙ multicast.
    last_self_echo: Option<Instant>,
    /// Отдельно от `last_self_echo`, потому что «ни разу» и «перестало» —
    /// разные диагнозы с разным лечением.
    carrier_lost: bool,
    /// `IFACE-AUTO-CARRY-FOUR` п.1: молчание замечено, но ещё не доложено.
    ///
    /// Вердикт `Lost` выносится не по одному тику, а по двум подряд. Причина —
    /// смена собственного link-local адреса: пока задача обновления её не
    /// заметила, наши же датаграммы приходят с НОВОГО источника, фильтр
    /// self-echo в `discovery::recv_loop` сверяет источник со СТАРЫМ значением
    /// `watch`, эхо перестаёт узнаваться — и молчание тут выглядит ровно как
    /// зарезанный firewall'ом multicast. Арифметика при рабочих константах:
    /// молчание фиксируется через `MCAST_ECHO_TIMEOUT − ANNOUNCE_INTERVAL`
    /// = 4.9 с после смены, а узнаваться эхо снова начинает через
    /// `PEER_JOB_INTERVAL + латентность зонда + ANNOUNCE_INTERVAL` = 5.6 с при
    /// латентности, принятой за ноль. Окно ложного вердикта — 0.7 с, и
    /// попадает в него тик по фазе.
    ///
    /// Подтверждающий тик сдвигает доклад на `PEER_JOB_INTERVAL` вперёд: 8.9
    /// против 5.6, запас 3.3 с вместо дефицита. Соотношение констант сторожит
    /// `the_confirming_tick_is_what_makes_the_constants_add_up`.
    ///
    /// Цена — настоящая потеря несущей называется на один тик позже. Это
    /// строка в логе, 4 с задержки ничего не стоят.
    loss_suspected: bool,
    /// `NeverHeard` эмитится один раз, иначе он забил бы лог каждые 4 с.
    never_heard_reported: bool,
    /// `IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`: окно молчания
    /// вышло, но вердикт ещё не вынесен.
    ///
    /// `loss_suspected` лечит ту же болезнь у `Lost`, но НЕ лечит `NeverHeard`:
    /// та ветка стоит раньше и уходит по `last_self_echo == None`, куда
    /// подозрение о потере не заглядывает. Между тем ложным `NeverHeard`
    /// бывает по той же причине — если собственный link-local сменится в
    /// первый `ANNOUNCE_INTERVAL` после старта, ДО самого первого эха, фильтр
    /// self-echo в `discovery::recv_loop` сверяет источник со старым значением
    /// `watch`, и эхо не узнаётся ни разу, хотя multicast ходит.
    ///
    /// Арифметика при рабочих константах: доклад приходился на
    /// `MCAST_ECHO_TIMEOUT` = 6.5 с после старта, а эхо начинает узнаваться
    /// через `PEER_JOB_INTERVAL + ANNOUNCE_INTERVAL` = 5.6 с после смены,
    /// то есть до 7.2 с при смене в конце первого окна анонса. Подтверждающий
    /// тик сдвигает доклад на `PEER_JOB_INTERVAL` вперёд: 10.5 против 7.2.
    /// Соотношение сторожит
    /// `the_confirming_tick_covers_an_early_address_change_too`.
    ///
    /// Цена — настоящий «multicast режется» называется на один тик позже.
    never_heard_suspected: bool,
    /// Момент первого тика. Часов у модуля нет намеренно (весь смысл —
    /// детерминированный тест с инжекцией `Instant`), поэтому «когда мы
    /// начали слушать» узнаётся от вызывающего, а не из `Instant::now()`.
    first_tick_at: Option<Instant>,
    mcast_echo_timeout: Duration,
}

impl CarrierDetector {
    fn new() -> Self {
        Self {
            last_self_echo: None,
            carrier_lost: false,
            loss_suspected: false,
            never_heard_reported: false,
            never_heard_suspected: false,
            first_tick_at: None,
            mcast_echo_timeout: super::group::MCAST_ECHO_TIMEOUT,
        }
    }

    /// `IFACE-AUTO-LIMITS` п.4, зеркало `AutoInterface.py:443-462`.
    ///
    /// Порядок веток значим: «ни разу не слышали» проверяется ПЕРВЫМ, иначе
    /// узел, у которого multicast режется firewall'ом, сообщал бы «Carrier
    /// lost» — то есть отправлял бы чинить не то.
    fn tick(&mut self, now: Instant) -> Option<CarrierEvent> {
        let started = *self.first_tick_at.get_or_insert(now);
        let Some(last) = self.last_self_echo else {
            // Эха не было НИ РАЗУ. Ждём одно окно, прежде чем обвинять сеть:
            // на старте своё эхо ещё физически не успело вернуться.
            if self.never_heard_reported || now.duration_since(started) <= self.mcast_echo_timeout {
                return None;
            }
            // `IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`: первый тик
            // за окном только подозревает — ровно как `loss_suspected` у
            // `Lost`. Эхо, пришедшее до следующего тика, уводит в ветку выше,
            // и вердикт не выносится вовсе.
            if !self.never_heard_suspected {
                self.never_heard_suspected = true;
                return None;
            }
            self.never_heard_reported = true;
            return Some(CarrierEvent::NeverHeard);
        };

        let silent = now.duration_since(last) > self.mcast_echo_timeout;
        match (silent, self.carrier_lost) {
            // `IFACE-AUTO-CARRY-FOUR` п.1: первый молчаливый тик только
            // подозревает. Эхо, пришедшее до следующего, подозрение снимает —
            // и ровно так выглядит смена собственного адреса (см.
            // `loss_suspected`).
            (true, false) if !self.loss_suspected => {
                self.loss_suspected = true;
                None
            }
            (true, false) => {
                self.loss_suspected = false;
                self.carrier_lost = true;
                Some(CarrierEvent::Lost)
            }
            // `loss_suspected` здесь заведомо `false`: единственный путь к
            // `carrier_lost = true` — ветка выше, а она снимает подозрение в
            // том же движении. Пара (подозреваем И потеряна) недостижима.
            (false, true) => {
                debug_assert!(
                    !self.loss_suspected,
                    "инвариант carrier_lost ⇒ !loss_suspected сломан: доклад о \
                     потере оставил подозрение живым"
                );
                self.carrier_lost = false;
                Some(CarrierEvent::Recovered)
            }
            // Состояние не менялось — молчим. Событие на каждый тик забило бы
            // лог и сделало бы редкий настоящий переход незаметным.
            _ => {
                self.loss_suspected = false;
                None
            }
        }
    }
}

/// Pure-state peer registry. Не владеет сокетами и не имеет background task'ов;
/// сетевые действия делает caller, опираясь на [`TickOutcome`].
pub struct PeerTable {
    peers: HashMap<Ipv6Addr, Entry>,
    timeout: Duration,
    reverse_interval: Duration,
    /// `IFACE-AUTO-MULTI-REMAINDER` (4): one carrier detector per adopted
    /// interface, indexed like `DiscoveryHandle::adopted`. A single shared
    /// detector was fed by every interface's echo, so a live interface kept a
    /// dead one looking healthy (scene 5 of `tests/netns_two_ifaces.rs`: no
    /// carrier loss logged while an interface was down).
    carriers: Vec<CarrierDetector>,
    /// `AUTOIFACE-PEER-TABLE-UNCAPPED`: потолок числа пиров.
    max_peers: usize,
    /// Сколько раз новый пир НЕ был заведён из-за потолка. Отказ без счётчика
    /// неотличим от «никто не приходил» — правило проекта про молчаливые
    /// гашения; здесь счётчик и есть весь прибор.
    rejected: u64,
    /// `TASK-204`: quota of unconfirmed entries per scope.
    max_unconfirmed_per_scope: usize,
    /// `TASK-204`: unconfirmed entries displaced by newcomers. Like
    /// `rejected`, the counter is the instrument: displacement under a flood
    /// is otherwise indistinguishable from ordinary peer churn.
    evicted: u64,
    /// Displaced addresses not yet taken by [`Self::take_evicted`]; the caller
    /// owes each one a [`PeerEvent::Disconnected`].
    evicted_pending: Vec<Ipv6Addr>,
    next_admission: u64,
}

impl PeerTable {
    pub fn new(timeout: Duration, reverse_interval: Duration) -> Self {
        Self {
            peers: HashMap::new(),
            timeout,
            reverse_interval,
            carriers: vec![CarrierDetector::new()],
            max_peers: super::group::MAX_PEERS,
            rejected: 0,
            max_unconfirmed_per_scope: super::group::MAX_UNCONFIRMED_PER_SCOPE,
            evicted: 0,
            evicted_pending: Vec::new(),
            next_admission: 0,
        }
    }

    /// Default timings из reference RNS.
    pub fn with_default_timings() -> Self {
        Self::new(
            super::group::PEERING_TIMEOUT,
            super::group::REVERSE_PEERING_INTERVAL,
        )
    }

    /// Default timings, and a carrier detector for each of `interfaces`
    /// adopted interfaces (`IFACE-AUTO-MULTI-REMAINDER` (4)). [`Self::new`]
    /// and [`Self::with_default_timings`] watch one interface.
    pub fn for_interfaces(interfaces: usize) -> Self {
        let mut table = Self::with_default_timings();
        table.carriers = (0..interfaces).map(|_| CarrierDetector::new()).collect();
        table
    }

    /// Применить multicast event. Возвращает [`PeerEvent::Connected`] только при
    /// first-seen, иначе `None` (re-announce/refresh — тихое обновление `last_heard`).
    pub fn apply_event(&mut self, event: DiscoveryEvent) -> Option<PeerEvent> {
        let DiscoveryEvent::PeerAlive { addr, scope_id, at } = event else {
            // `IFACE-AUTO-LIMITS` п.4: `SelfEcho` больше не выбрасывается.
            // Событие существовало и раньше, но потребитель его игнорировал,
            // поэтому «multicast режется» было неотличимо от «соседей нет» —
            // ноль без различителя читался как ответ.
            //
            // Отметка ставится по ЧАСАМ ВЫЗЫВАЮЩЕГО (`self_echo_at`), а не
            // `Instant::now()` здесь: модуль сознательно без часов, чтобы
            // тест мог проиграть суточное окно за миллисекунды.
            //
            // `IFACE-AUTO-MULTI-REMAINDER` (4): the echo lands on its own
            // interface's clock only. A position this table has no detector for
            // cannot come from discovery, which sizes both from one adopted list.
            if let DiscoveryEvent::SelfEcho { interface, at } = event {
                if let Some(carrier) = self.carriers.get_mut(interface) {
                    carrier.last_self_echo = Some(at);
                }
            }
            return None;
        };
        match self.peers.get_mut(&addr) {
            Some(entry) if entry.state.scope_id == scope_id => {
                entry.state.last_heard = at;
                None
            }
            // `IFACE-AUTO-MULTI-REMAINDER` (1): the same address on ANOTHER of
            // our interfaces (two NICs on one segment) is no evidence that the
            // entry's interface still reaches the peer. Refreshing on it kept
            // a peer alive through a dead interface for good: sends went to
            // the dead scope and the data gate dropped the live one (measured:
            // 0 of 33 frames through either way in 32 s, no `Disconnected`,
            // `tests/netns_two_ifaces.rs` scene 5). Now the entry expires on
            // its own schedule (26 s in that scene) and the next announce
            // re-finds the peer where it is heard. The reference
            // refreshes by address alone (`AutoInterface.py:586-590`) and
            // keeps sending through the first interface (`:641`) — the same
            // dead end on its send side.
            Some(_) => None,
            None => {
                if !self.make_room(scope_id) {
                    self.rejected += 1;
                    return None;
                }
                let state = PeerState {
                    addr,
                    scope_id,
                    last_heard: at,
                    // фиктивно "только что слали реверс" → первый реверс через
                    // reverse_interval, а не мгновенно при first_seen.
                    last_reverse_sent: Some(at),
                };
                self.next_admission += 1;
                self.peers.insert(
                    addr,
                    Entry {
                        state: state.clone(),
                        confirmed: false,
                        admitted: self.next_admission,
                    },
                );
                Some(PeerEvent::Connected(state))
            }
        }
    }

    /// Free a slot for a newcomer on `scope_id`; `false` — refuse it.
    ///
    /// `AUTOIFACE-PEER-TABLE-UNCAPPED` refused every newcomer above the cap,
    /// so a spoofed flood locked real peers out (`TASK-204`). Now a full
    /// quota or a full table displaces the OLDEST unconfirmed entry of the
    /// newcomer's own scope. Recency is still not the criterion — a spoofer
    /// is fresher than any real neighbour — and the displacement never reaches
    /// a confirmed peer or another interface: a flood on one segment churns
    /// only its own unconfirmed quota. Refusal remains when that scope has no
    /// unconfirmed entry to give up.
    fn make_room(&mut self, scope_id: u32) -> bool {
        let mut unconfirmed_here = 0usize;
        let mut oldest: Option<(u64, Ipv6Addr)> = None;
        for (addr, entry) in &self.peers {
            if entry.confirmed || entry.state.scope_id != scope_id {
                continue;
            }
            unconfirmed_here += 1;
            if oldest.is_none_or(|(admitted, _)| entry.admitted < admitted) {
                oldest = Some((entry.admitted, *addr));
            }
        }
        if self.peers.len() < self.max_peers && unconfirmed_here < self.max_unconfirmed_per_scope {
            return true;
        }
        let Some((_, victim)) = oldest else {
            return false;
        };
        self.peers.remove(&victim);
        self.evicted += 1;
        self.evicted_pending.push(victim);
        true
    }

    /// `TASK-204`: a data frame from `(addr, scope_id)` passed the data plane's
    /// gates. The entry leaves the unconfirmed quota and can no longer be
    /// displaced by a newcomer; it still expires on silence like any other.
    ///
    /// Returns `true` only on the transition. An address the table does not
    /// hold, or holds on another interface, confirms nothing.
    pub fn confirm(&mut self, addr: Ipv6Addr, scope_id: u32) -> bool {
        match self.peers.get_mut(&addr) {
            Some(entry) if entry.state.scope_id == scope_id && !entry.confirmed => {
                entry.confirmed = true;
                true
            }
            _ => false,
        }
    }

    /// `TASK-204`: addresses displaced since the last call. Each is owed a
    /// [`PeerEvent::Disconnected`], or the data plane keeps sending to it.
    pub fn take_evicted(&mut self) -> Vec<Ipv6Addr> {
        std::mem::take(&mut self.evicted_pending)
    }

    /// Один тик peer_jobs. Удаляет expired пиров; собирает кандидатов на реверс.
    pub fn tick(&mut self, now: Instant) -> TickOutcome {
        let mut outcome = TickOutcome::default();
        let timeout = self.timeout;
        let reverse_interval = self.reverse_interval;

        self.peers.retain(|addr, entry| {
            let state = &entry.state;
            if now.duration_since(state.last_heard) > timeout {
                outcome.disconnected.push(*addr);
                return false;
            }
            let should_reverse = state
                .last_reverse_sent
                .is_none_or(|t| now.duration_since(t) > reverse_interval);
            if should_reverse {
                outcome.reverse_targets.push((state.addr, state.scope_id));
            }
            true
        });

        outcome.carrier = self
            .carriers
            .iter_mut()
            .enumerate()
            .filter_map(|(interface, carrier)| carrier.tick(now).map(|event| (interface, event)))
            .collect();
        outcome
    }

    /// Отметить что реверс к `addr` был отправлен в момент `at`.
    /// Вызывать после реального `socket.send_to(&hash, ...)`.
    pub fn mark_reverse_sent(&mut self, addr: Ipv6Addr, at: Instant) {
        if let Some(entry) = self.peers.get_mut(&addr) {
            entry.state.last_reverse_sent = Some(at);
        }
    }

    pub fn peers(&self) -> impl Iterator<Item = &PeerState> {
        self.peers.values().map(|entry| &entry.state)
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// `AUTOIFACE-PEER-TABLE-UNCAPPED`: сколько новых пиров отвергнуто
    /// потолком за жизнь таблицы. Монотонно растёт.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    /// `TASK-204`: how many unconfirmed entries newcomers displaced over the
    /// table's life. Monotonic.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::super::group::{ANNOUNCE_INTERVAL, MCAST_ECHO_TIMEOUT, PEER_JOB_INTERVAL};
    use super::*;

    fn alive(addr: &str, scope_id: u32, at: Instant) -> DiscoveryEvent {
        DiscoveryEvent::PeerAlive {
            addr: addr.parse().unwrap(),
            scope_id,
            at,
        }
    }

    impl TickOutcome {
        /// The carrier change of a table watching ONE interface: none, or one
        /// on interface 0. Anything else fails here instead of being read past.
        fn sole_carrier(&self) -> Option<CarrierEvent> {
            match self.carrier.as_slice() {
                [] => None,
                [(0, event)] => Some(*event),
                other => panic!("a one-interface table reported {other:?}"),
            }
        }
    }

    /// `IFACE-AUTO-MULTI-REMAINDER` (4): each adopted interface has its own
    /// echo clock. Two interfaces; after one shared echo only interface 1 keeps
    /// echoing. Interface 0 must be reported lost, and only it: with one shared
    /// clock the live echo hid the dead interface (scene 5 of
    /// `tests/netns_two_ifaces.rs` measured `carrier_lost_warnings=0` with an
    /// interface down).
    ///
    /// Execution proof: the arm requires the `Lost` itself, so a detector that
    /// never ticks cannot pass it; the absence of interface 1 is read off the
    /// same collected list.
    #[test]
    fn a_live_interface_echo_does_not_hide_a_dead_one() {
        let mut table = PeerTable::for_interfaces(2);
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let mut reported = Vec::new();
        for tick in 0..=4u32 {
            let now = t0 + PEER_JOB_INTERVAL * tick;
            table.apply_event(DiscoveryEvent::SelfEcho {
                interface: 1,
                at: now,
            });
            reported.extend(table.tick(now).carrier);
        }

        assert_eq!(
            reported,
            vec![(0, CarrierEvent::Lost)],
            "the silent interface is lost, the echoing one is not"
        );
    }

    #[test]
    fn first_seen_emits_connected() {
        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let event = table.apply_event(alive("fe80::1", 2, now));
        assert!(matches!(event, Some(PeerEvent::Connected(_))));
        assert_eq!(table.len(), 1);
    }

    /// `IFACE-AUTO-MULTI-REMAINDER` (1): an entry lives by its OWN interface.
    /// The same address heard on another of our interfaces (two NICs on one
    /// segment) says nothing about whether the entry's interface still
    /// reaches the peer, so it must not keep the entry alive — or a dead
    /// interface holds the peer forever (`tests/netns_two_ifaces.rs`, scene 5).
    ///
    /// Control arm on the same timeline: the entry's own interface does keep
    /// it, so "expired" below is about the scope, not about the timeout.
    #[test]
    fn only_the_entrys_own_interface_keeps_it_alive() {
        let timeout = super::super::group::PEERING_TIMEOUT;
        let start = Instant::now();
        let later = start + timeout / 2;
        let past_timeout = start + timeout + Duration::from_secs(1);

        let mut elsewhere = PeerTable::with_default_timings();
        elsewhere.apply_event(alive("fe80::1", 2, start));
        assert!(
            elsewhere.apply_event(alive("fe80::1", 3, later)).is_none(),
            "the address on another interface is not a new peer while the entry lives"
        );
        let outcome = elsewhere.tick(past_timeout);
        assert_eq!(
            outcome.disconnected,
            vec!["fe80::1".parse::<Ipv6Addr>().unwrap()],
            "heard only on interface 3, the entry of interface 2 expires"
        );
        match elsewhere.apply_event(alive("fe80::1", 3, past_timeout)) {
            Some(PeerEvent::Connected(state)) => assert_eq!(
                state.scope_id, 3,
                "after expiry the peer is found again on the interface that hears it"
            ),
            other => panic!("expected Connected on scope 3, got {other:?}"),
        }

        let mut own = PeerTable::with_default_timings();
        own.apply_event(alive("fe80::1", 2, start));
        own.apply_event(alive("fe80::1", 2, later));
        assert!(
            own.tick(past_timeout).disconnected.is_empty(),
            "control: refreshed on its own interface, the entry is alive"
        );
    }

    /// `AUTOIFACE-PEER-TABLE-UNCAPPED`: сколько источников бы ни называл
    /// отправитель, таблица не растёт выше потолка, а реверс не уходит на
    /// адрес сверх него.
    ///
    /// Справка об исполнении: обе величины — счёт РАССМОТРЕННОГО, а не
    /// «не упало». `offered` считает поданные события, `Connected` —
    /// заведённых пиров; их разность обязана сойтись с `rejected()`, иначе
    /// событие погасло где-то ещё и вывод читать нельзя.
    ///
    /// `TASK-204`: a newcomer now displaces the oldest UNCONFIRMED entry of
    /// its scope, so a refusal needs a table with nothing to give up — every
    /// entry confirmed by traffic. Each peer below is confirmed on admission.
    #[test]
    fn the_peer_table_refuses_new_peers_above_the_cap() {
        use super::super::group::MAX_PEERS;

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let extra = 50usize;

        let mut offered = 0usize;
        let mut connected = 0usize;
        for i in 0..(MAX_PEERS + extra) {
            let addr = format!("fe80::{:x}", i + 1);
            offered += 1;
            if matches!(
                table.apply_event(alive(&addr, 2, now)),
                Some(PeerEvent::Connected(_))
            ) {
                connected += 1;
                assert!(table.confirm(addr.parse().unwrap(), 2));
            }
        }
        assert_eq!(table.evicted(), 0, "a confirmed peer is never displaced");

        assert_eq!(offered, MAX_PEERS + extra, "поданы все источники сцены");
        assert_eq!(
            connected, MAX_PEERS,
            "заведено ровно столько, сколько разрешает потолок"
        );
        assert_eq!(table.len(), MAX_PEERS, "таблица не растёт выше потолка");
        assert_eq!(
            table.rejected(),
            extra as u64,
            "отказы посчитаны: {offered} подано, {connected} заведено"
        );

        // Вторая половина вреда — отражение: цель обратного анонса называет
        // атакующий. Целей за тик не может быть больше потолка.
        let outcome = table.tick(now + super::super::group::REVERSE_PEERING_INTERVAL * 2);
        assert!(
            outcome.reverse_targets.len() <= MAX_PEERS,
            "целей реверса {} при потолке {MAX_PEERS}",
            outcome.reverse_targets.len()
        );
    }

    /// `TASK-204` (AUTOIFACE-PEER-TABLE-SPOOF): a LAN neighbour names
    /// `MAX_PEERS` spoofed link-local sources — the peering hash proves only
    /// knowledge of the public default group id — and a real peer that
    /// arrives afterwards must still be admitted.
    ///
    /// Execution proof: the newcomer's own `Connected` is required, and the
    /// table is read back for its address; the flood is counted as offered.
    #[test]
    fn a_spoofed_flood_does_not_lock_a_real_newcomer_out() {
        use super::super::group::MAX_PEERS;

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let mut offered = 0usize;
        for i in 0..MAX_PEERS {
            table.apply_event(alive(&format!("fe80::1:{:x}", i + 1), 2, now));
            offered += 1;
        }
        assert_eq!(offered, MAX_PEERS, "the whole flood was offered");

        let real: Ipv6Addr = "fe80::beef".parse().unwrap();
        let event = table.apply_event(alive("fe80::beef", 2, now));
        assert!(
            matches!(&event, Some(PeerEvent::Connected(state)) if state.addr == real),
            "after {offered} spoofed sources the real newcomer got {event:?}, not Connected"
        );
        assert!(
            table.peers().any(|peer| peer.addr == real),
            "the real newcomer is in the table"
        );
        assert!(table.len() <= MAX_PEERS, "the cap still holds");
    }

    /// Контроль на той же сцене: ниже потолка отказов нет ни одного —
    /// значит различитель это потолок, а не что-либо ещё в стенде.
    /// Peers are confirmed on admission, as in the arm above.
    #[test]
    fn below_the_cap_every_peer_is_accepted() {
        use super::super::group::MAX_PEERS;

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        for i in 0..MAX_PEERS {
            let addr = format!("fe80::{:x}", i + 1);
            table.apply_event(alive(&addr, 2, now));
            table.confirm(addr.parse().unwrap(), 2);
        }
        assert_eq!(table.len(), MAX_PEERS);
        assert_eq!(
            table.rejected(),
            0,
            "ровно до потолка отказов быть не должно"
        );
        assert_eq!(table.evicted(), 0, "nor any displacement");
    }

    /// Offer `count` spoofed sources `fe80::<tag>:<n>` on `scope_id`; return
    /// how many were admitted. The count is what the arms read, so a flood
    /// that silently never ran cannot pass for one that was absorbed.
    fn flood(table: &mut PeerTable, tag: u16, scope_id: u32, count: usize, at: Instant) -> usize {
        (0..count)
            .filter(|n| {
                let addr = format!("fe80::{tag:x}:{:x}", n + 1);
                matches!(
                    table.apply_event(alive(&addr, scope_id, at)),
                    Some(PeerEvent::Connected(_))
                )
            })
            .count()
    }

    /// `TASK-204`, the second half of the fix: a peer whose traffic was
    /// accepted survives a flood that goes on after it. The control on the
    /// same scene is the unconfirmed peer next to it, which the flood does
    /// displace — so survival is about confirmation, not about the flood
    /// being too small to reach it.
    #[test]
    fn a_peer_confirmed_by_traffic_survives_a_continued_flood() {
        use super::super::group::MAX_PEERS;

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let real: Ipv6Addr = "fe80::beef".parse().unwrap();
        let idle: Ipv6Addr = "fe80::cafe".parse().unwrap();
        table.apply_event(alive("fe80::beef", 2, now));
        table.apply_event(alive("fe80::cafe", 2, now));
        assert!(table.confirm(real, 2), "the transition to confirmed ran");
        assert!(!table.confirm(real, 2), "and only once");

        let flooded = flood(&mut table, 1, 2, 4 * MAX_PEERS, now);
        assert_eq!(
            flooded,
            4 * MAX_PEERS,
            "every spoofed source got a slot in turn"
        );

        assert!(
            table.peers().any(|peer| peer.addr == real),
            "the confirmed peer was displaced by {flooded} spoofed sources"
        );
        assert!(
            !table.peers().any(|peer| peer.addr == idle),
            "control: the unconfirmed peer next to it is displaced"
        );
        let evicted = table.take_evicted();
        assert_eq!(
            evicted.len() as u64,
            table.evicted(),
            "every displacement is reported"
        );
        assert!(
            evicted.contains(&idle),
            "the displaced control is among them"
        );
        assert!(!evicted.contains(&real));
        assert!(table.len() <= MAX_PEERS);
    }

    /// `TASK-204`, the cap per scope: a flood on one interface churns only
    /// that interface's unconfirmed quota. An unconfirmed peer of another
    /// interface is neither displaced nor kept out.
    #[test]
    fn a_flood_on_one_interface_does_not_reach_another() {
        use super::super::group::{MAX_PEERS, MAX_UNCONFIRMED_PER_SCOPE};

        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let other: Ipv6Addr = "fe80::3:1".parse().unwrap();
        table.apply_event(alive("fe80::3:1", 3, now));

        let flooded = flood(&mut table, 1, 2, 4 * MAX_PEERS, now);
        assert_eq!(flooded, 4 * MAX_PEERS);
        let on_flooded_scope = table.peers().filter(|peer| peer.scope_id == 2).count();
        assert_eq!(
            on_flooded_scope, MAX_UNCONFIRMED_PER_SCOPE,
            "the flood holds exactly its own scope's quota"
        );

        assert!(
            table.peers().any(|peer| peer.addr == other),
            "the other interface's peer was displaced"
        );
        match table.apply_event(alive("fe80::3:2", 3, now)) {
            Some(PeerEvent::Connected(state)) => assert_eq!(state.scope_id, 3),
            other => panic!("a newcomer on the quiet interface got {other:?}"),
        }
        assert_eq!(table.rejected(), 0);
    }

    /// `TASK-204`: confirmation is bound to the entry's own interface, like
    /// the data gate. The same address on another scope, or one the table
    /// does not hold, confirms nothing.
    #[test]
    fn confirmation_needs_the_entrys_own_interface() {
        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let addr: Ipv6Addr = "fe80::1".parse().unwrap();
        table.apply_event(alive("fe80::1", 2, now));

        assert!(
            !table.confirm(addr, 3),
            "another interface confirms nothing"
        );
        assert!(
            !table.confirm("fe80::2".parse().unwrap(), 2),
            "nor an unknown address"
        );
        assert!(table.confirm(addr, 2), "control: its own interface does");
    }

    #[test]
    fn refresh_returns_none_but_updates_last_heard() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);

        let _ = table.apply_event(alive("fe80::1", 2, t0));
        let second = table.apply_event(alive("fe80::1", 2, t1));
        assert!(second.is_none());

        let state = table.peers().next().unwrap();
        assert_eq!(state.last_heard, t1);
    }

    /// Своё эхо не заводит пира — это по-прежнему верно и остаётся
    /// проверенным. Изменилось другое: раньше тест назывался
    /// `self_echo_is_ignored` и пинил ровно тот дефект, который снимает
    /// `IFACE-AUTO-LIMITS` п.4 — событие ВЫБРАСЫВАЛОСЬ целиком. Теперь оно
    /// не заводит пира, но отмечается как признак живой несущей.
    #[test]
    fn self_echo_does_not_create_a_peer_but_is_not_discarded() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();

        let event = table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });
        assert!(event.is_none(), "своё эхо — не сосед");
        assert!(table.is_empty());

        // И вот чего раньше не было: эхо услышано, значит несущая жива, и
        // через окно молчания это станет `Lost`, а не `NeverHeard`.
        let t_silent = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            table.tick(t_silent).sole_carrier(),
            None,
            "первый тик подозревает"
        );
        let out = table.tick(t_silent + PEER_JOB_INTERVAL);
        assert_eq!(out.sole_carrier(), Some(CarrierEvent::Lost));
    }

    /// Тот исход, ради которого п.4 и берётся: multicast не ходит вовсе.
    /// Именно он — единственное машинное свидетельство симптома
    /// `FT-net-1-discovery`, и он обязан отличаться от `Lost`.
    #[test]
    fn no_echo_since_start_reports_multicast_blocked_once() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();

        // Первое окно — молчим: своё эхо ещё физически не успело вернуться.
        assert_eq!(table.tick(t0).sole_carrier(), None);
        assert_eq!(table.tick(t0 + Duration::from_secs(1)).sole_carrier(), None);

        // Окно вышло, эха не было ни разу — но первый такой тик только
        // подозревает (`IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`).
        let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            table.tick(suspected).sole_carrier(),
            None,
            "первый тик за окном только подозревает"
        );
        assert_eq!(
            table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::NeverHeard)
        );
        // И только ОДИН раз — иначе он забьёт лог каждые 4 с и настоящий
        // редкий переход станет незаметен.
        assert_eq!(
            table.tick(t0 + Duration::from_secs(60)).sole_carrier(),
            None
        );
    }

    /// `IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`: собственный
    /// link-local сменился в первое окно анонса, ДО самого первого эха.
    ///
    /// Эхо в это время физически ходит, но не узнаётся: фильтр self-echo в
    /// `discovery::recv_loop` сверяет источник со старым значением `watch`.
    /// Через `PEER_JOB_INTERVAL` зонд адреса догоняет, эхо начинает
    /// узнаваться — и `NeverHeard` не имеет права прозвучать ни разу.
    ///
    /// Справка об исполнении: рука утверждает, что ПРОШЛА переход в
    /// подозрение (первый тик за окном вернул `None` при
    /// `last_self_echo == None`), а не что «ничего не упало». Без этого
    /// зелёный исход неотличим от «до ветки не дошли».
    #[test]
    fn an_early_address_change_is_not_reported_as_never_heard() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        // Первый тик задаёт точку отсчёта окна (`first_tick_at`); без него
        // отсчёт начался бы с тика ниже и ветка подозрения не исполнилась бы
        // вовсе — ровно это и поймала контрольная рука.
        assert_eq!(table.tick(t0).sole_carrier(), None);

        // Окно вышло, эха не узнано ни разу — подозрение.
        let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            table.tick(suspected).sole_carrier(),
            None,
            "переход в подозрение исполнен: окно вышло, эха не было"
        );

        // Зонд адреса догнал, эхо узналось — ДО подтверждающего тика.
        let echo = suspected + Duration::from_millis(100);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: echo,
        });

        // Подтверждающий тик приходит, но вердикта нет и быть не может.
        assert_eq!(
            table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
            None,
            "ложный NeverHeard: эхо вернулось, а диагноз всё равно вынесен"
        );
        // И дальше это обычная живая несущая, а не «ни разу не слышали».
        assert_eq!(
            table.tick(echo + Duration::from_secs(1)).sole_carrier(),
            None
        );
    }

    /// Контроль на той же сцене: без вернувшегося эха вердикт ВЫНОСИТСЯ.
    /// Без этой руки зелёная предыдущая означала бы «`NeverHeard` убит», а
    /// не «`NeverHeard` больше не ложен».
    #[test]
    fn without_a_returning_echo_the_verdict_still_comes() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        assert_eq!(table.tick(t0).sole_carrier(), None);
        let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(table.tick(suspected).sole_carrier(), None);
        assert_eq!(
            table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::NeverHeard),
            "различитель — вернувшееся эхо, а не выключенный вердикт"
        );
    }

    /// Трипвайр на КОНСТАНТЫ для стартового окна — пара к
    /// `the_confirming_tick_is_what_makes_the_constants_add_up`, у которой
    /// своя арифметика (та про `Lost`, эта про `NeverHeard`).
    ///
    /// Числа литералами намеренно: привязка по именам констант следовала бы
    /// за их подкруткой и от неё не покраснела бы.
    ///
    /// Что чинить, если покраснело: пересчитать неравенство и, если запас
    /// ушёл в минус, добавить второй подтверждающий тик — не править число.
    #[test]
    fn the_confirming_tick_covers_an_early_address_change_too() {
        assert_eq!(MCAST_ECHO_TIMEOUT, Duration::from_millis(6500));
        assert_eq!(ANNOUNCE_INTERVAL, Duration::from_millis(1600));
        assert_eq!(PEER_JOB_INTERVAL, Duration::from_secs(4));

        // То же ДОПУЩЕНИЕ, что и у пары про `Lost`: латентность зонда адреса
        // принята за ноль. Зонд, отстающий дольше запаса, вернёт ложный
        // `NeverHeard` — тот же дефект, только реже.
        let probe_latency_assumed = Duration::ZERO;

        // Худший случай: адрес сменился в самом конце первого окна анонса.
        let change_at = ANNOUNCE_INTERVAL;
        // Когда эхо снова начнёт узнаваться после смены.
        let recovered = change_at + PEER_JOB_INTERVAL + probe_latency_assumed + ANNOUNCE_INTERVAL;
        // Когда молчание замечается (от старта, а не от смены — эха не было
        // ни разу, отсчёт идёт от первого тика).
        let noticed = MCAST_ECHO_TIMEOUT;
        let confirm_delay = PEER_JOB_INTERVAL;

        assert!(
            noticed < recovered,
            "без подтверждения доклад приходится на {noticed:?}, а эхо              возвращается в {recovered:?} — ровно тот дефект, ради которого              подтверждение и есть"
        );
        assert!(
            noticed + confirm_delay >= recovered,
            "подтверждение больше не покрывает раннюю смену адреса: замечаем              в {noticed:?}, докладываем через {confirm_delay:?}, а эхо              возвращается только в {recovered:?}"
        );

        let slack = (noticed + confirm_delay) - recovered;
        assert_eq!(
            slack,
            Duration::from_millis(3300),
            "запас изменился — пересчитать допущение о латентности зонда"
        );
    }

    #[test]
    fn carrier_is_lost_then_recovered() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let t_silent = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            table.tick(t_silent).sole_carrier(),
            None,
            "первый молчаливый тик только подозревает"
        );
        let t_lost = t_silent + PEER_JOB_INTERVAL;
        assert_eq!(table.tick(t_lost).sole_carrier(), Some(CarrierEvent::Lost));
        // Состояние не менялось — второго события быть не должно.
        assert_eq!(
            table.tick(t_lost + Duration::from_secs(4)).sole_carrier(),
            None,
            "событие обязано быть на ПЕРЕХОД, а не на каждый тик"
        );

        let t_back = t_lost + Duration::from_secs(10);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t_back,
        });
        assert_eq!(
            table.tick(t_back).sole_carrier(),
            Some(CarrierEvent::Recovered)
        );
    }

    /// Контрольная рука. Без неё детектор, который всегда молчит, и детектор,
    /// который всегда орёт, дают одинаково зелёный результат.
    #[test]
    fn regular_echo_never_reports_a_carrier_problem() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        // Эхо каждые 4 с (период `PEER_JOB_INTERVAL`) в течение минуты.
        for i in 0..15u64 {
            let t = t0 + Duration::from_secs(i * 4);
            table.apply_event(DiscoveryEvent::SelfEcho {
                interface: 0,
                at: t,
            });
            assert_eq!(
                table.tick(t).sole_carrier(),
                None,
                "несущая жива на тике {i}, жаловаться не на что"
            );
        }
    }

    /// `IFACE-AUTO-CARRY-FOUR` п.1, та самая сцена. Сменился собственный
    /// link-local адрес — своё эхо перестало узнаваться, потом снова начало.
    /// Числа взяты по худшей фазе, а не от балды:
    ///
    /// * эхо в 0, смена адреса в 1.6 (эхо состарилось на `ANNOUNCE_INTERVAL`)
    /// * тик в 6.6 — молчание уже больше `MCAST_ECHO_TIMEOUT`, и это ЛОЖЬ:
    ///   несущая цела, у нас просто другой адрес
    /// * эхо снова узнаётся в 7.2 = 1.6 + `PEER_JOB_INTERVAL` +
    ///   `ANNOUNCE_INTERVAL` (задача обновления заметила, анонс ушёл с новым
    ///   токеном)
    /// * подтверждающий тик в 10.6 видит эхо возрастом 3.4 с — жаловаться не
    ///   на что
    ///
    /// Снять подтверждение — тик в 6.6 доложит `Lost`, и человек уйдёт искать
    /// firewall, которого нет.
    #[test]
    fn an_address_change_does_not_read_as_a_lost_carrier() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let suspect_at = t0 + Duration::from_millis(6600);
        assert!(
            suspect_at.duration_since(t0) > MCAST_ECHO_TIMEOUT,
            "сцена обязана ДОХОДИТЬ до шва: без этого тест зелен по недосмотру"
        );
        assert_eq!(
            table.tick(suspect_at).sole_carrier(),
            None,
            "молчание замечено, но адрес мог смениться — доклад преждевременен"
        );

        // Задача обновления заметила смену, анонс ушёл с новым токеном, эхо
        // снова узнаётся.
        let echo_back = t0 + Duration::from_millis(7200);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: echo_back,
        });

        assert_eq!(
            table.tick(suspect_at + PEER_JOB_INTERVAL).sole_carrier(),
            None,
            "эхо вернулось до подтверждения — несущая не терялась"
        );
    }

    /// Контрольная рука к предыдущей: та же сцена, но эхо НЕ возвращается.
    /// Без неё «подтверждение», которое не докладывает никогда, был бы
    /// неотличим от правильного.
    #[test]
    fn a_carrier_that_stays_silent_is_still_reported_one_tick_later() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let suspect_at = t0 + Duration::from_millis(6600);
        assert_eq!(table.tick(suspect_at).sole_carrier(), None);
        assert_eq!(
            table.tick(suspect_at + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::Lost),
            "эхо так и не вернулось — это настоящая потеря, её обязаны назвать"
        );
    }

    /// Подозрение не имеет права накапливаться. Иначе после первой же потери
    /// и восстановления следующая доложится с ОДНОГО тика — то есть ровно тем
    /// дефектом, который мы чиним, только через раз.
    #[test]
    fn the_suspicion_does_not_survive_a_recovery() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        let first = t0 + Duration::from_millis(6600);
        assert_eq!(table.tick(first).sole_carrier(), None);
        assert_eq!(
            table.tick(first + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::Lost)
        );

        let back = first + Duration::from_secs(20);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: back,
        });
        assert_eq!(
            table.tick(back).sole_carrier(),
            Some(CarrierEvent::Recovered)
        );

        // Вторая потеря обязана снова стоить двух тиков.
        let second = back + MCAST_ECHO_TIMEOUT + Duration::from_millis(100);
        assert_eq!(
            table.tick(second).sole_carrier(),
            None,
            "подозрение пережило восстановление — второй раз доложили с одного тика"
        );
        assert_eq!(
            table.tick(second + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::Lost)
        );
    }

    /// Вторая половина той же пары, и её отсутствие поймал контрфакт: рука
    /// «подозрение не снимается вернувшимся эхом» проходила приёмку зелёной.
    /// Путь через `Lost → Recovered` был покрыт, путь «подозревали, эхо
    /// вернулось» — нет, а состояние после него ровно то же: подозрение,
    /// оставшееся жить. Следующее молчание тогда докладывается с ОДНОГО тика,
    /// то есть чинимый дефект возвращается через раз.
    #[test]
    fn the_suspicion_does_not_survive_a_returning_echo() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t0,
        });

        // Смена адреса: подозрение возникло и было снято вернувшимся эхом.
        assert_eq!(
            table.tick(t0 + Duration::from_millis(6600)).sole_carrier(),
            None
        );
        let echo_back = t0 + Duration::from_millis(7200);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: echo_back,
        });
        assert_eq!(
            table.tick(t0 + Duration::from_millis(10600)).sole_carrier(),
            None
        );

        // А теперь несущая теряется по-настоящему — и это снова стоит двух тиков.
        let silent = echo_back + MCAST_ECHO_TIMEOUT + Duration::from_millis(100);
        assert_eq!(
            table.tick(silent).sole_carrier(),
            None,
            "подозрение пережило снятие — следующее молчание доложено с одного тика"
        );
        assert_eq!(
            table.tick(silent + PEER_JOB_INTERVAL).sole_carrier(),
            Some(CarrierEvent::Lost)
        );
    }

    /// Трипвайр на КОНСТАНТЫ, а не на механизм.
    ///
    /// Сцена выше проверяет поведение при сегодняшних числах. Но подтверждение
    /// спасает не «всегда», а пока держится соотношение, и держится оно с
    /// запасом 3.3 с, который нигде больше не записан. Числа здесь литералами
    /// НАМЕРЕННО: привязка по именам констант следовала бы за их подкруткой и
    /// от неё не покраснела бы — это тот же класс, что «страж сторожит не ту
    /// пару».
    ///
    /// Что чинить, если покраснело: пересчитать неравенство и, если запас ушёл
    /// в минус, добавить второй подтверждающий тик — не править число здесь.
    #[test]
    fn the_confirming_tick_is_what_makes_the_constants_add_up() {
        assert_eq!(MCAST_ECHO_TIMEOUT, Duration::from_millis(6500));
        assert_eq!(ANNOUNCE_INTERVAL, Duration::from_millis(1600));
        assert_eq!(PEER_JOB_INTERVAL, Duration::from_secs(4));

        // Латентность зонда адреса. Стоит слагаемым НЕ для красоты: тикер в
        // `spawn_address_refresh` — `MissedTickBehavior::Delay`, а сам зонд
        // netlink round-trip через `spawn_blocking`, так что граница
        // обнаружения нового адреса = интервал ПЛЮС это. Значение принято за
        // ноль, и это ДОПУЩЕНИЕ, а не измерение: netlink на живой машине
        // отвечает за доли миллисекунды, но под нагрузкой пул blocking-потоков
        // может задержать вызов надолго. Запас ниже — разность с этим членом,
        // а не константа; зонд, отстающий дольше запаса, вернёт ложный `Lost`
        // — тот же дефект, только реже и невоспроизводимо.
        let probe_latency_assumed = Duration::ZERO;

        // Когда молчание будет замечено после смены адреса.
        let noticed = MCAST_ECHO_TIMEOUT - ANNOUNCE_INTERVAL;
        // Когда эхо снова начнёт узнаваться: зонд адреса + анонс новым токеном.
        let recovered = PEER_JOB_INTERVAL + probe_latency_assumed + ANNOUNCE_INTERVAL;
        // Один подтверждающий тик peer_jobs.
        let confirm_delay = PEER_JOB_INTERVAL;

        assert!(
            noticed + confirm_delay >= recovered,
            "подтверждение больше не покрывает окно смены адреса: замечаем в \
             {noticed:?}, докладываем через {confirm_delay:?}, а эхо возвращается \
             только в {recovered:?}"
        );
        assert!(
            noticed < recovered,
            "без подтверждения доклад приходится на {noticed:?}, а эхо возвращается \
             в {recovered:?} — ровно тот дефект, ради которого подтверждение и есть"
        );

        // Запас назван числом, а не словом: следующий читатель обязан видеть,
        // сколько именно у него есть и с чем он это делит.
        let slack = (noticed + confirm_delay) - recovered;
        assert_eq!(
            slack,
            Duration::from_millis(3300),
            "запас изменился — пересчитать допущение о латентности зонда"
        );
    }

    #[test]
    fn tick_drops_expired_peers() {
        let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));

        // До таймаута — пир жив.
        let outcome = table.tick(t0 + Duration::from_secs(10));
        assert!(outcome.disconnected.is_empty());
        assert_eq!(table.len(), 1);

        // Через 23s — пир expired.
        let outcome = table.tick(t0 + Duration::from_secs(23));
        assert_eq!(outcome.disconnected.len(), 1);
        assert_eq!(
            outcome.disconnected[0],
            "fe80::1".parse::<Ipv6Addr>().unwrap()
        );
        assert!(table.is_empty());
    }

    #[test]
    fn tick_does_not_reverse_immediately_after_first_seen() {
        let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));

        // Сразу после first-seen реверс не должен идти (фиктивный last_reverse_sent=t0).
        let outcome = table.tick(t0);
        assert!(
            outcome.reverse_targets.is_empty(),
            "{:?}",
            outcome.reverse_targets
        );

        // Через 3 секунды — ещё рано.
        let outcome = table.tick(t0 + Duration::from_secs(3));
        assert!(outcome.reverse_targets.is_empty());

        // Через 6 секунд — пора реверсить.
        let outcome = table.tick(t0 + Duration::from_secs(6));
        assert_eq!(outcome.reverse_targets.len(), 1);
        assert_eq!(
            outcome.reverse_targets[0].0,
            "fe80::1".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(outcome.reverse_targets[0].1, 2);
    }

    #[test]
    fn mark_reverse_sent_postpones_next_reverse() {
        let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));

        // t0+6s → реверс готов.
        let t_reverse = t0 + Duration::from_secs(6);
        let outcome = table.tick(t_reverse);
        assert_eq!(outcome.reverse_targets.len(), 1);

        // Caller "отправил" → отмечаем.
        table.mark_reverse_sent("fe80::1".parse().unwrap(), t_reverse);

        // Через ещё 3 секунды — рано для следующего.
        let outcome = table.tick(t_reverse + Duration::from_secs(3));
        assert!(outcome.reverse_targets.is_empty());

        // Через ещё 6 секунд — снова пора.
        let outcome = table.tick(t_reverse + Duration::from_secs(6));
        assert_eq!(outcome.reverse_targets.len(), 1);
    }

    #[test]
    fn expired_peer_is_not_in_reverse_targets() {
        let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));

        // t0+30s: и expired, и формально готов к реверсу — должен попасть только в disconnected.
        let outcome = table.tick(t0 + Duration::from_secs(30));
        assert_eq!(outcome.disconnected.len(), 1);
        assert!(outcome.reverse_targets.is_empty());
    }

    #[test]
    fn two_peers_tracked_independently() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        let _ = table.apply_event(alive("fe80::1", 2, t0));
        let _ = table.apply_event(alive("fe80::2", 2, t0 + Duration::from_secs(1)));
        assert_eq!(table.len(), 2);

        // Первый замолчал, второй продолжает слышаться.
        let t1 = t0 + Duration::from_secs(10);
        let _ = table.apply_event(alive("fe80::2", 2, t1));

        let outcome = table.tick(t0 + Duration::from_secs(25));
        assert_eq!(
            outcome.disconnected,
            vec!["fe80::1".parse::<Ipv6Addr>().unwrap()]
        );
        assert_eq!(table.len(), 1);
    }
}
