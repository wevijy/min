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
    pub carrier: Option<CarrierEvent>,
}

/// Pure-state peer registry. Не владеет сокетами и не имеет background task'ов;
/// сетевые действия делает caller, опираясь на [`TickOutcome`].
pub struct PeerTable {
    peers: HashMap<Ipv6Addr, PeerState>,
    timeout: Duration,
    reverse_interval: Duration,
    /// `IFACE-AUTO-LIMITS` п.4: когда последний раз слышали СВОЙ multicast.
    last_self_echo: Option<Instant>,
    /// Отдельно от `last_self_echo`, потому что «ни разу» и «перестало» —
    /// разные диагнозы с разным лечением.
    carrier_lost: bool,
    /// `NeverHeard` эмитится один раз, иначе он забил бы лог каждые 4 с.
    never_heard_reported: bool,
    /// Момент первого тика. Часов у модуля нет намеренно (весь смысл —
    /// детерминированный тест с инжекцией `Instant`), поэтому «когда мы
    /// начали слушать» узнаётся от вызывающего, а не из `Instant::now()`.
    first_tick_at: Option<Instant>,
    mcast_echo_timeout: Duration,
}

impl PeerTable {
    pub fn new(timeout: Duration, reverse_interval: Duration) -> Self {
        Self {
            peers: HashMap::new(),
            timeout,
            reverse_interval,
            last_self_echo: None,
            carrier_lost: false,
            never_heard_reported: false,
            first_tick_at: None,
            mcast_echo_timeout: super::group::MCAST_ECHO_TIMEOUT,
        }
    }

    /// Default timings из reference RNS.
    pub fn with_default_timings() -> Self {
        Self::new(
            super::group::PEERING_TIMEOUT,
            super::group::REVERSE_PEERING_INTERVAL,
        )
    }

    /// Применить multicast event. Возвращает [`PeerEvent::Connected`] только при
    /// first-seen, иначе `None` (re-announce/refresh — тихое обновление `last_heard`).
    pub fn apply_event(&mut self, event: DiscoveryEvent) -> Option<PeerEvent> {
        let DiscoveryEvent::PeerAlive { addr, scope_id, at } = event else {
            // `IFACE-AUTO-LIMITS` п.4: `SelfEcho` больше не выбрасывается.
            // Событие существовало и раньше, но потребитель его игнорировал,
            // поэтому «multicast режется» было неотличимо от «соседей нет» —
            // ровно тот класс, что `feedback_no_instrument_reads_as_coverage`.
            //
            // Отметка ставится по ЧАСАМ ВЫЗЫВАЮЩЕГО (`self_echo_at`), а не
            // `Instant::now()` здесь: модуль сознательно без часов, чтобы
            // тест мог проиграть суточное окно за миллисекунды.
            if let DiscoveryEvent::SelfEcho { at } = event {
                self.last_self_echo = Some(at);
            }
            return None;
        };
        match self.peers.get_mut(&addr) {
            Some(state) => {
                state.last_heard = at;
                None
            }
            None => {
                let state = PeerState {
                    addr,
                    scope_id,
                    last_heard: at,
                    // фиктивно "только что слали реверс" → первый реверс через
                    // reverse_interval, а не мгновенно при first_seen.
                    last_reverse_sent: Some(at),
                };
                self.peers.insert(addr, state.clone());
                Some(PeerEvent::Connected(state))
            }
        }
    }

    /// Один тик peer_jobs. Удаляет expired пиров; собирает кандидатов на реверс.
    pub fn tick(&mut self, now: Instant) -> TickOutcome {
        let mut outcome = TickOutcome::default();
        let timeout = self.timeout;
        let reverse_interval = self.reverse_interval;

        self.peers.retain(|addr, state| {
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

        outcome.carrier = self.carrier_tick(now);
        outcome
    }

    /// `IFACE-AUTO-LIMITS` п.4, зеркало `AutoInterface.py:443-462`.
    ///
    /// Порядок веток значим: «ни разу не слышали» проверяется ПЕРВЫМ, иначе
    /// узел, у которого multicast режется firewall'ом, сообщал бы «Carrier
    /// lost» — то есть отправлял бы чинить не то.
    fn carrier_tick(&mut self, now: Instant) -> Option<CarrierEvent> {
        let started = *self.first_tick_at.get_or_insert(now);
        let Some(last) = self.last_self_echo else {
            // Эха не было НИ РАЗУ. Ждём одно окно, прежде чем обвинять сеть:
            // на старте своё эхо ещё физически не успело вернуться.
            if !self.never_heard_reported && now.duration_since(started) > self.mcast_echo_timeout {
                self.never_heard_reported = true;
                return Some(CarrierEvent::NeverHeard);
            }
            return None;
        };

        let silent = now.duration_since(last) > self.mcast_echo_timeout;
        match (silent, self.carrier_lost) {
            (true, false) => {
                self.carrier_lost = true;
                Some(CarrierEvent::Lost)
            }
            (false, true) => {
                self.carrier_lost = false;
                Some(CarrierEvent::Recovered)
            }
            // Состояние не менялось — молчим. Событие на каждый тик забило бы
            // лог и сделало бы редкий настоящий переход незаметным.
            _ => None,
        }
    }

    /// Отметить что реверс к `addr` был отправлен в момент `at`.
    /// Вызывать после реального `socket.send_to(&hash, ...)`.
    pub fn mark_reverse_sent(&mut self, addr: Ipv6Addr, at: Instant) {
        if let Some(state) = self.peers.get_mut(&addr) {
            state.last_reverse_sent = Some(at);
        }
    }

    pub fn peers(&self) -> impl Iterator<Item = &PeerState> {
        self.peers.values()
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::super::group::MCAST_ECHO_TIMEOUT;
    use super::*;

    fn alive(addr: &str, scope_id: u32, at: Instant) -> DiscoveryEvent {
        DiscoveryEvent::PeerAlive {
            addr: addr.parse().unwrap(),
            scope_id,
            at,
        }
    }

    #[test]
    fn first_seen_emits_connected() {
        let mut table = PeerTable::with_default_timings();
        let now = Instant::now();
        let event = table.apply_event(alive("fe80::1", 2, now));
        assert!(matches!(event, Some(PeerEvent::Connected(_))));
        assert_eq!(table.len(), 1);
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

        let event = table.apply_event(DiscoveryEvent::SelfEcho { at: t0 });
        assert!(event.is_none(), "своё эхо — не сосед");
        assert!(table.is_empty());

        // И вот чего раньше не было: эхо услышано, значит несущая жива, и
        // через окно молчания это станет `Lost`, а не `NeverHeard`.
        let out = table.tick(t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1));
        assert_eq!(out.carrier, Some(CarrierEvent::Lost));
    }

    /// Тот исход, ради которого п.4 и берётся: multicast не ходит вовсе.
    /// Именно он — единственное машинное свидетельство симптома
    /// `FT-net-1-discovery`, и он обязан отличаться от `Lost`.
    #[test]
    fn no_echo_since_start_reports_multicast_blocked_once() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();

        // Первое окно — молчим: своё эхо ещё физически не успело вернуться.
        assert_eq!(table.tick(t0).carrier, None);
        assert_eq!(table.tick(t0 + Duration::from_secs(1)).carrier, None);

        // Окно вышло, эха не было ни разу.
        assert_eq!(
            table
                .tick(t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1))
                .carrier,
            Some(CarrierEvent::NeverHeard)
        );
        // И только ОДИН раз — иначе он забьёт лог каждые 4 с и настоящий
        // редкий переход станет незаметен.
        assert_eq!(table.tick(t0 + Duration::from_secs(60)).carrier, None);
    }

    #[test]
    fn carrier_is_lost_then_recovered() {
        let mut table = PeerTable::with_default_timings();
        let t0 = Instant::now();
        table.apply_event(DiscoveryEvent::SelfEcho { at: t0 });

        let t_lost = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
        assert_eq!(table.tick(t_lost).carrier, Some(CarrierEvent::Lost));
        // Состояние не менялось — второго события быть не должно.
        assert_eq!(
            table.tick(t_lost + Duration::from_secs(4)).carrier,
            None,
            "событие обязано быть на ПЕРЕХОД, а не на каждый тик"
        );

        let t_back = t_lost + Duration::from_secs(10);
        table.apply_event(DiscoveryEvent::SelfEcho { at: t_back });
        assert_eq!(table.tick(t_back).carrier, Some(CarrierEvent::Recovered));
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
            table.apply_event(DiscoveryEvent::SelfEcho { at: t });
            assert_eq!(
                table.tick(t).carrier,
                None,
                "несущая жива на тике {i}, жаловаться не на что"
            );
        }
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
