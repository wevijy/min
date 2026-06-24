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

/// Результат одного тика peer_jobs.
#[derive(Default, Debug)]
pub struct TickOutcome {
    /// Пиры удалённые по timeout — caller должен эмитнуть [`PeerEvent::Disconnected`].
    pub disconnected: Vec<Ipv6Addr>,
    /// Пиры готовые к unicast реверсу — caller должен послать peering_hash на
    /// `[addr%scope_id]:DEFAULT_DISCOVERY_PORT` и потом вызвать [`PeerTable::mark_reverse_sent`].
    pub reverse_targets: Vec<(Ipv6Addr, u32)>,
}

/// Pure-state peer registry. Не владеет сокетами и не имеет background task'ов;
/// сетевые действия делает caller, опираясь на [`TickOutcome`].
pub struct PeerTable {
    peers: HashMap<Ipv6Addr, PeerState>,
    timeout: Duration,
    reverse_interval: Duration,
}

impl PeerTable {
    pub fn new(timeout: Duration, reverse_interval: Duration) -> Self {
        Self {
            peers: HashMap::new(),
            timeout,
            reverse_interval,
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
            return None; // SelfEcho — игнорим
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
                .map_or(true, |t| now.duration_since(t) > reverse_interval);
            if should_reverse {
                outcome.reverse_targets.push((state.addr, state.scope_id));
            }
            true
        });

        outcome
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

    #[test]
    fn self_echo_is_ignored() {
        let mut table = PeerTable::with_default_timings();
        let event = table.apply_event(DiscoveryEvent::SelfEcho);
        assert!(event.is_none());
        assert!(table.is_empty());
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
