// SPDX-License-Identifier: Apache-2.0
//! Supervisor: связывает [`DiscoveryHandle`] с [`PeerTable`], шлёт реверс-announce'ы.
//!
//! Запускает одну координирующую async task:
//! - читает `discovery.events` (`PeerAlive`/`SelfEcho`) → `peer_table.apply_event` →
//!   эмитит `PeerEvent::Connected` наружу;
//! - каждые `PEER_JOB_INTERVAL` (4s) делает `peer_table.tick` → эмитит
//!   `PeerEvent::Disconnected` и шлёт unicast peering_hash к каждому
//!   `reverse_target`.
//!
//! Reverse-target unicast уходит на `[addr%scope_id]:discovery_port+1` — на
//! unicast-порт эталона, а не на multicast-порт; см.
//! [`super::group::unicast_discovery_port`]. Отправка идёт через **тот же**
//! discovery-сокет (ядро различает по dest IP, source-порт ни одна из сторон
//! не смотрит: и мы, и эталон опознаём отправителя по адресу датаграммы —
//! `AutoInterface.py:365`).

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::discovery::{own_announce_token, DiscoveryHandle, OwnInterface};
use super::group::{
    scope_matches_interface, unicast_discovery_port, MAX_PEERS, MAX_UNCONFIRMED_PER_SCOPE,
    PEERING_HASH_LEN, PEER_JOB_INTERVAL,
};
use super::iface::InterfaceLabel;
use super::peer_table::{CarrierEvent, PeerEvent, PeerTable};

/// Handle на supervisor: события пир-таблицы наружу + JoinHandle на координатора.
///
/// Background-задачи discovery'я мы сюда же переносим — все
/// background задачи AutoInterface'а удобно держать в одном handle.
pub struct SupervisorHandle {
    pub peer_events: mpsc::Receiver<PeerEvent>,
    /// Receive loop of the shared multicast socket.
    pub mcast_recv_task: JoinHandle<()>,
    /// `IFACE-AUTO-CARRY-2b`: one task per adopted interface — each owns that
    /// interface's announce loop and rebuilds it on an ifindex change.
    pub announce_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-LIMITS` п.3: фоновое обновление собственного link-local,
    /// one per adopted interface. Живёт в discovery, а сюда переносится по
    /// тому же правилу «все background-задачи AutoInterface в одном handle».
    pub address_tasks: Vec<JoinHandle<()>>,
    /// `IFACE-AUTO-REVERSE-PORT`: приёмное плечо реверса — отдельный сокет на
    /// `discovery_port + 1`. Живёт в discovery, переносится сюда по тому же
    /// правилу «все background-задачи AutoInterface в одном handle».
    pub unicast_recv_task: JoinHandle<()>,
    pub coordinator_task: JoinHandle<()>,
    /// `TASK-204`: the data plane reports here every `(sender, scope_id)`
    /// whose frame passed its gates, and the table stops letting newcomers
    /// displace that peer ([`PeerTable::confirm`]). Fed with `try_send`: a
    /// report lost to a full channel is repeated by the peer's next frame.
    pub confirmations: mpsc::Sender<(Ipv6Addr, u32)>,
}

/// Capacity of [`SupervisorHandle::confirmations`]; the same as the other
/// channels of this module.
const CONFIRMATIONS_CAPACITY: usize = 64;

/// Фраза для события несущей.
///
/// Отображение «событие → фраза» сведено в одно место нарочно: три отдельных
/// сайта `warn!` невозможно проверить без сабскрайбера, а одна чистая функция
/// проверяется прямо. Уровень (`warn` против `info`) остаётся у вызывающего —
/// это его решение, а не свойство фразы.
pub(super) fn carrier_phrase(label: &InterfaceLabel, event: CarrierEvent) -> String {
    match event {
        CarrierEvent::NeverHeard => label.carrier_never_heard(),
        CarrierEvent::Lost => label.carrier_lost(),
        CarrierEvent::Recovered => label.carrier_recovered(),
    }
}

/// Куда уходит unicast реверс-анонс для пира.
///
/// Арифметика порта живёт ЗДЕСЬ, рядом с отправкой, а не в конфиге и не в
/// discovery: иначе «куда шлём» и «где слушаем» стали бы двумя утверждениями
/// под раздельной охраной, а шов между ними — без охраны вовсе.
///
/// `None` — только при `discovery_port == 65535`, см.
/// [`unicast_discovery_port`].
pub(super) fn reverse_dest(
    peer_addr: Ipv6Addr,
    scope_id: u32,
    discovery_port: u16,
) -> Option<SocketAddr> {
    let port = unicast_discovery_port(discovery_port)?;
    Some(SocketAddr::V6(SocketAddrV6::new(
        peer_addr, port, 0, scope_id,
    )))
}

/// Our address on the interface a datagram to `(peer_addr, scope_id)` leaves
/// through — `IFACE-AUTO-SINGLE-INTERFACE-ONLY`.
///
/// Same predicate as the receive gate ([`scope_matches_interface`]): a
/// link-local target belongs to the interface of its scope, a loopback target
/// (two Min on one host) has no scope and takes the first adopted interface,
/// as the single-interface code always did.
fn own_address_toward(
    peer_addr: Ipv6Addr,
    scope_id: u32,
    own: &[(Ipv6Addr, u32)],
) -> Option<Ipv6Addr> {
    own.iter()
        .find(|(_, ifindex)| scope_matches_interface(peer_addr, scope_id, *ifindex))
        .map(|(addr, _)| *addr)
}

/// Разослать unicast реверс-анонсы; вернуть адреса, до которых отправка удалась.
///
/// Токен — НАШЕГО текущего адреса, а не адреса получателя: приёмная сторона
/// сверяет hash с адресом отправителя датаграммы (`AutoInterface.py:365`).
/// Реверс несёт тот же токен, что и multicast-анонс, только unicast'ом
/// (`AutoInterface.py:480`).
///
/// `own` — `(address, ifindex)` of every adopted interface
/// (`IFACE-AUTO-SINGLE-INTERFACE-ONLY`). The datagram leaves through the
/// target's scope, so its source address is our address on THAT interface,
/// and the token must name exactly that address (the reference takes it from
/// the peer's own interface, `AutoInterface.py:477`). A target whose scope
/// matches none of ours — only reachable in a race with an ifindex rebuild —
/// is skipped alone; the next tick converges.
async fn send_reverse_announces(
    sock: &UdpSocket,
    targets: &[(Ipv6Addr, u32)],
    group_id: &[u8],
    own: &[(Ipv6Addr, u32)],
    discovery_port: u16,
) -> Vec<Ipv6Addr> {
    let mut sent = Vec::new();

    for &(peer_addr, scope_id) in targets {
        let Some(dest) = reverse_dest(peer_addr, scope_id, discovery_port) else {
            warn!(
                discovery_port,
                "реверс-анонс невозможен: порта discovery_port+1 не существует"
            );
            return sent;
        };
        let Some(own_addr) = own_address_toward(peer_addr, scope_id, own) else {
            warn!(
                %peer_addr,
                scope_id,
                "reverse announce impossible: target is on none of our interfaces"
            );
            continue;
        };
        let hash = own_announce_token(group_id, own_addr);
        match sock.send_to(&hash, dest).await {
            Ok(n) if n == PEERING_HASH_LEN => {
                debug!(%peer_addr, port = dest.port(), "reverse announce sent");
                sent.push(peer_addr);
            }
            Ok(n) => warn!(sent = n, "short send on reverse announce"),
            Err(e) => warn!(error=?e, %peer_addr, "reverse announce send failed"),
        }
    }
    sent
}

/// Запустить supervisor поверх готового [`DiscoveryHandle`].
///
/// `sock` — тот же `Arc<UdpSocket>` что используется discovery (для unicast реверсов).
/// `group_id` нужен чтобы для каждого реверса считать целевой peering_hash *получателя*
/// (auth payload = SHA-256(group_id || peer_addr_str)).
///
/// `discovery_port` — куда слать реверсы (тот же что и mcast discovery port).
pub fn start(
    mut discovery: DiscoveryHandle,
    group_id: Vec<u8>,
    discovery_port: u16,
    label: Arc<InterfaceLabel>,
) -> SupervisorHandle {
    let (peer_tx, peer_rx) = mpsc::channel::<PeerEvent>(64);
    let (confirm_tx, mut confirm_rx) = mpsc::channel::<(Ipv6Addr, u32)>(CONFIRMATIONS_CAPACITY);
    let mcast_recv_task = discovery.mcast_recv_task;
    let announce_tasks = discovery.announce_tasks;
    let address_tasks = discovery.address_tasks;
    let unicast_recv_task = discovery.unicast_recv_task;
    let own: Vec<OwnInterface> = discovery.own;
    let sock = discovery.sock;
    // `IFACE-AUTO-MULTI-REMAINDER` (4): a carrier phrase names the interface
    // whose echo changed, not the whole adopted set. `label` contributes only
    // the interfaces we do not listen on, as in `discovery::start`.
    let carrier_labels: Vec<InterfaceLabel> = discovery
        .adopted
        .into_iter()
        .map(|chosen| InterfaceLabel {
            chosen,
            others: label.others.clone(),
        })
        .collect();

    let coordinator_task = tokio::spawn(async move {
        let mut table = PeerTable::for_interfaces(carrier_labels.len());
        // `AUTOIFACE-PEER-TABLE-UNCAPPED`: сколько отказов уже названо вслух.
        // Доклад идёт на тике, а не на отказе: под флудом отказ приходит на
        // каждую датаграмму, и строка на отказ была бы вторым усилителем.
        let mut rejections_reported: u64 = 0;
        // `TASK-204`: the same, for displacements.
        let mut evictions_reported: u64 = 0;
        let mut peer_jobs = tokio::time::interval(PEER_JOB_INTERVAL);
        peer_jobs.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        info!("auto_iface supervisor started");

        loop {
            tokio::select! {
                maybe_event = discovery.events.recv() => {
                    let Some(event) = maybe_event else {
                        warn!("discovery channel closed, supervisor exiting");
                        return;
                    };
                    let connected = table.apply_event(event);
                    // `TASK-204`: a displaced peer leaves the data plane's
                    // live set before the newcomer joins it.
                    let displaced = table.take_evicted().into_iter().map(PeerEvent::Disconnected);
                    for peer_event in displaced.chain(connected) {
                        if peer_tx.send(peer_event).await.is_err() {
                            debug!("peer_events receiver dropped, supervisor exiting");
                            return;
                        }
                    }
                }
                Some((addr, scope_id)) = confirm_rx.recv() => {
                    if table.confirm(addr, scope_id) {
                        debug!(%addr, scope_id, "auto_iface: peer confirmed by traffic");
                    }
                }
                _ = peer_jobs.tick() => {
                    let now = Instant::now();
                    let outcome = table.tick(now);

                    // `IFACE-AUTO-LIMITS` п.4: состояние несущей. До этой
                    // правки `SelfEcho` доезжал сюда и выбрасывался, поэтому
                    // «наш multicast не ходит» было неотличимо от «соседей
                    // рядом нет» — а это ровно симптом `FT-net-1-discovery`,
                    // и лечится он в трёх случаях по-разному.
                    // The table is sized by `carrier_labels` above, so every
                    // reported position has its label.
                    for (interface, event) in outcome.carrier {
                        let phrase = carrier_phrase(&carrier_labels[interface], event);
                        match event {
                            CarrierEvent::Recovered => info!("{phrase}"),
                            CarrierEvent::NeverHeard | CarrierEvent::Lost => warn!("{phrase}"),
                        }
                    }

                    // `AUTOIFACE-PEER-TABLE-UNCAPPED`: отказ потолка иначе
                    // молчалив, и «соседей нет» стало бы неотличимо от
                    // «таблица забита чужими адресами».
                    let rejected_now = table.rejected();
                    if rejected_now > rejections_reported {
                        warn!(
                            since_last_tick = rejected_now - rejections_reported,
                            total = rejected_now,
                            cap = MAX_PEERS,
                            "auto_iface: таблица пиров заполнена, новые соседи отвергаются — \
                             либо в сегменте больше узлов, чем потолок, либо кто-то называет \
                             новые адреса источника"
                        );
                        rejections_reported = rejected_now;
                    }
                    let evicted_now = table.evicted();
                    if evicted_now > evictions_reported {
                        warn!(
                            since_last_tick = evicted_now - evictions_reported,
                            total = evicted_now,
                            quota = MAX_UNCONFIRMED_PER_SCOPE,
                            "auto_iface: new neighbours displace unconfirmed ones — the \
                             interface's quota of peers without accepted traffic is full; \
                             either many nodes appeared at once, or someone is naming \
                             new source addresses"
                        );
                        evictions_reported = evicted_now;
                    }

                    for addr in outcome.disconnected {
                        let _ = peer_tx.send(PeerEvent::Disconnected(addr)).await;
                    }

                    // `borrow()` holds the lock: take the values BEFORE await.
                    let own_now: Vec<(Ipv6Addr, u32)> =
                        own.iter().map(OwnInterface::current).collect();
                    let delivered = send_reverse_announces(
                        &sock,
                        &outcome.reverse_targets,
                        &group_id,
                        &own_now,
                        discovery_port,
                    )
                    .await;
                    for peer_addr in delivered {
                        table.mark_reverse_sent(peer_addr, Instant::now());
                    }
                }
            }
        }
    });

    SupervisorHandle {
        peer_events: peer_rx,
        mcast_recv_task,
        announce_tasks,
        address_tasks,
        unicast_recv_task,
        coordinator_task,
        confirmations: confirm_tx,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::discovery::build_unicast_socket;
    use super::super::group::{DEFAULT_DISCOVERY_PORT, DEFAULT_GROUP_ID};
    use super::*;

    /// Пара соседних портов: `base` держит «ловушка» (эксклюзивный сокет без
    /// `SO_REUSEPORT`, поэтому он — надёжный свидетель того, что на
    /// `discovery_port` НИЧЕГО не прилетело), `base + 1` отдан боевому
    /// unicast-сокету. Порт ищется эфемерный, а не 29716: тест не имеет права
    /// драться за боевой порт с работающим на машине узлом.
    async fn decoy_and_listener() -> (UdpSocket, UdpSocket, u16) {
        for _ in 0..64 {
            let decoy = UdpSocket::bind("[::]:0").await.expect("bind decoy");
            let base = decoy.local_addr().expect("decoy addr").port();
            if let Ok(listener) = build_unicast_socket(base) {
                // Порт приёмника проверяем ЧИСЛОМ, а не доверием к имени
                // функции: сокет, севший не туда, иначе прикинулся бы
                // «занятым портом» и увёл сцену в бесконечный retry.
                let bound = listener.local_addr().expect("listener addr").port();
                assert_eq!(
                    bound,
                    base + 1,
                    "боевой unicast-сокет обязан слушать discovery_port+1"
                );
                return (decoy, listener, base);
            }
        }
        panic!(
            "не нашли свободную пару соседних портов за 64 попытки — \
             либо машина забита, либо build_unicast_socket сел на занятый порт"
        );
    }

    /// Шов «событие несущей → фраза». Три сайта `warn!` тестом не увидеть,
    /// поэтому отображение сведено в одну функцию — и вот она проверяется.
    /// Перепутанные местами `NeverHeard` и `Lost` дали бы человеку диагноз
    /// «эха не было ни разу» там, где оно было и пропало, а это разные
    /// неисправности.
    #[test]
    fn each_carrier_event_renders_its_own_phrase() {
        let label = InterfaceLabel {
            chosen: "eth0".to_string(),
            others: vec!["wlan0".to_string()],
        };

        assert_eq!(
            carrier_phrase(&label, CarrierEvent::NeverHeard),
            label.carrier_never_heard()
        );
        assert_eq!(
            carrier_phrase(&label, CarrierEvent::Lost),
            label.carrier_lost()
        );
        assert_eq!(
            carrier_phrase(&label, CarrierEvent::Recovered),
            label.carrier_recovered()
        );

        // И они действительно РАЗНЫЕ — иначе равенства выше держались бы на
        // одной и той же строке и не значили бы ничего.
        let never = carrier_phrase(&label, CarrierEvent::NeverHeard);
        let lost = carrier_phrase(&label, CarrierEvent::Lost);
        let back = carrier_phrase(&label, CarrierEvent::Recovered);
        assert_ne!(never, lost);
        assert_ne!(lost, back);
        assert_ne!(never, back);
    }

    /// `IFACE-AUTO-REVERSE-PORT`, ради чего всё: реверс обязан уходить на
    /// `discovery_port + 1` — туда, где эталон его слушает, — и обязан НЕ
    /// уходить на `discovery_port`, где эталон глух (свой multicast-сокет он
    /// биндит на multicast-адрес, `AutoInterface.py:290-296`).
    ///
    /// Различитель ловит ИМЕННО порт, а не факт отправки: приёмников два, и
    /// требуются оба исхода сразу — на боевом токен пришёл, на ловушке за то
    /// же время не пришло ничего. «Отправка была» на этой сцене не зеленит
    /// ничего сама по себе: датаграмма, ушедшая не туда, красит вторую
    /// половину, а не ушедшая вовсе — первую.
    ///
    /// Приёмник тут не самодельный, а боевой [`build_unicast_socket`] —
    /// иначе «куда шлём» и «где слушаем» остались бы двумя утверждениями под
    /// раздельной охраной, а шов между ними без охраны.
    #[tokio::test]
    async fn a_reverse_announce_lands_on_the_unicast_port_and_never_on_the_discovery_port() {
        let (decoy, listener, base) = decoy_and_listener().await;
        let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
        let ours: Ipv6Addr = "fe80::1".parse().unwrap();

        let delivered = send_reverse_announces(
            &sender,
            &[(Ipv6Addr::LOCALHOST, 0)],
            DEFAULT_GROUP_ID,
            &[(ours, 0)],
            base,
        )
        .await;
        assert_eq!(
            delivered,
            vec![Ipv6Addr::LOCALHOST],
            "заготовка: отправка обязана удаться, иначе сцена ничего не проверяет"
        );

        // Половина первая: пришло на `base + 1`, и это наш токен, а не мусор.
        let mut buf = [0u8; PEERING_HASH_LEN];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), listener.recv_from(&mut buf))
            .await
            .expect("реверс не пришёл на discovery_port+1")
            .expect("recv на unicast-сокете");
        assert_eq!(n, PEERING_HASH_LEN);
        assert_eq!(
            buf,
            own_announce_token(DEFAULT_GROUP_ID, ours),
            "реверс несёт токен НАШЕГО адреса"
        );

        // Половина вторая: на `base` за то же время не прилетело ничего.
        let mut stray = [0u8; PEERING_HASH_LEN];
        let idle =
            tokio::time::timeout(Duration::from_millis(300), decoy.recv_from(&mut stray)).await;
        assert!(
            idle.is_err(),
            "на discovery_port прилетела датаграмма ({idle:?}) — реверс ушёл туда, где эталон глух"
        );
    }

    /// Обратная половина того же: `discovery_port` подставлен на границу, где
    /// следующего порта не существует. Отправки быть не должно, и падать тоже.
    #[tokio::test]
    async fn a_reverse_announce_refuses_the_port_that_has_no_successor() {
        assert_eq!(reverse_dest(Ipv6Addr::LOCALHOST, 0, u16::MAX), None);

        let sender = UdpSocket::bind("[::1]:0").await.expect("bind sender");
        let delivered = send_reverse_announces(
            &sender,
            &[(Ipv6Addr::LOCALHOST, 0)],
            DEFAULT_GROUP_ID,
            &[("fe80::1".parse().unwrap(), 0)],
            u16::MAX,
        )
        .await;
        assert!(delivered.is_empty(), "отправлять было некуда");
    }

    /// Дефолтная сцена, названная числом: от 29716 реверс идёт на 29717.
    #[test]
    fn the_default_reverse_destination_is_the_reference_unicast_port() {
        let dest = reverse_dest("fe80::2".parse().unwrap(), 3, DEFAULT_DISCOVERY_PORT)
            .expect("29716 + 1 существует");
        assert_eq!(dest.port(), 29717, "`AutoInterface.py:173,482`");
        let SocketAddr::V6(v6) = dest else {
            panic!("реверс обязан быть v6: {dest:?}")
        };
        assert_eq!(v6.scope_id(), 3, "link-local без scope_id никуда не уедет");
    }

    /// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: у двух интерфейсов свои link-local
    /// адреса, и цель, услышанная на интерфейсе A, обязана получить токен
    /// АДРЕСА A — перепутать с адресом B значит слать заведомо невалидный для
    /// приёмной стороны кадр (та сверяет hash с адресом ОТПРАВИТЕЛЯ датаграммы,
    /// а не с содержимым). Pure function: a loopback bench cannot address a
    /// link-local target; the end-to-end half is the netns scene.
    #[test]
    fn a_reverse_announce_carries_our_address_on_the_targets_own_interface() {
        let addr_a: Ipv6Addr = "fe80::a".parse().unwrap();
        let addr_b: Ipv6Addr = "fe80::b".parse().unwrap();
        let own = [(addr_a, 7u32), (addr_b, 9u32)];

        assert_eq!(
            own_address_toward("fe80::2".parse().unwrap(), 7, &own),
            Some(addr_a)
        );
        assert_eq!(
            own_address_toward("fe80::3".parse().unwrap(), 9, &own),
            Some(addr_b),
            "the second interface's target gets the second interface's address"
        );
        // Race with an ifindex rebuild: the target was heard on an index that
        // is no longer ours. Skip it rather than guess an address.
        assert_eq!(
            own_address_toward("fe80::2".parse().unwrap(), 42, &own),
            None
        );
        // Control: a loopback target has no scope — the pre-multi behaviour.
        assert_eq!(
            own_address_toward(Ipv6Addr::LOCALHOST, 0, &own),
            Some(addr_a)
        );
    }

    /// Токен реверса зависит от НАШЕГО адреса и ни от чего больше.
    ///
    /// Прежняя формулировка (`reverse_hash_for(group_id, peer_addr)`) зашивала
    /// hash получателя, и такой кадр приёмная сторона обязана была отбросить —
    /// см. контрфакт `discovery::tests::
    /// a_peering_token_is_accepted_only_when_it_names_its_own_sender`. Страховка
    /// от асимметричной слышимости не работала вовсе и молча.
    #[test]
    fn a_reverse_announce_carries_the_token_of_our_own_address() {
        let ours: Ipv6Addr = "fe80::1".parse().unwrap();
        let token = own_announce_token(b"reticulum", ours);

        // Golden RNS: SHA-256(b"reticulum" + b"fe80::1").
        let expected = "97b25576749ea936b0d8a8536ffaf442d157cf47d460dcf13c48b7bd18b6c163";
        assert_eq!(hex::encode(token), expected);
        assert_eq!(token.len(), PEERING_HASH_LEN);

        // И он отличается от токена получателя — ровно поэтому старый реверс
        // гарантированно не проходил валидацию.
        let peers_token = own_announce_token(b"reticulum", "fe80::2".parse().unwrap());
        assert_ne!(token, peers_token);
    }
}
