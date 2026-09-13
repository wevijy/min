//! `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: **назван ли блокер верно** — проверка
//! прибором, а не чтением.
//!
//! Запись бэклога объясняет, почему многоинтерфейсный AutoInterface дорог, и
//! среди причин называет техническую невозможность: «у одного сокета
//! `IPV6_MULTICAST_IF` один, слать на N интерфейсов без `IPV6_PKTINFO` на
//! датаграмму нельзя, а его ни `socket2`, ни `tokio` удобно не дают».
//!
//! Посылка верна ровно про ОДИН сокет. Наша сборка сокета его и не разделяет:
//! `build_socket` берёт `cfg.ifindex` и ставит `IPV6_MULTICAST_IF` вместе с
//! `IPV6_JOIN_GROUP` при создании (`auto_iface/discovery.rs:138-140`), то есть
//! N интерфейсов — это N сокетов, и `IPV6_PKTINFO` в этой схеме не участвует
//! вовсе. Сцена ниже показывает это на живом ядре.
//!
//! **Что сцена доказывает и чего не доказывает.** Доказывает: два плеча
//! `discovery` на двух разных `ifindex` поднимаются одновременно, и ЯДРО
//! держит членство в группе на обоих устройствах сразу. Не доказывает, что
//! многоинтерфейсный узел готов, — остальная цена записи (N supervisor'ов, N
//! наборов состояния, разбор реверс-анонса при общем `SO_REUSEPORT`-порте)
//! этой сценой не тронута и остаётся в силе.
//!
//! Отсутствующий прибор здесь ПАДАЕТ, а не пропускается — тот же довод, что в
//! `netns_ifindex.rs`: тихий `return` читается как покрытие, которого нет.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::process::Command;
use std::time::Duration;

use min_transport::auto_iface::discovery::{start_mcast_leg, start_shared_reverse, OwnIdentities};
use min_transport::auto_iface::iface::InterfaceLabel;
use min_transport::auto_iface::{
    compute_multicast_group, descope_link_local, peering_hash, start_discovery,
    unicast_discovery_port, DiscoveryConfig, DiscoveryEvent, MulticastAddressType, MulticastScope,
    DEFAULT_GROUP_ID, PEERING_HASH_LEN,
};

/// Стоит у ребёнка, запущенного внутри namespace'а.
const CHILD_ENV: &str = "MIN_NETNS_TWO_CHILD";

/// Два dummy-устройства с закреплёнными MAC'ами: неподвижный MAC ⇒
/// неподвижный link-local по EUI-64, и сцена не уезжает в «сменился адрес».
const IFACES: [(&str, &str, &str); 2] = [
    ("mtwo0", "02:00:00:00:00:11", "fe80::ff:fe00:11"),
    ("mtwo1", "02:00:00:00:00:12", "fe80::ff:fe00:12"),
];

const DISCOVERY_PORT: u16 = 29720;
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(200);

/// Ввести процесс в namespace, перезапустив тестовый бинарь внутри него.
///
/// Возвращает `true`, если вызвавший — родитель и тело исполнять не должен.
fn run_scene_in_netns(test_name: &str) -> bool {
    if std::env::var(CHILD_ENV).is_ok() {
        return false; // мы уже внутри — исполняем тело
    }
    let exe = std::env::current_exe().expect("путь к тестовому бинарю");
    let status = Command::new("unshare")
        .args(["-Urn"])
        .arg(&exe)
        .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .status();

    match status {
        Ok(status) => assert!(
            status.success(),
            "сцена внутри netns упала — разбор выше по выводу ребёнка"
        ),
        Err(e) => panic!(
            "ПРИБОР ОТСУТСТВУЕТ: не удалось запустить `unshare -Urn` ({e}). Сцена \
             требует user namespaces (`/proc/sys/user/max_user_namespaces > 0`). \
             Отказаться можно только фильтром — `--skip netns`, и тогда утверждение \
             «блокер снимается по построению» не проверено ничем."
        ),
    }
    true
}

fn ip(args: &[&str]) -> String {
    let out = Command::new("ip")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("ПРИБОР ОТСУТСТВУЕТ: нет `ip` ({e}); сцена невозможна"));
    assert!(
        out.status.success(),
        "ip {args:?} упал: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn link_local(ifname: &str) -> Option<Ipv6Addr> {
    ip(&["-o", "-6", "addr", "show", "dev", ifname, "scope", "link"])
        .split_whitespace()
        .find(|t| t.starts_with("fe80"))
        .and_then(|t| t.split('/').next())
        .and_then(|t| t.parse().ok())
}

/// Поднять оба dummy-устройства. Возвращает `(ifname, ifindex, link-local)`
/// по одному на устройство.
///
/// Ждёт link-local: он появляется не мгновенно (DAD), и сцена, стартовавшая
/// раньше него, мерила бы не то.
async fn create_both() -> Vec<(String, u32, Ipv6Addr)> {
    let mut out = Vec::new();
    for (ifname, mac, expected) in IFACES {
        let _ = Command::new("ip").args(["link", "del", ifname]).output();
        ip(&["link", "add", ifname, "address", mac, "type", "dummy"]);
        ip(&["link", "set", ifname, "up"]);

        let mut settled = None;
        for _ in 0..100 {
            if let Some(addr) = link_local(ifname) {
                assert_eq!(
                    addr.to_string(),
                    expected,
                    "link-local {ifname} уехал от закреплённого MAC — сцена больше не \
                     про два независимых устройства"
                );
                settled = Some(addr);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let addr =
            settled.unwrap_or_else(|| panic!("ПРИБОР СЛОМАН: у {ifname} не появился link-local"));
        let idx = min_transport::auto_iface::if_nametoindex(ifname).expect("ifindex");
        out.push((ifname.to_string(), idx, addr));
    }
    // Справка об исполнении: устройств ровно два и индексы у них РАЗНЫЕ —
    // иначе «членство на обоих» было бы про одно и то же.
    assert_eq!(out.len(), 2);
    assert_ne!(out[0].1, out[1].1, "ifindex совпали — сцена вырождена");
    out
}

/// Членства в multicast-группе по версии ЯДРА, а не по версии нашего кода.
///
/// `/proc/net/igmp6` — инструмент вне проверяемого механизма, и в этом весь
/// смысл: своё эхо доставляется по членству в ПОРТУ, поэтому сокет, потерявший
/// членство в устройстве, услышал бы себя и выглядел бы здоровым.
fn group_membership_ifindexes(group: Ipv6Addr) -> Vec<u32> {
    let hex: String = group.octets().iter().map(|b| format!("{b:02x}")).collect();
    std::fs::read_to_string("/proc/net/igmp6")
        .expect("ПРИБОР ОТСУТСТВУЕТ: нет /proc/net/igmp6")
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let idx: u32 = f.next()?.parse().ok()?;
            let _dev = f.next()?;
            (f.next()? == hex).then_some(idx)
        })
        .collect()
}

fn scene_config(ifname: &str, ifindex: u32, own: Ipv6Addr) -> DiscoveryConfig {
    DiscoveryConfig {
        group_id: DEFAULT_GROUP_ID.to_vec(),
        mcast_addr: compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Temporary,
            MulticastScope::Link,
        ),
        ifname: ifname.to_string(),
        ifindex,
        own_link_local: own,
        discovery_port: DISCOVERY_PORT,
        announce_interval: ANNOUNCE_INTERVAL,
    }
}

/// Дождаться собственного эха на конкретном плече.
async fn heard_self_echo(
    events: &mut tokio::sync::mpsc::Receiver<DiscoveryEvent>,
    within: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return false;
        }
        match tokio::time::timeout(left, events.recv()).await {
            Ok(Some(DiscoveryEvent::SelfEcho { .. })) => return true,
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => return false,
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// Два плеча на двух `ifindex` живут одновременно, и членство в группе ядро
/// держит на ОБОИХ устройствах.
///
/// Это и есть опровержение названного блокера: `IPV6_PKTINFO` тут не нужен,
/// потому что сокетов не один, а по одному на интерфейс, и `IPV6_MULTICAST_IF`
/// у каждого свой — он ставится при сборке из `cfg.ifindex`.
///
/// Положительный контроль стоит первым и обязателен: вся сцена читает
/// «членство есть / нет», и если бы `dummy` в netns не нёс multicast вовсе,
/// плечи молчали бы, а `/proc/net/igmp6` при этом всё равно показывал бы
/// членство — то есть зелёное читалось бы как покрытие. Поэтому сначала
/// проверяем, что хотя бы одно плечо СЛЫШИТ себя, и только потом — что членств
/// два.
#[test]
fn two_discovery_legs_hold_group_membership_on_both_ifindexes() {
    if run_scene_in_netns("two_discovery_legs_hold_group_membership_on_both_ifindexes") {
        return;
    }

    runtime().block_on(async move {
        let devices = create_both().await;
        let group = compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Temporary,
            MulticastScope::Link,
        );

        // До старта членств быть не должно — иначе «два после» ничего не
        // отличает от «два было всегда».
        assert!(
            group_membership_ifindexes(group).is_empty(),
            "членство в группе существует ДО старта плеч — сцена грязная"
        );

        let mut legs = Vec::new();
        for (ifname, ifindex, own) in &devices {
            let cfg = scene_config(ifname, *ifindex, *own);
            let label = std::sync::Arc::new(InterfaceLabel::probe(ifname));
            legs.push(
                start_discovery(cfg, label)
                    .unwrap_or_else(|e| panic!("плечо на {ifname} не стартовало: {e}")),
            );
        }
        assert_eq!(legs.len(), 2, "справка: поднято плеч");

        // Положительный контроль: сцена реально несёт multicast.
        let mut legs_hearing_themselves = 0usize;
        for leg in legs.iter_mut() {
            if heard_self_echo(&mut leg.events, Duration::from_secs(5)).await {
                legs_hearing_themselves += 1;
            }
        }
        assert!(
            legs_hearing_themselves > 0,
            "ПРИБОР СЛОМАН: ни одно плечо не услышало себя — в этой сцене \
             отсутствие эха ничего не различает"
        );
        // Отдельным утверждением и с ДРУГИМ диагнозом: выше — «сцена не несёт
        // multicast», здесь — «несёт, но одно из плеч глухое». Второе было бы
        // настоящей находкой: `SO_REUSEPORT` на unicast раздаёт датаграмму
        // ОДНОМУ сокету из группы, и если бы то же правило действовало на
        // multicast, N плеч на одном порту слышали бы по очереди. Замер: 2 из
        // 2, пять прогонов подряд, при бюджете ожидания 5 с на плечо.
        assert_eq!(
            legs_hearing_themselves,
            legs.len(),
            "плечей слышит себя меньше, чем поднято: multicast на общем порту \
             достаётся не всем сокетам сразу"
        );

        // Собственно замер: два устройства, два членства, одна группа.
        let mut membership = group_membership_ifindexes(group);
        membership.sort_unstable();
        let mut expected: Vec<u32> = devices.iter().map(|(_, idx, _)| *idx).collect();
        expected.sort_unstable();
        assert_eq!(
            membership, expected,
            "ядро держит членство не на тех устройствах: узел с двумя NIC'ами \
             обязан быть в группе на обоих"
        );

        for leg in legs {
            leg.mcast_leg_task.abort();
            leg.address_task.abort();
            leg.unicast_recv_task.abort();
        }
    });
}
