// SPDX-License-Identifier: Apache-2.0
//! `IFACE-AUTO-CARRY-2b`: сцена настоящей смены `ifindex` под работающим узлом.
//!
//! Сцена живёт в собственном network namespace: `unshare -Urn` даёт root
//! ВНУТРИ namespace'а непривилегированному процессу, поэтому `ip link
//! add/del` здесь работает без sudo. Тест перезапускает сам себя внутрь —
//! попасть в namespace может процесс, а не команда.
//!
//! Половина сцены, которую легко потерять: MAC закрепляется литералом. Без
//! этого пере-созданный `dummy0` получает новый MAC, вместе с ним новый
//! link-local по EUI-64 — и сцена превращается в «сменился адрес», проходя
//! мимо проверяемого механизма.
//!
//! Отсутствующий прибор здесь ПАДАЕТ, а не пропускается: `#[ignore]`, тихий
//! `return` и «пропущено по переменной окружения» одинаково читаются как
//! покрытие, которого нет. Отказаться можно фильтром (`--skip netns`) — тогда
//! отсутствие проверки видно в команде, а не спрятано в коде.

use std::net::Ipv6Addr;
use std::process::Command;
use std::time::Duration;

use min_transport::auto_iface::iface::InterfaceLabel;
use min_transport::auto_iface::{
    compute_multicast_group, start_discovery, DiscoveryConfig, DiscoveryEvent,
    MulticastAddressType, MulticastScope, DEFAULT_GROUP_ID,
};

/// Стоит у ребёнка, запущенного внутри namespace'а.
const CHILD_ENV: &str = "MIN_NETNS_CHILD";

const IFNAME: &str = "dummy0";
/// Закреплённый MAC: неподвижный MAC ⇒ неподвижный link-local по EUI-64.
const MAC: &str = "02:00:00:00:00:01";
/// Он же, выведенный по EUI-64 — держим литералом, чтобы сцена падала, если
/// ядро вдруг выведет адрес иначе, а не молча поехала мимо механизма.
const EXPECTED_LINK_LOCAL: &str = "fe80::ff:fe00:1";

const DISCOVERY_PORT: u16 = 29716;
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
             Отказаться можно только фильтром — `--skip netns`, и тогда механизм \
             смены ifindex не проверен ничем."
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

fn link_local() -> Option<Ipv6Addr> {
    ip(&["-o", "-6", "addr", "show", "dev", IFNAME, "scope", "link"])
        .split_whitespace()
        .find(|t| t.starts_with("fe80"))
        .and_then(|t| t.split('/').next())
        .and_then(|t| t.parse().ok())
}

/// Поднять `dummy0` заново. Возвращает свежий `ifindex`.
///
/// Дожидается link-local: он появляется не мгновенно (DAD), и сцена, стартовавшая
/// раньше него, мерила бы не то.
async fn recreate_dummy() -> u32 {
    let _ = Command::new("ip").args(["link", "del", IFNAME]).output();
    ip(&["link", "add", IFNAME, "address", MAC, "type", "dummy"]);
    ip(&["link", "set", IFNAME, "up"]);

    for _ in 0..100 {
        if let Some(addr) = link_local() {
            assert_eq!(
                addr.to_string(),
                EXPECTED_LINK_LOCAL,
                "link-local уехал от закреплённого MAC — сцена больше не про смену \
                 одного лишь индекса"
            );
            return min_transport::auto_iface::if_nametoindex(IFNAME).expect("ifindex");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("ПРИБОР СЛОМАН: у {IFNAME} так и не появился link-local");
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

fn scene_config(ifindex: u32) -> DiscoveryConfig {
    DiscoveryConfig {
        group_id: DEFAULT_GROUP_ID.to_vec(),
        mcast_addr: compute_multicast_group(
            DEFAULT_GROUP_ID,
            MulticastAddressType::Temporary,
            MulticastScope::Link,
        ),
        ifname: IFNAME.to_string(),
        ifindex,
        own_link_local: link_local().expect("link-local"),
        discovery_port: DISCOVERY_PORT,
        announce_interval: ANNOUNCE_INTERVAL,
    }
}

/// Дождаться собственного эха. `None` — не пришло за отведённое время.
async fn wait_for_self_echo(
    events: &mut tokio::sync::mpsc::Receiver<DiscoveryEvent>,
    within: Duration,
) -> Option<Ipv6Addr> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        match tokio::time::timeout(left, events.recv()).await {
            Ok(Some(DiscoveryEvent::SelfEcho { .. })) => {
                return link_local();
            }
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => return None,
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ, и он обязателен.
///
/// Вся приёмка 2b читает «`SelfEcho` пришёл / не пришёл». Если `dummy` в netns
/// не отдаёт loopback вовсе, ВСЕ руки станут зелёными по отсутствию эха, и
/// сцена будет читаться как покрытие. Отличить это от найденного дефекта сама
/// сцена не может — поэтому она обязана сначала увидеть эхо на исправном
/// сокете. Не увидела — падает как СЛОМАННЫЙ ПРИБОР, и формулировка тут
/// важнее самого падения.
#[test]
fn the_scene_hears_its_own_multicast_before_anything_is_broken() {
    if run_scene_in_netns("the_scene_hears_its_own_multicast_before_anything_is_broken") {
        return;
    }

    runtime().block_on(async move {
        let ifindex = recreate_dummy().await;
        let cfg = scene_config(ifindex);
        let group = cfg.mcast_addr;
        let label = std::sync::Arc::new(InterfaceLabel::probe(IFNAME));
        let mut discovery = start_discovery(vec![cfg], label).expect("discovery starts");

        let heard = wait_for_self_echo(&mut discovery.events, Duration::from_secs(5)).await;
        assert!(
            heard.is_some(),
            "ПРИБОР СЛОМАН, а не дефект найден: dummy0 в netns не вернул собственное \
             multicast-эхо на ИСПРАВНОМ сокете. Всё, что сцена скажет дальше про \
             пропавшее эхо, будет ложью по умолчанию"
        );

        assert_eq!(
            group_membership_ifindexes(group),
            vec![ifindex],
            "ядро обязано числить членство ровно на том индексе, на котором мы его просили"
        );
    });
}

/// Тот исход, ради которого 2b и берётся: интерфейс пере-создан под работающим
/// узлом. Имя то же, link-local тот же, индекс новый — а сокет привязан к
/// старому.
///
/// Приёмка двойная, и вторая половина не украшение. `SelfEcho` в одиночку
/// сертифицирует «отправка жива И loopback жив», но НЕ «членство на правильном
/// устройстве»: своё эхо ядро доставляет по членству в порту, замерено. Сокет,
/// потерявший членство и сохранивший способность слать, прошёл бы такую
/// приёмку зелёным, оставшись глухим ко всему, что приходит по сети. Поэтому
/// членство спрашивается у ЯДРА через `/proc/net/igmp6` — инструмент вне
/// проверяемого механизма.
#[test]
fn a_new_ifindex_puts_the_node_back_on_the_group() {
    if run_scene_in_netns("a_new_ifindex_puts_the_node_back_on_the_group") {
        return;
    }

    runtime().block_on(async move {
        let first_index = recreate_dummy().await;
        let cfg = scene_config(first_index);
        let group = cfg.mcast_addr;
        let label = std::sync::Arc::new(InterfaceLabel::probe(IFNAME));
        let mut discovery = start_discovery(vec![cfg], label).expect("discovery starts");

        // Положительный контроль — та же обязанность, что и в первой сцене.
        assert!(
            wait_for_self_echo(&mut discovery.events, Duration::from_secs(5))
                .await
                .is_some(),
            "ПРИБОР СЛОМАН: эха нет ещё ДО смены индекса — дальше верить нечему"
        );
        assert_eq!(group_membership_ifindexes(group), vec![first_index]);

        // Собственно неисправность.
        let second_index = recreate_dummy().await;
        assert_ne!(
            second_index, first_index,
            "ПРИБОР СЛОМАН: пере-создание не сменило индекс, сцены не было"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        loop {
            if group_membership_ifindexes(group) == vec![second_index] {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "узел остался в группе на индексах {:?} вместо нового {second_index}: \
                 сокет привязан к устройству, которого больше нет, и всё приходящее \
                 по сети до него не доезжает",
                group_membership_ifindexes(group)
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        assert!(
            wait_for_self_echo(&mut discovery.events, Duration::from_secs(5))
                .await
                .is_some(),
            "членство переехало, а своё эхо не вернулось — отправка всё ещё уходит \
             в старый индекс"
        );
    });
}
