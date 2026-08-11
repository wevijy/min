//! Поиск собственного link-local адреса + ifindex для заданного `ifname`.
//!
//! Под капотом — crate `if-addrs` (cross-platform обёртка над `getifaddrs(3)` на POSIX
//! и `GetAdaptersAddresses` на Windows). Это семантически то же что делает python-rns
//! (`RNS/Interfaces/util/netinfo.py` форкнутая копия `netifaces`), только без unsafe FFI
//! в нашем коде.

use std::io;
use std::net::Ipv6Addr;
use std::time::Duration;

use if_addrs::{get_if_addrs, IfAddr};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

/// Найти первый `fe80::*` адрес и ifindex для интерфейса `ifname`.
///
/// Зеркало алгоритма `AutoInterface.__init__` (строки 232-245 reference RNS):
/// итерируем AF_INET6 адреса, берём первый starts_with("fe80:"). Если ни одного нет —
/// ошибка `NotFound`.
pub fn find_link_local(ifname: &str) -> io::Result<(Ipv6Addr, u32)> {
    let interfaces = get_if_addrs()?;
    for iface in interfaces {
        if iface.name != ifname {
            continue;
        }
        let IfAddr::V6(v6) = iface.addr else {
            continue;
        };
        if !v6.is_link_local() {
            continue;
        }
        let idx = iface.index.ok_or_else(|| {
            io::Error::other(format!("interface {ifname} has link-local but no ifindex"))
        })?;
        return Ok((v6.ip, idx));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no link-local IPv6 address found on interface {ifname}"),
    ))
}

/// `IFACE-AUTO-LIMITS` п.3: что случилось с нашим собственным link-local
/// адресом между двумя зондами.
///
/// Три исхода, и различать их обязательно — как и у
/// [`CarrierEvent`](super::peer_table::CarrierEvent), лечатся они по-разному.
/// `Changed` — обычная жизнь DHCPv6 / смены сети / ротации privacy-extension:
/// сеть цела, а мы всё это время рассылали peering hash СТАРОГО адреса, и
/// соседи его молча отбрасывали (`discovery.rs` считает ожидаемый hash из
/// адреса отправителя датаграммы). `Vanished` — у интерфейса адреса нет
/// вовсе: он ушёл в down или обновление ещё в процессе; чинится не тем же.
///
/// Событие эмитится на ПЕРЕХОД, а не на каждый зонд: иначе `Vanished` забьёт
/// лог каждые 4 с и настоящая смена адреса в нём потеряется.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressEvent {
    /// Адрес интерфейса сменился. До закрытия п.3 это была молчаливая смерть
    /// discovery, неотличимая от «соседей рядом нет».
    Changed { from: Ipv6Addr, to: Ipv6Addr },
    /// Link-local у интерфейса больше нет. Последний известный адрес мы
    /// сознательно НЕ забываем (зеркало reference: `AutoInterface.py:405-446`
    /// при пустом ответе `list_addresses` тоже оставляет `adopted_interfaces`
    /// как есть) — иначе анонсировать было бы нечего.
    Vanished,
    /// Адрес появился снова после [`AddressEvent::Vanished`].
    Restored { to: Ipv6Addr },
}

/// Наблюдатель за собственным link-local адресом.
///
/// Зеркало блока «Check that the link-local address has not changed»
/// (`AutoInterface.py:405-446`), но без часов и без сокетов: сравнение —
/// чистая функция от результата зонда, поэтому смену адреса тест проигрывает
/// детерминированно, а не ждёт настоящего DHCPv6.
///
/// Разница с reference по объёму работы: RNS биндит data-listener на КОНКРЕТНЫЙ
/// link-local (`AutoInterface.py:424-441`) и вынужден пересоздавать UDP-сервер;
/// наш `data::build_data_socket` слушает `[::]`, поэтому сокет переживает смену
/// адреса и обновить нужно только две вещи — peering hash в анонсе и фильтр
/// self-echo.
pub struct LinkLocalWatcher {
    current: Option<Ipv6Addr>,
}

impl LinkLocalWatcher {
    /// Стартовое состояние — адрес, найденный при загрузке узла.
    pub fn new(initial: Ipv6Addr) -> Self {
        Self {
            current: Some(initial),
        }
    }

    /// Последний известный адрес; `None` — прямо сейчас его у интерфейса нет.
    pub fn current(&self) -> Option<Ipv6Addr> {
        self.current
    }

    /// Скормить результат очередного зонда [`find_link_local`].
    ///
    /// Порядок разбора значим. `NotFound` — это факт об интерфейсе («адреса
    /// нет»), а любая другая `io::Error` — сбой самого `getifaddrs(3)`, то
    /// есть отсутствие факта. Свалить их в одну ветку значило бы на каждый
    /// чих syscall'а объявлять адрес пропавшим и тут же восстановленным —
    /// пара ложных событий там, где ничего не произошло.
    pub fn observe(&mut self, probe: &io::Result<(Ipv6Addr, u32)>) -> Option<AddressEvent> {
        match probe {
            Ok((addr, _ifindex)) => match self.current {
                Some(current) if current == *addr => None,
                Some(current) => {
                    self.current = Some(*addr);
                    Some(AddressEvent::Changed {
                        from: current,
                        to: *addr,
                    })
                }
                None => {
                    self.current = Some(*addr);
                    Some(AddressEvent::Restored { to: *addr })
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => match self.current {
                Some(_) => {
                    self.current = None;
                    Some(AddressEvent::Vanished)
                }
                None => None,
            },
            // Сюда попадает и «link-local есть, а ifindex нет» (:30) — мы не
            // знаем адреса, годного к употреблению, но и утверждать, что его
            // не стало, оснований нет. Состояние не трогаем.
            Err(_) => None,
        }
    }
}

/// Запустить фоновое обновление собственного link-local адреса.
///
/// Возвращает `watch`-канал с ТЕКУЩИМ адресом (его читают анонс и оба фильтра
/// self-echo) и handle на задачу. В канал пишем только при `Changed`/`Restored`
/// — при `Vanished` последнее известное значение остаётся, потому что
/// анонсировать «ничего» нельзя.
///
/// `interval` в проде = [`PEER_JOB_INTERVAL`](super::group::PEER_JOB_INTERVAL):
/// в reference эта проверка живёт прямо внутри `peer_jobs`
/// (`AutoInterface.py:371-373,405`). У нас она отдельной задачей — `peer_jobs`
/// (наш `supervisor`) не знает имени интерфейса, а зонд ещё и блокирующий.
pub(crate) fn spawn_address_refresh(
    ifname: String,
    initial: Ipv6Addr,
    interval: Duration,
) -> (watch::Receiver<Ipv6Addr>, JoinHandle<()>) {
    let (tx, rx) = watch::channel(initial);
    let task = tokio::spawn(async move {
        let mut watcher = LinkLocalWatcher::new(initial);
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Первый tick у tokio мгновенный, а сверять на нём нечего: адрес
        // только что прочитан вызывающим.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            // `get_if_addrs` — netlink round-trip, на runtime его звать нельзя.
            let probe_ifname = ifname.clone();
            let Ok(probe) =
                tokio::task::spawn_blocking(move || find_link_local(&probe_ifname)).await
            else {
                return; // runtime гасится
            };
            let new_addr = match watcher.observe(&probe) {
                Some(AddressEvent::Changed { from, to }) => {
                    warn!(
                        %ifname, %from, %to,
                        "auto_iface: сменился собственный link-local адрес; \
                         peering hash пересчитан, соседи переоткроют нас в течение PEERING_TIMEOUT"
                    );
                    Some(to)
                }
                Some(AddressEvent::Vanished) => {
                    warn!(
                        %ifname,
                        "auto_iface: у интерфейса больше нет link-local адреса \
                         (интерфейс в down или обновление в процессе); анонсируем последний известный"
                    );
                    None
                }
                Some(AddressEvent::Restored { to }) => {
                    info!(%ifname, %to, "auto_iface: link-local адрес вернулся");
                    Some(to)
                }
                None => None,
            };
            if let Some(addr) = new_addr {
                if tx.send(addr).is_err() {
                    return; // AutoInterface остановлен
                }
            }
        }
    });
    (rx, task)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `lo` (Linux) / `lo0` (macOS) обычно не имеют fe80::* — это loopback. Тест
    /// проверяет что мы корректно возвращаем NotFound, а не panic'аем.
    #[test]
    fn no_link_local_on_loopback_or_missing_iface() {
        // `lo`/`lo0`: только `::1`/`127.0.0.1`, нет fe80::*.
        let err = find_link_local("lo").or_else(|_| find_link_local("lo0"));
        assert!(err.is_err());

        // Несуществующий iface.
        let err = find_link_local("definitely_not_real_iface_zzz9").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    fn addr(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn found(s: &str) -> io::Result<(Ipv6Addr, u32)> {
        Ok((addr(s), 2))
    }

    fn absent() -> io::Result<(Ipv6Addr, u32)> {
        Err(io::Error::new(io::ErrorKind::NotFound, "no link-local"))
    }

    /// Тот исход, ради которого п.3 и берётся: адрес сменился под нами.
    /// Именно он раньше молча убивал discovery — соседи считают ожидаемый
    /// peering hash из адреса ДАТАГРАММЫ, а мы анонсировали hash старого.
    #[test]
    fn a_new_address_is_reported_once_with_both_ends_named() {
        let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));

        assert_eq!(
            watcher.observe(&found("fe80::2")),
            Some(AddressEvent::Changed {
                from: addr("fe80::1"),
                to: addr("fe80::2"),
            })
        );
        assert_eq!(watcher.current(), Some(addr("fe80::2")));
        // Второй зонд того же адреса — уже не новость.
        assert_eq!(watcher.observe(&found("fe80::2")), None);
    }

    /// Контрольная рука. Без неё наблюдатель, который всегда молчит, и
    /// наблюдатель, который на каждый зонд кричит «сменился», дают одинаково
    /// зелёный результат.
    #[test]
    fn an_unchanged_address_never_reports_anything() {
        let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));
        for _ in 0..15 {
            assert_eq!(watcher.observe(&found("fe80::1")), None);
        }
        assert_eq!(watcher.current(), Some(addr("fe80::1")));
    }

    #[test]
    fn a_missing_address_is_reported_once_and_then_its_return() {
        let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));

        assert_eq!(watcher.observe(&absent()), Some(AddressEvent::Vanished));
        assert_eq!(watcher.current(), None, "адреса сейчас нет");
        // Событие — на переход: второй пустой зонд молчит.
        assert_eq!(watcher.observe(&absent()), None);

        assert_eq!(
            watcher.observe(&found("fe80::9")),
            Some(AddressEvent::Restored {
                to: addr("fe80::9")
            }),
            "возврат — это Restored, а не Changed: обвинять в смене нечего"
        );
        assert_eq!(watcher.current(), Some(addr("fe80::9")));
    }

    /// Сбой самого `getifaddrs(3)` — это отсутствие факта, а не факт об
    /// отсутствии адреса. Свалить его в `Vanished` значило бы выдавать пару
    /// ложных событий на каждый чих syscall'а.
    #[test]
    fn a_broken_syscall_is_not_a_missing_address() {
        let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));
        let broken: io::Result<(Ipv6Addr, u32)> = Err(io::Error::other("getifaddrs exploded"));

        assert_eq!(watcher.observe(&broken), None);
        assert_eq!(watcher.current(), Some(addr("fe80::1")));
    }

    /// Реальная задача на несуществующем интерфейсе: зонд всегда `NotFound`,
    /// значит в `watch` не должно уйти НИЧЕГО — анонсировать нам по-прежнему
    /// нечем, кроме последнего известного адреса.
    #[tokio::test]
    async fn refresh_task_keeps_the_last_known_address_when_probes_find_nothing() {
        let initial = addr("fe80::1");
        let (rx, task) = spawn_address_refresh(
            "definitely_not_real_iface_zzz9".to_string(),
            initial,
            Duration::from_millis(20),
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            *rx.borrow(),
            initial,
            "пустой зонд не имеет права затирать адрес"
        );
        drop(rx);
        task.abort();
    }
}
