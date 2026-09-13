//! Поиск собственного link-local адреса + ifindex для заданного `ifname`.
//!
//! Под капотом — crate `if-addrs` (cross-platform обёртка над `getifaddrs(3)` на POSIX
//! и `GetAdaptersAddresses` на Windows). Это семантически то же что делает python-rns
//! (`RNS/Interfaces/util/netinfo.py` форкнутая копия `netifaces`), только без unsafe FFI
//! в нашем коде.

use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;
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

/// `IFACE-AUTO-LIMITS` п.2: интерфейс, пригодный для AutoInterface — то есть
/// уже отобранный по наличию link-local IPv6.
///
/// Отдельный тип, а не кортеж, ровно ради одного: **правило выбора обязано
/// быть чистой функцией**, которую можно проверить тестом на синтетическом
/// списке. Иначе оно проверяется только машиной, на которой его писали, и
/// «работает у меня» становится всем доказательством.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfaceCandidate {
    pub name: String,
    pub addr: Ipv6Addr,
    pub index: u32,
    /// `IFF_POINTOPOINT`. VPN/туннель: L2-сегмента, по которому ищут соседей,
    /// у него нет.
    pub is_p2p: bool,
    pub is_loopback: bool,
    pub is_down: bool,
}

/// Имена, которые пропускаем всегда. Список — зеркало эталона
/// (`AutoInterface.ALL_IGNORE_IFS` + `ANDROID_IGNORE_IFS`), но **префиксами**:
/// у эталона перечислены `rmnet0`..`rmnet7` поимённо, и на аппаратах с
/// `rmnet_data0` его фильтр промахивается.
const IGNORED_IFACE_PREFIXES: &[&str] = &["lo", "dummy", "tun", "rmnet"];

/// Порядок предпочтения при выборе ОДНОГО интерфейса: Wi-Fi → проводной →
/// всё остальное (мосты, docker, кто угодно с link-local).
fn iface_rank(name: &str) -> u8 {
    if name.starts_with("wlan") || name.starts_with("wl") {
        0
    } else if name.starts_with("eth") || name.starts_with("en") {
        1
    } else {
        2
    }
}

/// Годится ли кандидат в AutoInterface. Отдельным именем — потому что
/// пригодность спрашивают ДВОЕ: сам выбор и сообщения о том, чего мы не
/// слушаем. Разъехавшись, они начали бы называть «пригодным» разное, и
/// диагноз «рядом есть рабочий интерфейс» перестал бы что-либо значить.
pub fn is_suitable(c: &IfaceCandidate) -> bool {
    !c.is_loopback
        && !c.is_down
        && !c.is_p2p
        && !IGNORED_IFACE_PREFIXES.iter().any(|p| c.name.starts_with(p))
}

/// `IFACE-AUTO-LIMITS` п.2: выбрать интерфейс для AutoInterface из списка
/// кандидатов. Чистая функция — часов, сокетов и системных вызовов внутри нет.
///
/// **Чем отличается от эталона и почему.** Эталон
/// (`AutoInterface.py:215-250`) фильтрует только по именам и адаптирует ВСЕ
/// подходящие интерфейсы сразу. Здесь добавлен отсев `is_p2p`, которого у него
/// нет, и он не косметический: на машине разработки два интерфейса с
/// link-local — `wlan0` и `amn0` (VPN, `POINTOPOINT`, MTU 1376). У
/// точка-точка-линка нет широковещательного сегмента, на котором ищут соседей,
/// поэтому multicast туда — это гарантированно ноль соседей и трафик в
/// туннель. Имени `amn0` ни в одном списке эталона нет и быть не может:
/// туннели называются как угодно, а флаг у них один и тот же.
///
/// Возвращает `None`, если пригодных нет — вызывающий обязан сказать об этом
/// вслух, а не молча слушать пустоту.
pub fn select_auto_interface(candidates: &[IfaceCandidate]) -> Option<&IfaceCandidate> {
    candidates
        .iter()
        .filter(|c| is_suitable(c))
        // Порядок детерминирован до последнего: сначала ранг, потом имя.
        // Иначе выбор зависел бы от порядка выдачи `getifaddrs(3)`, и один и
        // тот же узел на одной и той же машине мог бы выбрать разное.
        .min_by(|a, b| {
            iface_rank(&a.name)
                .cmp(&iface_rank(&b.name))
                .then_with(|| a.name.cmp(&b.name))
        })
}

/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: как [`select_auto_interface`], но берёт
/// ВСЕ пригодные, а не одного лучшего.
///
/// Эталон (`AutoInterface.py:215-250`) адаптирует каждый интерфейс с
/// link-local сразу, а не выбирает один. Ранжирование здесь не для отбора
/// (кандидатов берут всех) — только чтобы порядок в возвращённом списке (и в
/// логе, который его печатает) был детерминирован между запусками.
pub fn select_all_auto_interfaces(candidates: &[IfaceCandidate]) -> Vec<&IfaceCandidate> {
    let mut out: Vec<&IfaceCandidate> = candidates.iter().filter(|c| is_suitable(c)).collect();
    out.sort_by(|a, b| {
        iface_rank(&a.name)
            .cmp(&iface_rank(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// Собрать кандидатов из системы: интерфейсы, у которых есть link-local IPv6.
pub fn list_iface_candidates() -> io::Result<Vec<IfaceCandidate>> {
    let mut out: Vec<IfaceCandidate> = Vec::new();
    for iface in get_if_addrs()? {
        let IfAddr::V6(v6) = &iface.addr else {
            continue;
        };
        if !v6.is_link_local() {
            continue;
        }
        let Some(index) = iface.index else {
            continue;
        };
        // Один интерфейс — одна запись: у него может быть несколько
        // link-local адресов (privacy-extensions), а нам нужен первый, как и
        // эталону.
        if out.iter().any(|c| c.name == iface.name) {
            continue;
        }
        out.push(IfaceCandidate {
            name: iface.name.clone(),
            addr: v6.ip,
            index,
            is_p2p: iface.is_p2p,
            is_loopback: iface.is_loopback(),
            is_down: iface.oper_status == if_addrs::IfOperStatus::Down,
        });
    }
    Ok(out)
}

/// `IFACE-AUTO-LIMITS` п.2: определить интерфейс для AutoInterface **без
/// участия пользователя**.
///
/// До этого узел требовал явный `--device <ifname>`, и назвать его должен был
/// человек, знающий имена сетевых интерфейсов. Что именно выбрано и из чего —
/// пишется в лог на `info`: без этого «соседей не видно» неотличимо от «мы
/// слушаем не тот интерфейс», а лечатся они по-разному.
pub fn find_auto_interface() -> io::Result<(String, Ipv6Addr, u32)> {
    let candidates = list_iface_candidates()?;
    let seen: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    match select_auto_interface(&candidates) {
        Some(c) => {
            info!(
                chosen = %c.name,
                addr = %c.addr,
                candidates = ?seen,
                "AutoInterface: интерфейс выбран автоматически"
            );
            Ok((c.name.clone(), c.addr, c.index))
        }
        None => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "нет интерфейса, пригодного для AutoInterface: из {:?} ни один не \
                 подошёл (нужен up, не loopback, не точка-точка, с link-local IPv6)",
                seen
            ),
        )),
    }
}

/// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: собрать ВСЕ интерфейсы, пригодные для
/// AutoInterface, а не только лучший — зеркало [`find_auto_interface`] над
/// [`select_all_auto_interfaces`] вместо [`select_auto_interface`].
pub fn find_all_auto_interfaces() -> io::Result<Vec<(String, Ipv6Addr, u32)>> {
    let candidates = list_iface_candidates()?;
    let seen: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    let chosen = select_all_auto_interfaces(&candidates);
    if chosen.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "нет интерфейса, пригодного для AutoInterface: из {:?} ни один не \
                 подошёл (нужен up, не loopback, не точка-точка, с link-local IPv6)",
                seen
            ),
        ));
    }
    info!(
        chosen = ?chosen.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        candidates = ?seen,
        "AutoInterface: интерфейсы приняты автоматически (все пригодные)"
    );
    Ok(chosen
        .into_iter()
        .map(|c| (c.name.clone(), c.addr, c.index))
        .collect())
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

/// `IFACE-AUTO-CARRY-FOUR` п.2: сменился ли ifindex интерфейса.
///
/// Отдельная неисправность от «адрес пропал», и путать их нельзя. Индекс не
/// закреплён за именем: пере-создание линка (`ip link delete` + добавление),
/// пере-втык USB-NIC, перенос в другой netns, перезагрузка драйвера — всё это
/// даёт ТО ЖЕ имя и ТОТ ЖЕ link-local (он выводится из MAC по EUI-64), но
/// новый индекс. [`LinkLocalWatcher`] на таком зонде молчит совершенно
/// законно: адрес и правда не менялся.
///
/// А сокеты закреплены за индексом — `set_multicast_if_v6(cfg.ifindex)` и
/// `join_multicast_v6(.., cfg.ifindex)` в `discovery::build_socket` берут его
/// один раз при старте. Что при этом происходит — замерено в netns
/// (`unshare -Urn`, `dummy0` с закреплённым MAC, индекс 2 → 3 при неподвижном
/// `fe80::ff:fe00:1`), а не выведено:
///
/// * **глух**: членство в группе уходит вместе с устройством —
///   `/proc/net/igmp6` после пере-создания пуст, то есть приходящее по сети на
///   новый `dummy0` до сокета не доезжает вовсе;
/// * **нем**: `sendto` на устаревший индекс отдаёт `ENETUNREACH`;
/// * но **не молча**: `announce_loop` докладывает `discovery announce send
///   failed` каждые `ANNOUNCE_INTERVAL`, и через окно молчания сработает
///   детектор несущей. Первая редакция этого коммента утверждала обратное
///   («молча, ни один детектор такого не видит») — посылка была верна,
///   следствие ложно.
///
/// Значит ценность отдельной фразы не в том, что иначе никто не заметит, а в
/// том, что заметившие называют НЕ ТУ причину: детектор несущей скажет
/// «режет железо или firewall», а чинится это пере-созданием сокета.
///
/// Отдельно к сведению того, кто будет писать лечение: своё эхо через
/// `IPV6_MULTICAST_LOOP` доставляется по членству в порту, а не в устройстве —
/// замерено там же. Сокет, потерявший членство, но сохранивший способность
/// слать, услышал бы своё эхо и выглядел бы здоровым. `SelfEcho` в одиночку
/// приёмкой пере-создания быть не может.
///
/// Здесь ТОЛЬКО обнаружение и фраза. Пересоздание сокетов под новый индекс —
/// отдельная строка: оно трогает `Arc<UdpSocket>`, лежащий внутри задачи, а
/// это другой объём и другая приёмка.
///
/// Чистая функция, а не ветка внутри `tokio::spawn`: решение, живущее только
/// в задаче, тестом не берётся — тем же уроком, что перестроил `IFAC-DROP-SILENT`.
pub fn ifindex_change(known: u32, probe: &io::Result<(Ipv6Addr, u32)>) -> Option<u32> {
    match probe {
        // Ноль — не индекс, а «не знаю». Отвергается ЗДЕСЬ, до всех
        // потребителей, и это не защита от невозможного: замерено, что ядро
        // принимает `join_multicast_v6(.., 0)` и выбирает интерфейс САМО. На
        // машине с одним NIC оно при этом работает — то есть прячет дефект
        // ровно там, где его удобнее всего тестировать. Один страж, а не два:
        // второй, в цикле пересборки, был бы недостижим и сторожил бы воздух.
        Ok((_, 0)) => None,
        Ok((_, index)) if *index != known => Some(*index),
        // Тот же порядок разбора, что у [`LinkLocalWatcher::observe`]: ошибка
        // зонда — это отсутствие факта, а не факт о смене индекса.
        _ => None,
    }
}

/// Статическая метка выбранного интерфейса — ТОЛЬКО для сообщений.
///
/// `SINGLE-IFACE-CHOICE-NOT-REVISITED`. Различие, на котором держится вся
/// конструкция: supervisor'у и задаче обновления адреса нельзя **отслеживать**
/// интерфейс (пере-резолвить, знать живое состояние, зависеть от него в
/// логике) — на этом стоит [`spawn_address_refresh`]. Но НЕСТИ имя, снятое
/// один раз в момент выбора, можно: оно не меняется за время жизни handle и
/// ни на одно решение не влияет. Обнаружение по-прежнему у `peer_table`,
/// здесь только фраза.
///
/// Не превращать в источник решений. Если понадобится живое состояние
/// соседних интерфейсов — это другой механизм и другая строка.
#[derive(Debug, Clone, Default)]
pub struct InterfaceLabel {
    /// Имя интерфейса, на котором мы работаем.
    pub chosen: String,
    /// Прочие ПРИГОДНЫЕ (по [`is_suitable`]) интерфейсы, которые мы не
    /// слушаем. Пустой список и непустой дают РАЗНЫЙ диагноз, а не разный
    /// хвост одной фразы.
    pub others: Vec<String>,
}

impl InterfaceLabel {
    /// Снять метку в момент старта: кто выбран и кто рядом остался.
    ///
    /// Тонкая обёртка над [`Self::from_candidates`] — ровно как
    /// [`find_auto_interface`] над [`select_auto_interface`]. Системный вызов
    /// здесь и только здесь, правило — там и проверяемо.
    pub fn probe(chosen: &str) -> Self {
        Self::from_candidates(chosen, &list_iface_candidates().unwrap_or_default())
    }

    /// Метка из готового списка кандидатов. Чистая функция.
    ///
    /// Пригодность спрашивается тем же [`is_suitable`], что и у выбора, и это
    /// обязано оставаться так: «рядом есть пригодный» иначе начнёт называть
    /// то, что [`select_auto_interface`] не взял бы никогда.
    pub fn from_candidates(chosen: &str, candidates: &[IfaceCandidate]) -> Self {
        let others = candidates
            .iter()
            .filter(|c| c.name != chosen && is_suitable(c))
            .map(|c| c.name.clone())
            .collect();
        Self {
            chosen: chosen.to_string(),
            others,
        }
    }

    /// Хвост «а рядом вот эти». Пусто, когда прочих нет — иначе фраза
    /// оборвалась бы на двоеточии и обещала список, которого нет.
    fn others_clause(&self) -> String {
        if self.others.is_empty() {
            return String::new();
        }
        format!(
            "; рядом есть пригодные интерфейсы, которые мы НЕ слушаем: {}. \
             Интерфейс выбирается один раз при старте и не пересматривается — \
             чтобы взять другой, укажите --device и перезапустите узел",
            self.others.join(", ")
        )
    }

    /// Своё multicast-эхо не вернулось ни разу.
    ///
    /// Причина названа утвердительно ТОЛЬКО когда других кандидатов нет.
    /// Иначе «режет железо или firewall» — это отправить человека искать
    /// брандмауэр там, где рядом стоит рабочий интерфейс.
    pub fn carrier_never_heard(&self) -> String {
        let chosen = &self.chosen;
        if self.others.is_empty() {
            format!(
                "auto_iface: собственный multicast на {chosen} не вернулся НИ РАЗУ — \
                 похоже, его режет сетевое железо или firewall; соседи на этом \
                 интерфейсе найдены не будут"
            )
        } else {
            format!(
                "auto_iface: собственный multicast на {chosen} не вернулся НИ РАЗУ. \
                 Дело может быть в сетевом железе или firewall{}",
                self.others_clause()
            )
        }
    }

    /// Эхо было и пропало.
    pub fn carrier_lost(&self) -> String {
        format!(
            "auto_iface: несущая на {} потеряна (нет своего multicast-эха){}",
            self.chosen,
            self.others_clause()
        )
    }

    /// Эхо вернулось.
    pub fn carrier_recovered(&self) -> String {
        format!("auto_iface: несущая на {} восстановлена", self.chosen)
    }

    /// У интерфейса не стало link-local адреса.
    ///
    /// Здесь важно сказать, что выбор НЕ пересматривается: иначе «анонсируем
    /// последний известный» читается как временная мера, а на деле узел
    /// останется на мёртвом интерфейсе до перезапуска.
    pub fn address_vanished(&self) -> String {
        format!(
            "auto_iface: у {} больше нет link-local адреса (интерфейс в down или \
             обновление в процессе); анонсируем последний известный. Интерфейс не \
             пересматривается: если он не вернётся, узел останется глухим до \
             перезапуска{}",
            self.chosen,
            self.others_clause()
        )
    }
    /// У интерфейса сменился ifindex.
    ///
    /// Своя фраза, а не хвост к [`Self::address_vanished`]: там адреса нет и
    /// анонсировать нечем, здесь адрес на месте, анонс уходит — но в сокет,
    /// привязанный к индексу, которого больше нет. Симптом человеку виден
    /// один и тот же («соседи пропали»), причина и проверка — разные, и в
    /// логе они обязаны различаться.
    pub fn ifindex_changed(&self, from: u32, to: u32) -> String {
        format!(
            "auto_iface: у {} сменился ifindex ({from} → {to}) при том же адресе —              интерфейс пере-создан (re-plug, пере-подъём линка, netns). Сокеты              привязаны к старому индексу при старте и не пересоздаются: на этом              интерфейсе узел нем и глух до перезапуска{}",
            self.chosen,
            self.others_clause()
        )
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
    initial_index: u32,
    interval: Duration,
    label: Arc<InterfaceLabel>,
) -> (
    watch::Receiver<Ipv6Addr>,
    watch::Receiver<u32>,
    JoinHandle<()>,
) {
    let (tx, rx) = watch::channel(initial);
    let (index_tx, index_rx) = watch::channel(initial_index);
    let task = tokio::spawn(async move {
        let mut watcher = LinkLocalWatcher::new(initial);
        let mut known_index = initial_index;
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
            // Раньше адресного разбора и независимо от него: адрес при смене
            // индекса чаще всего тот же, и `observe` вернёт `None`.
            if let Some(new_index) = ifindex_change(known_index, &probe) {
                warn!("{}", label.ifindex_changed(known_index, new_index));
                known_index = new_index;
                // `IFACE-AUTO-CARRY-2b`: обнаружение больше не заканчивается
                // фразой — новый индекс уезжает тому, кто пересоберёт сокет.
                if index_tx.send(new_index).is_err() {
                    return; // discovery остановлен
                }
            }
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
                    warn!("{}", label.address_vanished());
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
    (rx, index_rx, task)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(chosen: &str, others: &[&str]) -> InterfaceLabel {
        InterfaceLabel {
            chosen: chosen.to_string(),
            others: others.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// `SINGLE-IFACE-CHOICE-NOT-REVISITED`. Проверять «текст стал правильным»
    /// бесполезно — он строка, он всегда правильный. Проверяется ПАРА:
    /// при выбранном `eth0` слова Wi-Fi быть не должно, а при единственном
    /// кандидате — не должно быть обещания списка, которого нет.
    ///
    /// Вторая половина зеленеет сама, если забыть про ветку «кандидат один»:
    /// фраза честно назовёт интерфейс и оборвётся на двоеточии.
    #[test]
    fn the_carrier_diagnosis_names_the_chosen_interface_and_never_promises_an_empty_list() {
        let alone = label("eth0", &[]);
        let msg = alone.carrier_never_heard();

        assert!(
            msg.contains("eth0"),
            "выбранный интерфейс обязан быть назван: {msg}"
        );
        assert!(
            !msg.to_lowercase().contains("wi-fi"),
            "выбран eth0, а фраза говорит про Wi-Fi: {msg}"
        );
        assert!(
            !msg.contains("рядом"),
            "прочих кандидатов нет — обещать их нечем: {msg}"
        );
        assert!(
            !msg.trim_end().ends_with(':') && !msg.contains(": ."),
            "фраза оборвалась на перечислении, которого нет: {msg}"
        );
        // Единственный кандидат — единственный случай, где утверждать причину
        // можно: другого интерфейса, на который можно свалить, просто нет.
        assert!(
            msg.contains("firewall"),
            "без прочих кандидатов гипотеза про железо/firewall уместна: {msg}"
        );
    }

    /// Вторая половина той же пары: прочие кандидаты есть — их обязано быть
    /// видно, и утвердительный диагноз про firewall обязан смягчиться. Иначе
    /// человек уходит искать брандмауэр там, где рядом стоит рабочий NIC.
    #[test]
    fn the_carrier_diagnosis_names_the_interfaces_we_are_not_listening_on() {
        let msg = label("eth0", &["wlan0", "enp3s0"]).carrier_never_heard();

        assert!(msg.contains("eth0"), "{msg}");
        assert!(msg.contains("wlan0") && msg.contains("enp3s0"), "{msg}");
        assert!(
            !msg.contains("похоже, его режет"),
            "с рабочим соседом рядом утверждать причину нельзя: {msg}"
        );
        assert!(
            msg.contains("не пересматривается"),
            "человеку нужно знать, что перезапуск обязателен: {msg}"
        );
    }

    /// `Lost` и `Vanished` несут тот же хвост — и ту же ветку «прочих нет».
    /// Развести их было бы легко: три фразы, а забыть ветку можно в любой.
    #[test]
    fn every_phrase_that_can_list_others_also_survives_having_none() {
        let alone = label("wlan0", &[]);
        let crowded = label("wlan0", &["eth0"]);

        for (empty, full, what) in [
            (alone.carrier_lost(), crowded.carrier_lost(), "carrier_lost"),
            (
                alone.address_vanished(),
                crowded.address_vanished(),
                "address_vanished",
            ),
        ] {
            assert!(empty.contains("wlan0"), "{what}: {empty}");
            assert!(
                !empty.contains("рядом"),
                "{what}: обещан список при пустом списке: {empty}"
            );
            assert!(full.contains("eth0"), "{what}: {full}");
            assert!(
                full.contains("рядом"),
                "{what}: прочие есть, а не названы: {full}"
            );
        }

        assert!(
            alone.address_vanished().contains("до перезапуска"),
            "«анонсируем последний известный» без этого читается как временная мера"
        );
    }

    /// Пригодность спрашивают ДВОЕ — выбор и фраза, — и они обязаны спрашивать
    /// одно и то же. Разъехавшись, «рядом есть пригодный» начнёт называть то,
    /// что `select_auto_interface` не взял бы никогда.
    #[test]
    fn what_counts_as_suitable_is_one_rule_for_the_choice_and_for_the_message() {
        let candidates = vec![
            IfaceCandidate {
                name: "wlan0".into(),
                addr: addr("fe80::1"),
                index: 1,
                is_p2p: false,
                is_loopback: false,
                is_down: false,
            },
            IfaceCandidate {
                name: "amn0".into(),
                addr: addr("fe80::2"),
                index: 2,
                is_p2p: true,
                is_loopback: false,
                is_down: false,
            },
            IfaceCandidate {
                name: "tun9".into(),
                addr: addr("fe80::3"),
                index: 3,
                is_p2p: false,
                is_loopback: false,
                is_down: false,
            },
        ];

        let chosen = select_auto_interface(&candidates)
            .expect("wlan0 пригоден")
            .name
            .clone();
        assert_eq!(chosen, "wlan0");

        // Список берётся ИЗ МЕТКИ, а не считается тестом заново: считая сам,
        // страж сторожил бы `is_suitable` против `select_auto_interface` и
        // проспал бы расхождение ровно там, где оно живёт — в `from_candidates`.
        let label = InterfaceLabel::from_candidates(&chosen, &candidates);
        assert!(
            label.others.is_empty(),
            "p2p-туннель и tun не пригодны ни для выбора, ни для фразы: {:?}",
            label.others
        );

        // Контрольная рука: пригодный сосед в метку попадать ОБЯЗАН — иначе
        // проверка выше зеленела бы на «метка всегда пуста».
        let mut with_peer = candidates.clone();
        with_peer.push(IfaceCandidate {
            name: "eth0".into(),
            addr: addr("fe80::4"),
            index: 4,
            is_p2p: false,
            is_loopback: false,
            is_down: false,
        });
        let label = InterfaceLabel::from_candidates(&chosen, &with_peer);
        assert_eq!(label.others, vec!["eth0".to_string()]);
    }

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

    fn cand(name: &str) -> IfaceCandidate {
        IfaceCandidate {
            name: name.into(),
            addr: addr("fe80::1"),
            index: 1,
            is_p2p: false,
            is_loopback: false,
            is_down: false,
        }
    }

    /// Сцена снята с машины разработки: `wlan0` (Wi-Fi) + `amn0` (VPN,
    /// `POINTOPOINT`, MTU 1376) + `lo`. Именно она и показала, что фильтра по
    /// именам мало: `amn0` нет ни в одном списке эталона.
    #[test]
    fn point_to_point_tunnel_is_never_chosen() {
        let mut lo = cand("lo");
        lo.is_loopback = true;
        let mut vpn = cand("amn0");
        vpn.is_p2p = true;
        let wifi = cand("wlan0");

        let all = vec![lo.clone(), vpn.clone(), wifi.clone()];
        assert_eq!(
            select_auto_interface(&all).map(|c| c.name.as_str()),
            Some("wlan0")
        );

        // Контрольная рука: без Wi-Fi выбирать НЕЧЕГО — туннель не заменитель.
        // Если бы `is_p2p` не отсеивался, здесь выбрался бы `amn0`, и узел
        // слал бы multicast в VPN.
        let no_wifi = vec![lo, vpn];
        assert_eq!(select_auto_interface(&no_wifi), None);
    }

    /// Порядок предпочтения и, главное, ДЕТЕРМИНИРОВАННОСТЬ: выбор не должен
    /// зависеть от порядка выдачи `getifaddrs(3)`.
    #[test]
    fn choice_is_deterministic_and_prefers_wifi_then_wired() {
        let forward = vec![cand("docker0"), cand("eth0"), cand("wlan0")];
        let backward = vec![cand("wlan0"), cand("eth0"), cand("docker0")];
        for order in [&forward, &backward] {
            assert_eq!(
                select_auto_interface(order).map(|c| c.name.as_str()),
                Some("wlan0")
            );
        }

        let wired_only = vec![cand("docker0"), cand("br-1a2b"), cand("eth0")];
        assert_eq!(
            select_auto_interface(&wired_only).map(|c| c.name.as_str()),
            Some("eth0")
        );

        // Мост выбирается, только когда больше нечего: он реальный L2-сегмент,
        // а не туннель, и запрещать его нет причины.
        let bridges = vec![cand("docker0"), cand("br-1a2b")];
        assert_eq!(
            select_auto_interface(&bridges).map(|c| c.name.as_str()),
            Some("br-1a2b")
        );
    }

    /// `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: `select_all_auto_interfaces` берёт
    /// КАЖДЫЙ пригодный, а не одного лучшего — и в том же детерминированном
    /// порядке, что и одиночный выбор (ранг, потом имя).
    #[test]
    fn select_all_takes_every_suitable_interface_in_deterministic_order() {
        let mut lo = cand("lo");
        lo.is_loopback = true;
        let mut vpn = cand("amn0");
        vpn.is_p2p = true;
        let backward = vec![cand("eth0"), lo.clone(), cand("wlan0"), vpn.clone()];

        let chosen: Vec<&str> = select_all_auto_interfaces(&backward)
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            chosen,
            vec!["wlan0", "eth0"],
            "оба пригодных взяты, порядок — ранг, потом имя, а не порядок ввода"
        );

        // Контрольная рука: непригодные (`lo`, p2p-туннель) не попадают ни при
        // каком порядке ввода.
        let forward = vec![vpn, cand("wlan0"), lo, cand("eth0")];
        let chosen_forward: Vec<&str> = select_all_auto_interfaces(&forward)
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(chosen_forward, vec!["wlan0", "eth0"]);
    }

    /// Пустой список кандидатов — пустой результат, не паника и не первый
    /// попавшийся: `select_all_auto_interfaces` не имеет любимчика на замену
    /// `min_by`, ему просто нечего фильтровать.
    #[test]
    fn select_all_is_empty_when_nothing_is_suitable() {
        let mut lo = cand("lo");
        lo.is_loopback = true;
        assert!(select_all_auto_interfaces(&[lo]).is_empty());
        assert!(select_all_auto_interfaces(&[]).is_empty());
    }

    /// Список пропускаемых имён — префиксами, а не поимённо: у эталона
    /// перечислены `rmnet0`..`rmnet7`, и `rmnet_data0` его фильтр не ловит.
    #[test]
    fn android_system_interfaces_are_skipped_by_prefix() {
        let mobile = vec![cand("rmnet_data0"), cand("dummy0"), cand("tun0")];
        assert_eq!(select_auto_interface(&mobile), None);

        let with_wifi = vec![cand("rmnet_data0"), cand("wlan0")];
        assert_eq!(
            select_auto_interface(&with_wifi).map(|c| c.name.as_str()),
            Some("wlan0")
        );
    }

    /// Интерфейс в down не кандидат, даже если имя подходящее.
    #[test]
    fn interface_that_is_down_is_not_chosen() {
        let mut down = cand("wlan0");
        down.is_down = true;
        assert_eq!(
            select_auto_interface(&[down, cand("eth0")]).map(|c| c.name.as_str()),
            Some("eth0")
        );
    }

    fn found(s: &str) -> io::Result<(Ipv6Addr, u32)> {
        Ok((addr(s), 2))
    }

    fn found_at(s: &str, index: u32) -> io::Result<(Ipv6Addr, u32)> {
        Ok((addr(s), index))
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
        let (rx, _index_rx, task) = spawn_address_refresh(
            "definitely_not_real_iface_zzz9".to_string(),
            initial,
            7,
            Duration::from_millis(20),
            Arc::new(InterfaceLabel::default()),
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

    /// `IFACE-AUTO-CARRY-FOUR` п.2, тот исход, ради которого он берётся:
    /// интерфейс пере-создан, адрес ТОТ ЖЕ (EUI-64 от того же MAC), индекс
    /// новый. Проверяется пара: детектор индекса докладывает, а адресный
    /// наблюдатель на том же зонде обязан молчать — иначе фраза в логе была
    /// бы про смену адреса, которой не было.
    #[test]
    fn a_new_ifindex_under_the_same_address_is_reported_and_is_not_an_address_change() {
        let probe = found_at("fe80::1", 7);
        assert_eq!(ifindex_change(3, &probe), Some(7));

        let mut watcher = LinkLocalWatcher::new(addr("fe80::1"));
        assert_eq!(
            watcher.observe(&probe),
            None,
            "адрес не менялся — обвинять в смене адреса нечего"
        );
    }

    /// Контрольная рука. Без неё детектор, который докладывает на КАЖДЫЙ зонд,
    /// и правильный дают одинаково зелёный результат: рука выше зеленеет у
    /// обоих.
    #[test]
    fn an_unchanged_ifindex_never_reports_anything() {
        for _ in 0..15 {
            assert_eq!(ifindex_change(3, &found_at("fe80::1", 3)), None);
            assert_eq!(ifindex_change(3, &found_at("fe80::2", 3)), None);
        }
    }

    /// Провалившийся зонд — отсутствие факта, а не смена индекса. Свалить его
    /// в `Some` значило бы объявлять интерфейс пере-созданным на каждый чих
    /// `getifaddrs(3)`, да ещё и подставлять в фразу индекс, которого зонд не
    /// приносил.
    #[test]
    fn a_failed_probe_is_not_an_ifindex_change() {
        assert_eq!(ifindex_change(3, &absent()), None);
        let broken: io::Result<(Ipv6Addr, u32)> = Err(io::Error::other("getifaddrs exploded"));
        assert_eq!(ifindex_change(3, &broken), None);
    }

    /// Рука с нулём. Она сторожит НАШ отказ, а не возврат сисколла: ядро
    /// `join_multicast_v6(.., 0)` принимает и выбирает интерфейс само —
    /// замерено. Значит без этого отказа сцена на одно-NIC машине прошла бы
    /// зелёной, а узел молча уехал бы на интерфейс, которого никто не выбирал.
    #[test]
    fn ifindex_zero_is_not_an_index_and_is_refused_by_us() {
        assert_eq!(
            ifindex_change(3, &found_at("fe80::1", 0)),
            None,
            "ноль означает «не знаю», а не «сменился на ноль»"
        );
        // И он не должен читаться как смена даже когда известный индекс сам 0.
        assert_eq!(ifindex_change(0, &found_at("fe80::1", 0)), None);
        // Контроль: настоящий индекс на том же месте по-прежнему проходит.
        assert_eq!(ifindex_change(0, &found_at("fe80::1", 7)), Some(7));
    }

    /// Фраза проверяется ПАРОЙ, как и все остальные здесь. Первое: она обязана
    /// отличаться от `address_vanished` — иначе разведение причин существует
    /// только в коде, а человек в логе видит одно и то же. Второе: она обязана
    /// СЛЕДОВАТЬ ЗА ЧИСЛАМИ — привязка по имени сторожила бы механизм, а не
    /// значение, и фраза с зашитыми индексами прошла бы обе половины.
    #[test]
    fn the_ifindex_diagnosis_differs_from_a_vanished_address_and_follows_the_numbers() {
        let alone = label("wlan0", &[]);
        let msg = alone.ifindex_changed(3, 7);

        assert!(msg.contains("wlan0"), "{msg}");
        assert!(msg.contains('3') && msg.contains('7'), "оба индекса: {msg}");
        assert_ne!(
            msg,
            alone.address_vanished(),
            "две разные неисправности обязаны идти разными фразами"
        );
        assert!(
            !msg.contains("нет link-local"),
            "адрес на месте — фраза про пропавший адрес здесь ложь: {msg}"
        );
        assert!(
            msg.contains("до перезапуска"),
            "сокеты не пересоздаются, человеку нужно знать цену: {msg}"
        );
        assert_ne!(
            alone.ifindex_changed(3, 7),
            alone.ifindex_changed(3, 8),
            "фраза обязана нести ЧИСЛА, а не факт события"
        );
        assert_ne!(alone.ifindex_changed(3, 7), alone.ifindex_changed(4, 7));

        // Та же ветка «прочих нет / прочие есть», что у всех фраз с хвостом.
        assert!(
            !msg.contains("рядом"),
            "обещан список при пустом списке: {msg}"
        );
        let crowded = label("wlan0", &["eth0"]).ifindex_changed(3, 7);
        assert!(
            crowded.contains("eth0") && crowded.contains("рядом"),
            "{crowded}"
        );
    }
}
