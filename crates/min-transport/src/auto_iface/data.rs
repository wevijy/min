// SPDX-License-Identifier: Apache-2.0
//! Data plane: unicast IPv6 UDP socket на порту `DEFAULT_DATA_PORT (42671)`.
//!
//! В отличие от TCP-транспорта (Шаг 3a), Reticulum packet'ы здесь идут **без HDLC-обвязки** —
//! UDP сам message-oriented, граница датаграммы = граница пакета.
//!
//! Reference: `RNS/Interfaces/AutoInterface.py:incoming_announce` и связанные методы для unicast TX.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{trace, warn};

use crate::ifac::{apply_inbound, IfacContext, IfacVerifyBudget};
use crate::tcp_client::{try_parse_packet, IncomingPacket};

/// PQ-hybrid announce (S8c: 2016B identity ‖ ML-DSA-65 sig) даёт data-пакеты
/// до ~5.5 КБ. Буфер 4096 обрезал UDP-датаграмму на recv (UDP отбрасывает
/// хвост) → announce-парс падал «слишком короткий буфер: 4096, минимум 5428».
/// Берём 64 КБ (= TCP `MAX_PENDING_FRAME`; UDP datagram max 65507) — ни один
/// валидный пакет не усекается.
const RECV_BUF: usize = 64 * 1024;

/// Почему кадр не доехал наверх.
///
/// Различать причины обязательно, и не ради красоты: они **меняются
/// местами**. Сосед с IFAC-сегментом, говорящий на приёмник БЕЗ сегмента,
/// даёт [`DataDrop::Unparseable`], а не [`DataDrop::IfacMismatch`] — потому
/// что `ifac::apply_inbound` без контекста пропускает байты как есть, и
/// падает уже разбор (пятый случай в
/// `udp_data_plane_delivers_only_inside_one_ifac_segment`). Один счётчик «на
/// IFAC» показал бы в этой конфигурации ноль и тем поставил бы НЕВЕРНЫЙ
/// диагноз: «сегмент ни при чём», хотя дело ровно в нём.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataDrop {
    /// Токен сегмента не сошёлся: мы в IFAC, а кадр — не наш.
    IfacMismatch,
    /// Байты пришли, но пакетом не оказались.
    Unparseable,
    /// `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`: источник не может быть соседом по
    /// L2 — он не link-local и не loopback.
    ForeignSource,
    /// `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE`: источник по форме сосед, но в
    /// таблице пиров его нет либо он пришёл с другого интерфейса.
    UnknownSource,
    /// `IFAC-AMPLIFIER`: интерфейс исчерпал [`crate::ifac::IfacVerifyBudget`]
    /// за окно — кадр погашен ДО HKDF+Ed25519, без решения о токене.
    IfacBudgetExhausted,
}

/// Учёт молчаливых дропов data-плеча.
///
/// **Прибор здесь — `warn!`, а не число.** Полевой симптом «соседи видны, а
/// трафик не ходит» человек читает в логе; счётчик, который никто не
/// экспортирует, ему не помогает (ср. `tcp_server::dropped_frames` — есть,
/// и за пределами крейта его не читает ничто). Числа живут здесь ради того,
/// чтобы одноразовость предупреждения и его ПРИЧИНУ можно было проверить
/// тестом, а не ради телеметрии; выдавать их за телеметрию не надо.
#[derive(Debug, Default)]
pub struct DataDropCounts {
    ifac_mismatch: AtomicU64,
    unparseable: AtomicU64,
    foreign_source: AtomicU64,
    unknown_source: AtomicU64,
    ifac_budget_exhausted: AtomicU64,
    ifac_mismatch_spoken: AtomicU64,
    unparseable_spoken: AtomicU64,
    foreign_source_spoken: AtomicU64,
    unknown_source_spoken: AtomicU64,
    ifac_budget_exhausted_spoken: AtomicU64,
}

impl DataDropCounts {
    /// Учесть дроп и решить, говорить ли вслух. `Some(текст)` — сказать,
    /// `None` — молчать, случай уже не первый.
    ///
    /// Решение живёт ЗДЕСЬ и больше нигде — единственным местом оно сделано
    /// нарочно. У одноразового предупреждения две половины: «сказал на
    /// первом» и «промолчал на втором», и вторая зеленеет сама, если мерить
    /// её ростом счётчика (он растёт в обоих случаях). Различает их только
    /// то, что решение можно позвать напрямую и посчитать `Some`'ы.
    ///
    /// `ifac_configured` меняет ТЕКСТ, а не решение: у [`DataDrop::Unparseable`]
    /// диагноз противоположный в зависимости от того, есть ли сегмент у нас.
    fn diagnose(&self, kind: DataDrop, ifac_configured: bool) -> Option<&'static str> {
        let (seen, spoken) = match kind {
            DataDrop::IfacMismatch => (&self.ifac_mismatch, &self.ifac_mismatch_spoken),
            DataDrop::Unparseable => (&self.unparseable, &self.unparseable_spoken),
            DataDrop::ForeignSource => (&self.foreign_source, &self.foreign_source_spoken),
            DataDrop::UnknownSource => (&self.unknown_source, &self.unknown_source_spoken),
            DataDrop::IfacBudgetExhausted => (
                &self.ifac_budget_exhausted,
                &self.ifac_budget_exhausted_spoken,
            ),
        };
        if seen.fetch_add(1, Ordering::Relaxed) != 0 {
            return None;
        }
        spoken.fetch_add(1, Ordering::Relaxed);
        Some(match (kind, ifac_configured) {
            (DataDrop::ForeignSource, _) => {
                "auto_iface: датаграмма пришла с адреса, который соседом по L2 быть не \
                 может (не link-local и не loopback) — data-сокет слушает [::], поэтому \
                 до него достаёт VPN/tun/тетеринг/docker-мост, а при маршрутизируемом \
                 IPv6 и внешняя сеть. Кадр погашен на границе, до разбора"
            }
            (DataDrop::UnknownSource, _) => {
                "auto_iface: датаграмма от адреса, которого нет в таблице пиров (либо он \
                 пришёл не с того интерфейса, на котором был обнаружен). До этого гейта \
                 любой отправитель мог вкладывать кадры прямо в маршрутный слой, минуя \
                 discovery. Если это настоящий сосед — он появится сам, как только его \
                 peering-анонс будет принят"
            }
            (DataDrop::IfacMismatch, _) => {
                "auto_iface: кадр соседа не прошёл IFAC-сегмент — он в другом сегменте \
                 сети, либо в другом сегменте мы. Сосед при этом остаётся ВИДЕН \
                 (peering-плечо сегментом не закрывается), а данные от него будут \
                 отбрасываться все до одного"
            }
            (DataDrop::Unparseable, true) => {
                "auto_iface: кадр прошёл IFAC-сегмент, но пакетом не оказался — похоже \
                 на повреждение или на чужую версию формата"
            }
            // Асимметрия не косметическая: без своего сегмента `apply_inbound`
            // пропускает байты как есть, поэтому сосед С сегментом попадает
            // СЮДА, а не в ветку `IfacMismatch`.
            //
            // `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` (вылечено): раньше байт
            // `flags` чужого кадра приезжал в разбор замаскированным, 6.93%
            // кадров разбирались мусорным пакетом и при `transport.mode = on`
            // уезжали дальше в свою сеть. Теперь гейт
            // `ifac::has_ifac_wrapped_bit` в `try_parse_packet` гасит их до
            // разбора, и сюда попадают ВСЕ, кроме одного случая из 128:
            // замаскированный первый байт совпал с `PREAUTH_FRAG_MARKER`, и
            // кадр уехал наверх фрагментом (релею он недоступен —
            // `node.rs` на `IncomingPacket::PreauthFragment` не делает ничего).
            // Прежний текст обещал оператору «не дойдут ни одни» — это было
            // неверно и осталось неверным, и трипвайр
            // `the_operator_is_not_told_that_nothing_gets_through` держит фразу
            // мёртвой по литералу.
            (DataDrop::Unparseable, false) => {
                "auto_iface: кадр соседа не разобрался, а IFAC-сегмент у нас не \
                 настроен — вероятнее всего сегмент настроен у СОСЕДА. Сосед \
                 останется ВИДЕН, а его сообщения не дойдут; настройте сегмент \
                 так же, как у него, либо снимите у обоих. Сам этот счётчик при \
                 этом ЗАНИЖЕН примерно на один кадр из 128: у чужого кадра \
                 замаскирован первый байт, и когда он совпадает с маркером \
                 preauth-фрагмента, кадр уезжает наверх фрагментом и считается \
                 не здесь. Дальше в сеть такой кадр не уходит"
            }
            (DataDrop::IfacBudgetExhausted, _) => {
                "auto_iface: интерфейс исчерпал бюджет непроверенных IFAC-кадров за окно \
                 (`IFAC_VERIFY_BUDGET_CAPACITY`/`IFAC_VERIFY_BUDGET_WINDOW`) — кадр погашен \
                 ДО дорогой проверки (HKDF+Ed25519), без решения о токене. Это защита от \
                 CPU-амплификации (`IFAC-AMPLIFIER`): на активном честном сегменте бюджет \
                 рассчитан не срабатывать; постоянное срабатывание — сигнал о флуде на этом \
                 интерфейсе, а не о повреждённом трафике соседа"
            }
        })
    }

    /// Сколько дропов этой причины случилось.
    pub fn count(&self, kind: DataDrop) -> u64 {
        match kind {
            DataDrop::IfacMismatch => self.ifac_mismatch.load(Ordering::Relaxed),
            DataDrop::Unparseable => self.unparseable.load(Ordering::Relaxed),
            DataDrop::ForeignSource => self.foreign_source.load(Ordering::Relaxed),
            DataDrop::UnknownSource => self.unknown_source.load(Ordering::Relaxed),
            DataDrop::IfacBudgetExhausted => self.ifac_budget_exhausted.load(Ordering::Relaxed),
        }
    }

    /// Сколько РАЗ по этой причине было сказано вслух. Пара к [`Self::count`]:
    /// расхождение между ними и есть «предупредили один раз, а случилось N».
    pub fn spoken(&self, kind: DataDrop) -> u64 {
        match kind {
            DataDrop::IfacMismatch => self.ifac_mismatch_spoken.load(Ordering::Relaxed),
            DataDrop::Unparseable => self.unparseable_spoken.load(Ordering::Relaxed),
            DataDrop::ForeignSource => self.foreign_source_spoken.load(Ordering::Relaxed),
            DataDrop::UnknownSource => self.unknown_source_spoken.load(Ordering::Relaxed),
            DataDrop::IfacBudgetExhausted => {
                self.ifac_budget_exhausted_spoken.load(Ordering::Relaxed)
            }
        }
    }
}

/// Построить unicast IPv6 UDP-сокет на `port` для приёма data-пакетов.
///
/// В отличие от discovery-сокета: НЕТ multicast join, НЕТ MULTICAST_IF (unicast send'ы
/// используют scope_id внутри `SocketAddrV6` вместо global default-iface). SO_REUSEPORT
/// сохранён — два Min на одной машине должны иметь возможность bind'нуть один и тот же
/// data port (приём по dest-IP различает их).
///
/// # `port == 0` reuse-опций НЕ получает
///
/// `DATA-TEST-UDP-SEGMENT-FLAKE-CAUSE-UNKNOWN`: reuse ставился безусловно, и два
/// процесса, которым ядро выдало ОДИН эфемерный порт, образовывали reuseport-
/// группу — датаграммы делились между ними. Замер на 200 кадрах: `RA=1 RP=1`
/// даёт слушателю/вору **105/95**, `RA=1 RP=0` — **0/200**, `RA=0 RP=0` —
/// отказ `EADDRINUSE`. Столкновения эфемерных портов обычны (8 процессов ×
/// 2000 сокетов дали 3137 портов, где сидел больше одного сокета), а
/// положительное плечо теста шлёт ровно одну датаграмму ⇒ терялась примерно
/// каждая вторая, но только когда рядом работали другие процессы; в одиночку
/// «0 падений из 5».
///
/// Просьба про «два Min на одной машине» относится к ЯВНОМУ порту: там reuse
/// нужен и оставлен. Эфемерный порт по определению никем не назначен, делить
/// его не с кем, и общий он только по случайности.
pub fn build_data_socket(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    if port != 0 {
        sock.set_reuse_address(true)?;
        #[cfg(unix)]
        sock.set_reuse_port(true)?;
    }
    sock.set_nonblocking(true)?;

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    sock.bind(&bind_addr.into())?;

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// Решение приёмного гейта data-плеча по одному источнику.
///
/// `None` — источник принят; `Some(kind)` — кадр гасится с этой причиной.
///
/// Чистая функция, потому что настоящий UDP не умеет предъявить половину
/// сцены: адрес вне link-local и вне loopback на loopback-стенде взять
/// неоткуда, а именно он и есть механизм `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`.
/// Чтобы отображение без вызова не читалось как покрытие
/// (`TRANSPORT-LOG-SEAM-UNOBSERVED`), рядом стоит рука на настоящем сокете:
/// она предъявляет ту половину, которую предъявить можно (несовпадение
/// `scope_id`), и тем доказывает, что цикл эту функцию ЗОВЁТ.
///
/// - `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED` — форма адреса
///   ([`super::group::is_link_neighbour_source`]).
/// - `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE` — членство в таблице пиров, зеркало
///   `AutoInterface.py:592-594` (`spawned_interfaces`), плюс сверка области:
///   тот же `fe80::` адрес, приехавший с другого интерфейса (docker-мост,
///   tun), — это не тот сосед.
pub(crate) fn source_verdict(
    sender: Ipv6Addr,
    scope_id: u32,
    known_scope: Option<u32>,
) -> Option<DataDrop> {
    if !super::group::is_link_neighbour_source(sender) {
        return Some(DataDrop::ForeignSource);
    }
    if known_scope != Some(scope_id) {
        return Some(DataDrop::UnknownSource);
    }
    None
}

/// Loop: recv UDP, drop self-echo, снимаем IFAC, парсим через `try_parse_packet`,
/// эмитим вверх.
///
/// Self-echo на data port'у возможен если кто-то по ошибке шлёт нам наш же адрес
/// (например, в multi-instance dev workflow). Фильтруем явно. Адрес читаем из
/// `watch` (`IFACE-AUTO-LIMITS` п.3) — с замороженным при старте значением
/// после смены адреса фильтр перестал бы срабатывать. `own_addrs` — one per
/// adopted interface (`IFACE-AUTO-SINGLE-INTERFACE-ONLY`): the socket is
/// shared, and any of our addresses is ours.
///
/// `ifac` (`IFACE-AUTO-LIMITS` п.1): `None` — байты как есть, wire-поведение
/// не меняется; `Some` — кадр без валидного токена сегмента отбрасывается
/// молча, как в reference (`Transport.py:1390-1420`).
///
/// `IFAC-AMPLIFIER`: когда `ifac` настроен, вход в дорогую проверку
/// (`apply_inbound` с `Some`, HKDF+Ed25519) ограничен `ifac_budget` — одним на
/// интерфейс, живёт в стеке этого цикла, никуда не расшаривается. Бюджет,
/// как и `drops`, конструирует вызывающий (production — `IfacVerifyBudget::
/// default()`, тесты — тесные ёмкости: настоящий UDP не гарантирует доставку
/// при частоте выше той, что успевает вычитывать приёмник, и тысяча кадров в
/// проверке большой ёмкости теряла их уже на уровне сокета, до всякого
/// бюджета). Бюджет заряжается ТОЛЬКО на кадрах, реально попадающих в дорогой
/// путь: дешёвый гейт по источнику (`source_verdict`) стоит раньше и его не
/// трогает.
///
/// `confirmations` (`TASK-204`): every frame that passed all the gates above
/// and parsed reports its `(sender, scope_id)` to the supervisor, which then
/// stops letting newcomers displace that peer. `try_send`, never `.await`: a
/// full channel must not stall the data plane, and the peer's next frame
/// repeats a lost report.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn recv_loop(
    sock: Arc<UdpSocket>,
    own_addrs: Vec<watch::Receiver<Ipv6Addr>>,
    live_peers: super::LivePeers,
    ifac: Option<IfacContext>,
    mut ifac_budget: IfacVerifyBudget,
    tx: mpsc::Sender<(Ipv6Addr, u32, IncomingPacket)>,
    drops: Arc<DataDropCounts>,
    confirmations: mpsc::Sender<(Ipv6Addr, u32)>,
) {
    let ifac_configured = ifac.is_some();
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                warn!(error=?e, "data recv failed");
                continue;
            }
        };

        let SocketAddr::V6(src_v6) = src else {
            continue;
        };
        let sender = *src_v6.ip();
        // BUG-2: scope_id берём прямо из source-адреса (точный ifindex датаграммы)
        // и кладём в tuple — потребитель не делает второй .await на live_peers
        // lookup, recv() становится genuinely cancel-safe.
        let scope_id = src_v6.scope_id();
        if own_addrs.iter().any(|own| *own.borrow() == sender) {
            trace!("data: self-echo dropped");
            continue;
        }

        // Гейт по источнику стоит ДО `apply_inbound` намеренно: он не читает
        // ни ключей, ни HKDF-потока, а IFAC-разбор читает оба.
        let known_scope = {
            // Таблицу спрашиваем только у источника, прошедшего дешёвую
            // проверку формы, — иначе флуд с маршрутизируемых адресов брал бы
            // блокировку на каждую датаграмму.
            if super::group::is_link_neighbour_source(sender) {
                live_peers.read().await.get(&sender).copied()
            } else {
                None
            }
        };
        if let Some(kind) = source_verdict(sender, scope_id, known_scope) {
            if let Some(diag) = drops.diagnose(kind, ifac_configured) {
                warn!(%sender, scope_id, len = n, "{diag}");
            }
            trace!(%sender, scope_id, len = n, ?kind, "data: источник отвергнут гейтом");
            continue;
        }

        // `IFAC-AMPLIFIER`: бюджет — последний дешёвый гейт перед HKDF+Ed25519.
        // Не токен ещё не проверен (это и оплачивает дорогой путь ниже), а
        // ПРАВО войти в дорогой путь вообще — источник уже прошёл link-locality
        // и таблицу пиров, но ей можно вложить чужой сегмент так же дёшево,
        // как свой (`IFAC-AMPLIFIER`).
        if ifac_configured && !ifac_budget.try_consume(Instant::now()) {
            if let Some(diag) = drops.diagnose(DataDrop::IfacBudgetExhausted, ifac_configured) {
                warn!(%sender, scope_id, len = n, "{diag}");
            }
            trace!(%sender, scope_id, len = n, "data: бюджет IFAC-верификации исчерпан");
            continue;
        }

        let Some(raw) = apply_inbound(ifac.as_ref(), buf[..n].to_vec()) else {
            if let Some(diag) = drops.diagnose(DataDrop::IfacMismatch, ifac_configured) {
                warn!(%sender, len = n, "{diag}");
            }
            trace!(%sender, len = n, "data: IFAC-токен не сошёлся, кадр не наш");
            continue;
        };

        match try_parse_packet(&raw) {
            Some(packet) => {
                let _ = confirmations.try_send((sender, scope_id));
                if tx.send((sender, scope_id, packet)).await.is_err() {
                    return;
                }
            }
            None => {
                if let Some(diag) = drops.diagnose(DataDrop::Unparseable, ifac_configured) {
                    warn!(%sender, len = n, "{diag}");
                }
                trace!(%sender, len = n, "data: unparseable packet dropped");
            }
        }
    }
}

/// Послать готовый кадр unicast'ом одному пиру.
///
/// `bytes` — уже прошедшие `ifac::apply_outbound` (`IFACE-AUTO-LIMITS` п.1).
/// Обёртка сознательно НЕ здесь: для одних и тех же байт и ключа она
/// детерминирована, а `broadcast` зовёт эту функцию по разу на пира — считать
/// одну и ту же подпись N раз незачем.
pub(crate) async fn send_to(
    sock: &UdpSocket,
    addr: Ipv6Addr,
    scope_id: u32,
    port: u16,
    bytes: &[u8],
) -> io::Result<()> {
    let dest = SocketAddr::V6(SocketAddrV6::new(addr, port, 0, scope_id));
    let n = sock.send_to(bytes, dest).await?;
    if n == bytes.len() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("short data send: {n} of {}", bytes.len()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use min_identity::{Destination, PrivateIdentity};
    use min_packet::AnnouncePacket;

    use super::*;
    // TX-обёртку в проде делает `AutoInterfaceHandle` (один раз на broadcast),
    // а не `send_to`, поэтому здесь она нужна только тесту.
    use crate::ifac::apply_outbound;

    /// `DATA-TEST-UDP-SEGMENT-FLAKE-CAUSE-UNKNOWN`: эфемерный порт больше не
    /// делится ни с кем. Различитель — `EADDRINUSE` на втором bind'е ТОГО ЖЕ
    /// порта: пока reuse ставился безусловно, второй bind проходил, и ядро
    /// делило датаграммы между двумя сокетами (замер: 105/95 из 200).
    #[tokio::test]
    async fn ephemeral_data_port_is_not_shared() {
        let a = build_data_socket(0).expect("bind A");
        let port = a.local_addr().expect("local_addr").port();
        // Справка об исполнении: порт действительно назначен ядром, то есть
        // рука проверяет эфемерную ветку, а не «не упало» на нуле.
        assert_ne!(port, 0, "ядро обязано было назначить порт");

        let stolen = build_data_socket(port);
        let err = match stolen {
            Ok(_) => panic!("второй bind эфемерного порта {port} обязан быть отвергнут"),
            Err(e) => e,
        };
        assert_eq!(
            err.kind(),
            io::ErrorKind::AddrInUse,
            "ожидался EADDRINUSE, получено {err:?}"
        );
    }

    /// Положительный контроль: на ЯВНОМ порту reuse остался — два Min на
    /// одной машине обязаны уживаться (докблок `build_data_socket`). Без этой
    /// руки лечение выше нельзя отличить от «сняли reuse везде».
    #[tokio::test]
    async fn explicit_data_port_stays_shareable() {
        // Свободный порт добываем эфемерным сокетом и отпускаем; гонку с
        // соседями закрываем повтором, а не надеждой.
        for attempt in 0..8 {
            let probe = build_data_socket(0).expect("probe bind");
            let port = probe.local_addr().expect("local_addr").port();
            drop(probe);
            let Ok(first) = build_data_socket(port) else {
                continue;
            };
            let second = build_data_socket(port);
            assert!(
                second.is_ok(),
                "явный порт обязан оставаться разделяемым (попытка {attempt}): {:?}",
                second.err()
            );
            drop(first);
            return;
        }
        panic!("за 8 попыток не нашлось свободного явного порта");
    }

    #[tokio::test]
    async fn data_socket_binds_and_roundtrips_over_loopback() {
        let sock_a = build_data_socket(0).expect("bind A");
        let sock_b = build_data_socket(0).expect("bind B");
        let port_b = sock_b.local_addr().unwrap().port();

        let loopback = "::1".parse::<Ipv6Addr>().unwrap();
        send_to(&sock_a, loopback, 0, port_b, b"hello-min")
            .await
            .expect("send");

        let mut buf = [0u8; 64];
        let (n, src) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            sock_b.recv_from(&mut buf),
        )
        .await
        .expect("recv timeout")
        .expect("recv error");

        assert_eq!(&buf[..n], b"hello-min");
        let SocketAddr::V6(v6) = src else {
            panic!("expected v6 src")
        };
        assert_eq!(*v6.ip(), loopback);
    }

    /// IFAC-сегмент с заданным именем сети (тот же вид, что в `tests/ifac_e2e.rs`).
    fn seg(name: &str) -> IfacContext {
        IfacContext::new(Some(name), Some("pw"), 16)
    }

    /// Таблица живых пиров сцены: loopback с `scope_id = 0`.
    ///
    /// `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE` поставил гейт «источник обязан быть
    /// известным пиром», а обе стороны здешних сцен сидят на `::1` со
    /// `scope_id = 0` — ровно то, что кладёт сюда `send_to`. Без этой строки
    /// каждая сцена файла мерила бы новый гейт вместо своего механизма.
    fn loopback_peers() -> super::super::LivePeers {
        let mut map = std::collections::HashMap::new();
        map.insert("::1".parse::<Ipv6Addr>().unwrap(), 0u32);
        Arc::new(tokio::sync::RwLock::new(map))
    }

    /// Одна отправка announce'а через РЕАЛЬНЫЙ UDP по loopback: `send_to` с
    /// одной стороны, `recv_loop` — с другой. `true` — пакет доехал наверх как
    /// `Announce`.
    ///
    /// Своё эхо `recv_loop` режет по адресу отправителя, а обе стороны здесь
    /// на `::1`, поэтому «свой» адрес в watch — заведомо чужой `fe80::dead`.
    async fn delivered_over_udp(
        tx_ifac: Option<IfacContext>,
        rx_ifac: Option<IfacContext>,
    ) -> bool {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
        delivered_over_udp_raw(tx_ifac, rx_ifac, raw).await
    }

    /// То же, но кадр задаётся вызывающим. Нужно там, где сцена обязана быть
    /// ВОСПРОИЗВОДИМОЙ: случайный announce на редком исходе неразличим с
    /// «не выпало» (`IFAC-NO-SEGMENT-PARSES-FOREIGN-FRAMES`).
    async fn delivered_over_udp_raw(
        tx_ifac: Option<IfacContext>,
        rx_ifac: Option<IfacContext>,
        raw: Vec<u8>,
    ) -> bool {
        delivered_over_udp_with_peers(tx_ifac, rx_ifac, raw, loopback_peers()).await
    }

    /// То же, но таблицу живых пиров задаёт вызывающий — этим и различаются
    /// руки `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE`.
    async fn delivered_over_udp_with_peers(
        tx_ifac: Option<IfacContext>,
        rx_ifac: Option<IfacContext>,
        raw: Vec<u8>,
        peers: super::super::LivePeers,
    ) -> bool {
        delivered_and_confirmed(tx_ifac, rx_ifac, raw, peers)
            .await
            .0
    }

    /// The same scene, plus what the loop reported on `confirmations`
    /// (`TASK-204`) — read only after the delivery window, so a report that
    /// comes with the frame is not missed.
    async fn delivered_and_confirmed(
        tx_ifac: Option<IfacContext>,
        rx_ifac: Option<IfacContext>,
        raw: Vec<u8>,
        peers: super::super::LivePeers,
    ) -> (bool, Option<(Ipv6Addr, u32)>) {
        let sender = build_data_socket(0).expect("bind sender");
        let listener = Arc::new(build_data_socket(0).expect("bind listener"));
        let listener_port = listener.local_addr().unwrap().port();

        let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
        let (packets_tx, mut packets_rx) = mpsc::channel(4);
        let (confirm_tx, mut confirm_rx) = mpsc::channel(4);
        let task = tokio::spawn(recv_loop(
            listener,
            vec![addr_rx],
            peers,
            rx_ifac,
            IfacVerifyBudget::default(),
            packets_tx,
            Arc::new(DataDropCounts::default()),
            confirm_tx,
        ));

        // Обёртка — там же, где её делает `AutoInterfaceHandle`: до `send_to`.
        let framed = apply_outbound(tx_ifac.as_ref(), &raw);
        let loopback = "::1".parse::<Ipv6Addr>().unwrap();
        send_to(&sender, loopback, 0, listener_port, &framed)
            .await
            .expect("send");

        // Доставка по loopback — суб-миллисекундная и без потерь. Берём то же
        // окно, что проверено на TCP-матрице (`tests/ifac_e2e.rs:47`): для
        // доставленных кейсов оно не стоит ничего (возврат по первому пакету),
        // а дропнутые оно отделяет от «машина под нагрузкой и не успела».
        const DELIVERY_WINDOW: Duration = Duration::from_millis(1500);
        let outcome = tokio::time::timeout(DELIVERY_WINDOW, packets_rx.recv()).await;
        task.abort();
        let delivered = matches!(outcome, Ok(Some((_, _, IncomingPacket::Announce(_)))));
        (delivered, confirm_rx.try_recv().ok())
    }

    /// `TASK-204` on a real socket: a frame the gates accept confirms its
    /// sender to the supervisor; a frame the source gate refuses confirms
    /// nothing. Same bytes and sockets in both arms, only the peer table
    /// differs — and the accepting arm must also have delivered, so the
    /// missing report in the refusing arm is about the gate, not the bench.
    #[tokio::test]
    async fn only_an_accepted_frame_confirms_its_sender() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"confirm").to_bytes();
        let loopback: Ipv6Addr = "::1".parse().unwrap();

        let (delivered, confirmed) =
            delivered_and_confirmed(None, None, raw.clone(), loopback_peers()).await;
        assert!(
            delivered,
            "control: the frame from a known peer is delivered"
        );
        assert_eq!(confirmed, Some((loopback, 0)), "and confirms its sender");

        let empty = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        let (delivered, confirmed) = delivered_and_confirmed(None, None, raw, empty).await;
        assert!(!delivered, "an unknown source is refused");
        assert_eq!(confirmed, None, "and a refused frame confirms nothing");
    }

    /// `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE` на настоящем сокете.
    ///
    /// Три руки на ОДНОЙ сцене, различитель — только содержимое таблицы пиров:
    /// байты, сокеты, адрес источника и IFAC у всех трёх одинаковы.
    /// · пусто → кадр не доезжает (эталон: `AutoInterface.py:592-594`);
    /// · источник с ДРУГОЙ областью → тоже не доезжает (тот же адрес с
    ///   другого интерфейса — не тот сосед);
    /// · источник с той же областью → доезжает, и это положительный контроль:
    ///   без него «не доехало» было бы неотличимо от сломанного стенда.
    #[tokio::test]
    async fn the_data_plane_takes_frames_only_from_a_discovered_peer() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"src-gate").to_bytes();

        let empty: super::super::LivePeers =
            Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        assert!(
            !delivered_over_udp_with_peers(None, None, raw.clone(), empty).await,
            "источника нет в таблице пиров — кадр обязан гаснуть до маршрутного слоя"
        );

        let wrong_scope: super::super::LivePeers = {
            let mut map = std::collections::HashMap::new();
            map.insert("::1".parse::<Ipv6Addr>().unwrap(), 42u32);
            Arc::new(tokio::sync::RwLock::new(map))
        };
        assert!(
            !delivered_over_udp_with_peers(None, None, raw.clone(), wrong_scope).await,
            "тот же адрес с другой областью — не тот сосед"
        );

        assert!(
            delivered_over_udp_with_peers(None, None, raw, loopback_peers()).await,
            "ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ: известный пир с той же областью обязан доезжать, \
             иначе две руки выше ничего не доказывают"
        );
    }

    /// Полное перечисление решений гейта, включая половину, которую
    /// loopback-стенд предъявить не может.
    ///
    /// Справка об исполнении — счётчик рассмотренного: сцена обязана
    /// перебрать все свои случаи, иначе «ни один не упал» читалось бы как
    /// «все проверены».
    #[test]
    fn the_source_gate_names_a_cause_for_every_kind_of_stranger() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let loopback: Ipv6Addr = "::1".parse().unwrap();
        let routable: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ula: Ipv6Addr = "fd00::1".parse().unwrap();

        let scene: [(Ipv6Addr, u32, Option<u32>, Option<DataDrop>); 7] = [
            // Форма адреса — `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`. Обе руки
            // отвергаются ДАЖЕ будучи в таблице: форма проверяется первой.
            (routable, 0, Some(0), Some(DataDrop::ForeignSource)),
            (ula, 3, Some(3), Some(DataDrop::ForeignSource)),
            // Членство — `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE`.
            (ll, 3, None, Some(DataDrop::UnknownSource)),
            (loopback, 0, None, Some(DataDrop::UnknownSource)),
            // Область: адрес известен, интерфейс другой.
            (ll, 4, Some(3), Some(DataDrop::UnknownSource)),
            // Принимаются только эти два.
            (ll, 3, Some(3), None),
            (loopback, 0, Some(0), None),
        ];

        let mut examined = 0usize;
        for (addr, scope_id, known, expected) in scene {
            assert_eq!(
                source_verdict(addr, scope_id, known),
                expected,
                "источник {addr} scope={scope_id} known={known:?}"
            );
            examined += 1;
        }
        assert_eq!(examined, scene.len(), "перебраны все случаи сцены");
        assert_eq!(
            scene.iter().filter(|(.., v)| v.is_none()).count(),
            2,
            "принимающих случаев ровно два — если станет больше, гейт ослаб"
        );
    }

    /// Семя, при котором кадр соседа С сегментом маскируется в СТРУКТУРНО
    /// ВАЛИДНЫЙ `Announce` на приёмнике БЕЗ сегмента.
    ///
    /// Найдено перебором (`search_a_seed_that_masks_into_an_announce` ниже):
    /// рассмотрено 15300 семян, у 937 из них замаскированный байт `flags` дал
    /// «Announce+Single», и ровно одно прошло `AnnouncePacket::from_bytes`
    /// целиком. Само значение в имени не зашито — имя переживёт значение.
    const ANNOUNCE_MASK_SEED: u64 = 15_299;

    /// Кадр соседа, ПОЛНОСТЬЮ определяемый семенем. Случайности в цепочке не
    /// остаётся: identity выводится из семени, `AnnouncePacket::build`
    /// детерминирован при фиксированных `random_hash`/`app_data`,
    /// Ed25519-подпись детерминирована, `derive_ifac_key` — тоже.
    fn seeded_announce_raw(seed: u64) -> Vec<u8> {
        let mut secret = [0u8; 64];
        let mut enc = Vec::from(&b"min-ifac-search-enc"[..]);
        enc.extend_from_slice(&seed.to_le_bytes());
        let mut sig = Vec::from(&b"min-ifac-search-sig"[..]);
        sig.extend_from_slice(&seed.to_le_bytes());
        secret[..32].copy_from_slice(&min_identity::full_hash(&enc));
        secret[32..].copy_from_slice(&min_identity::full_hash(&sig));

        let id = PrivateIdentity::from_private_bytes(&secret);
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes()
    }

    /// Чем найдено [`ANNOUNCE_MASK_SEED`]. Не проверка — инструмент: держится
    /// рядом с константой, чтобы её можно было пере-найти после любой правки
    /// формата announce'а или IFAC-обёртки (тогда прежнее семя перестанет
    /// давать `Announce`, и это увидит `a_constructed_frame_...` выше).
    // Печать здесь — НАЗНАЧЕНИЕ этой функции (поиск отдаёт семя человеку), а
    // не отладочный след. Правило «в библиотеке только tracing»
    // (workspace-линт print_stdout) к ней не относится, поэтому снято адресно.
    #[allow(clippy::print_stdout)]
    #[test]
    #[ignore = "поиск, не проверка: печатает семя для ANNOUNCE_MASK_SEED"]
    fn search_a_seed_that_masks_into_an_announce() {
        const BUDGET: u64 = 200_000;
        let theirs = seg("alpha");
        let mut flags_hit = 0u64;
        let mut any_parse = 0u64;
        for seed in 0..BUDGET {
            let framed = apply_outbound(Some(&theirs), &seeded_announce_raw(seed)).into_owned();
            let f = framed[0];
            // Счётчик рассмотренного по ПРОМЕЖУТОЧНОМУ переходу: сколько кадров
            // дали flags-байт «Announce+Single». Ноль здесь означал бы, что
            // перебор ищет не то, а не что искомого нет.
            if f != 0xFF && (f & 0b11) == 0b01 && ((f >> 2) & 0b11) == 0b00 {
                flags_hit += 1;
            }
            match try_parse_packet(&framed) {
                Some(IncomingPacket::Announce(_)) => {
                    println!("НАЙДЕНО: seed = {seed}, flags = 0x{f:02x}");
                    println!("рассмотрено семян: {}", seed + 1);
                    println!("из них flags Announce+Single: {flags_hit}");
                    println!("из них разобралось чем-либо: {any_parse}");
                    return;
                }
                Some(_) => any_parse += 1,
                None => {}
            }
        }
        panic!(
            "на {BUDGET} семян ни одного Announce: flags-попаданий {flags_hit}, \
             разборов {any_parse}"
        );
    }

    /// Посылка [`ANNOUNCE_MASK_SEED`]: семя вообще что-то определяет, и
    /// определяет однозначно. Без этой пары найденное семя было бы не
    /// константой, а совпадением одного прогона.
    #[test]
    fn the_seeded_frame_is_byte_stable() {
        for seed in [0u64, 1, ANNOUNCE_MASK_SEED] {
            assert_eq!(
                seeded_announce_raw(seed),
                seeded_announce_raw(seed),
                "семя {seed} дало два разных кадра — константа ничего не значит"
            );
        }
        assert_ne!(
            seeded_announce_raw(0),
            seeded_announce_raw(1),
            "разные семена дали один кадр — семя ни на что не влияет"
        );
    }

    /// `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES`, приёмка на UDP-плоскости.
    /// Приёмник БЕЗ сегмента чужой кадр ОТБРАКОВЫВАЕТ. Рука та же, что
    /// сторожила отсутствие гейта, и с тем же построенным кадром: сцена
    /// детерминированная, поэтому исход читается без частот.
    ///
    /// Три утверждения, и каждое различает свой диагноз:
    /// 1. семя не протухло — кадр по-прежнему СТРУКТУРНО валидный `Announce`
    ///    (`AnnouncePacket::from_bytes` минует гейт, он стоит выше, в
    ///    `try_parse_packet`); красное здесь = сменился формат, НЕ «гейт»;
    /// 2. `try_parse_packet` его больше не отдаёт;
    /// 3. по настоящему UDP он больше не доезжает — при положительном
    ///    контроле теми же байтами и теми же сокетами, но без обёртки.
    #[tokio::test]
    async fn a_constructed_frame_no_longer_crosses_into_a_receiver_without_a_segment() {
        let raw = seeded_announce_raw(ANNOUNCE_MASK_SEED);
        let framed = apply_outbound(Some(&seg("alpha")), &raw).into_owned();

        assert!(
            min_packet::AnnouncePacket::from_bytes(&framed).is_ok(),
            "семя {ANNOUNCE_MASK_SEED} перестало давать структурно валидный \
             Announce — пере-найдите его `search_a_seed_that_masks_into_an_announce`; \
             это НЕ про гейт"
        );
        assert!(
            crate::ifac::has_ifac_wrapped_bit(&framed),
            "у обёрнутого кадра пропал бит IFAC-обёртки — гейту не за что взяться"
        );
        assert!(
            try_parse_packet(&apply_inbound(None, framed).expect("без сегмента — как есть"))
                .is_none(),
            "чужой кадр всё ещё разбирается на приёмнике БЕЗ сегмента"
        );

        assert!(
            !delivered_over_udp_raw(Some(seg("alpha")), None, raw.clone()).await,
            "чужой кадр всё ещё доезжает наверх по UDP"
        );
        // ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ: те же байты, те же сокеты, тот же `recv_loop`,
        // разница ровно одна — обёртки нет. Без него «не доехало» было бы
        // неотличимо от сломанного водопровода.
        assert!(
            delivered_over_udp_raw(None, None, raw).await,
            "ПРИБОР СЛОМАН: необёрнутый кадр тоже не доезжает — предыдущее \
             утверждение читать нельзя"
        );
    }

    /// `IFACE-AUTO-LIMITS` п.1 на data-плече AutoInterface: та же матрица
    /// членства в сегменте, что у TCP (`tests/ifac_e2e.rs`), но по настоящему
    /// UDP. Смешанный режим ОБЯЗАН не доставлять — иначе IFAC на Wi-Fi ничего
    /// не разделяет; одинаковый — обязан.
    #[tokio::test]
    async fn udp_data_plane_delivers_only_inside_one_ifac_segment() {
        assert!(
            delivered_over_udp(None, None).await,
            "none↔none: дефолт обязан остаться wire-совместимым"
        );
        assert!(
            delivered_over_udp(Some(seg("alpha")), Some(seg("alpha"))).await,
            "одинаковый сегмент обязан доставлять"
        );
        assert!(
            !delivered_over_udp(Some(seg("alpha")), Some(seg("beta"))).await,
            "разные сегменты: токен не сойдётся — дроп"
        );
        assert!(
            !delivered_over_udp(None, Some(seg("alpha"))).await,
            "узел без IFAC на IFAC-приёмнике: нет 0x80-флага — дроп"
        );
        // Пятое утверждение прошло два круга. Изначально здесь стояло
        // `!delivered` с объяснением «обёрнутые байты не распарсятся» —
        // объяснение было ложным (гейта не существовало, кадр гас лишь потому,
        // что замаскированный `flags` ОБЫЧНО не разбирался: 6.93% разбирались),
        // и утверждение было флейком 1 на 2500. Замер это вскрыл, утверждение
        // перевернули на `delivered` с ПОСТРОЕННЫМ кадром. Теперь гейт есть
        // (`IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES`), и знак вернулся — но уже
        // с настоящим механизмом за спиной, а не с догадкой. Детерминированно:
        // сцена построенная, а не разыгранная.
        assert!(
            !delivered_over_udp_raw(
                Some(seg("alpha")),
                None,
                seeded_announce_raw(ANNOUNCE_MASK_SEED)
            )
            .await,
            "узел БЕЗ сегмента снова принимает кадр соседа С сегментом: гейт \
             бита IFAC-обёртки перестал работать на UDP-плоскости"
        );
    }

    /// `IFAC-DROP-SILENT`. Одноразовое предупреждение состоит из ДВУХ
    /// утверждений — «сказал на первом» и «промолчал на втором», — и вторая
    /// половина зеленеет сама, если мерить её ростом счётчика: он растёт в
    /// обоих случаях. Здесь считаются `Some`'ы решения, поэтому «говорит
    /// каждый раз» отличимо от «сказал один раз».
    #[test]
    fn the_diagnosis_speaks_once_and_then_keeps_counting_silently() {
        let counts = DataDropCounts::default();

        assert!(
            counts.diagnose(DataDrop::IfacMismatch, true).is_some(),
            "первый случай обязан быть сказан вслух"
        );
        for i in 2..=5 {
            assert!(
                counts.diagnose(DataDrop::IfacMismatch, true).is_none(),
                "случай {i} обязан молчать — иначе лог зашумит и его выключат"
            );
        }

        assert_eq!(counts.count(DataDrop::IfacMismatch), 5, "случилось пять");
        assert_eq!(counts.spoken(DataDrop::IfacMismatch), 1, "сказано один раз");

        // Причины независимы: своя первая — своё предупреждение.
        assert_eq!(counts.spoken(DataDrop::Unparseable), 0);
        assert!(counts.diagnose(DataDrop::Unparseable, true).is_some());
        assert_eq!(counts.spoken(DataDrop::Unparseable), 1);
        assert_eq!(
            counts.count(DataDrop::IfacMismatch),
            5,
            "чужая причина не смеет трогать этот счётчик"
        );
    }

    /// Диагноз у `Unparseable` ПРОТИВОПОЛОЖНЫЙ в зависимости от того, есть ли
    /// сегмент у нас: с сегментом это повреждение, без сегмента — почти
    /// наверняка сегмент у соседа. Одинаковый текст увёл бы человека не туда.
    #[test]
    fn an_unparseable_frame_is_diagnosed_by_whether_we_have_a_segment() {
        let with = DataDropCounts::default();
        let without = DataDropCounts::default();

        let a = with.diagnose(DataDrop::Unparseable, true).expect("сказано");
        let b = without
            .diagnose(DataDrop::Unparseable, false)
            .expect("сказано");

        assert_ne!(a, b, "диагнозы обязаны различаться");
        assert!(a.contains("повреждение"), "с сегментом: {a}");
        assert!(b.contains("СОСЕДА"), "без сегмента: {b}");
    }

    /// Литерал-трипвайр на текст, который БОЕВОЙ УЗЕЛ говорит оператору.
    ///
    /// `IFAC-NO-SEGMENT-PARSES-FOREIGN-FRAMES`: фраза «данные от него не
    /// дойдут ни одни» замерена и оказалась ложной — 1732 кадра из 25000
    /// (6.93%) разбираются как валидный пакет и уезжают НАВЕРХ, а при
    /// `transport.mode = on` узел рассылает часть из них дальше в свою сеть
    /// (155 фактических `broadcast_except` на 715 разобранных).
    ///
    /// Проверка идёт по ЛИТЕРАЛУ, а не по имени константы: тест, который
    /// следует за значением, от смены значения не краснеет и потому ничего
    /// не сторожит.
    #[test]
    fn the_operator_is_not_told_that_nothing_gets_through() {
        let counts = DataDropCounts::default();
        let text = counts
            .diagnose(DataDrop::Unparseable, false)
            .expect("первый случай обязан быть сказан вслух");

        assert!(
            !text.contains("не дойдут ни одни"),
            "узел обещает оператору полную отсечку, которой ЗАМЕРЕНО нет: \
             примерно один чужой кадр из 128 уезжает наверх \
             preauth-фрагментом (`ifac_foreign_frame_gate.rs`): {text}"
        );
        assert!(
            text.contains("ЗАНИЖЕН"),
            "текст обязан назвать последствие — что этот счётчик неполон: {text}"
        );
        assert!(
            text.contains("один кадр из 128"),
            "текст обязан назвать РАЗМЕР остатка: без него «ЗАНИЖЕН» не \
             отличает нынешние доли процента от прежних 6.93%: {text}"
        );
    }

    /// Сколько ждать, пока цикл досчитает кадры. Полторы секунды на единицы
    /// кадров по loopback — с запасом; при этом истечение дедлайна означает
    /// сломанный прибор, а не медленную машину, и трактуется именно так.
    const COUNT_DEADLINE: Duration = Duration::from_millis(1500);

    /// Один announce от узла с сегментом `tx_ifac`, уже в том виде, в каком
    /// он уходит на провод. Каждый вызов — новая identity, поэтому и байты
    /// каждый раз другие.
    fn wrapped_announce(tx_ifac: Option<&IfacContext>) -> Vec<u8> {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
        apply_outbound(tx_ifac, &raw).into_owned()
    }

    /// Что сделает с кадром приёмник с сегментом `rx_ifac`: `Some` — кадр
    /// уедет наверх пакетом, `None` — будет посчитан дропом. Тот же
    /// водопровод, что в [`recv_loop`], только без сети.
    fn receiver_outcome(rx_ifac: Option<&IfacContext>, framed: &[u8]) -> Option<IncomingPacket> {
        apply_inbound(rx_ifac, framed.to_vec()).and_then(|raw| try_parse_packet(&raw))
    }

    /// Сколько раз перестраивать кадр, пока приёмник не станет его дропать.
    /// После гейта бита IFAC-обёртки приёмник без сегмента разбирает 1 кадр
    /// из 128 ⇒ 64 подряд разобранных — это 128^-64: исчерпание бюджета
    /// означает сломанную посылку, а не невезение.
    const DROP_SCENE_ATTEMPTS: u32 = 64;

    /// Кадр, который приёмник с `rx_ifac` ГАРАНТИРОВАННО дропнет, и число
    /// потраченных на его поиск попыток.
    ///
    /// `DATA-TEST-SOCKETS-SHARE-A-PORT`: наугад построенный кадр этого не
    /// гарантирует, и дефект был именно здесь — не в сокетах и не в цикле.
    /// Прежде IFAC-обёртка маскировала байт `flags` (`ifac.rs`), приёмник БЕЗ
    /// своего сегмента отдавал кадр парсеру как есть, и 6.9% кадров уезжали
    /// НАВЕРХ, в счётчик дропов не попадая. После гейта
    /// `ifac::has_ifac_wrapped_bit` так уезжает только 1 кадр из 128 (тот, у
    /// которого замаскированный первый байт совпал с `PREAUTH_FRAG_MARKER`) —
    /// поэтому перестроение сцены всё ещё нужно, просто срабатывает реже.
    fn droppable_frame(
        tx_ifac: Option<&IfacContext>,
        rx_ifac: Option<&IfacContext>,
    ) -> (Vec<u8>, u32) {
        for attempt in 1..=DROP_SCENE_ATTEMPTS {
            let framed = wrapped_announce(tx_ifac);
            if receiver_outcome(rx_ifac, &framed).is_none() {
                return (framed, attempt);
            }
        }
        panic!(
            "сцена не построилась за {DROP_SCENE_ATTEMPTS} попыток: посылка о кадре \
             неверна, и любые числа после этого читать нельзя"
        );
    }

    /// Приёмка `DATA-TEST-SOCKETS-SHARE-A-PORT`. Обе половины со счётчиком
    /// рассмотренного: зелёная рука обязана утверждать, что ИСПОЛНИЛА
    /// переход, а не что не упала.
    ///
    /// Первая: всё, что отдаёт [`droppable_frame`], приёмник дропает —
    /// иначе счёт кадров выйдет нулём, как оно и выходило.
    /// Вторая: ветка отбраковки ДОСТИЖИМА. Ждать её выпадения больше нельзя:
    /// после гейта бита IFAC-обёртки приёмник без сегмента разбирает 1 чужой
    /// кадр из 128, и на 200 сценах ноль отбраковок выпадает уже с
    /// вероятностью 21% — зелёное на такой руке означало бы «не видно», а не
    /// «нечего было отбраковывать». Поэтому кадр, который приёмник РАЗБЕРЁТ,
    /// теперь строится, а не разыгрывается.
    #[test]
    fn the_drop_scene_refuses_a_frame_the_receiver_would_parse() {
        const SCENES: u32 = 200;
        let theirs = seg("alpha");

        for _ in 0..SCENES {
            let (framed, _) = droppable_frame(Some(&theirs), None);
            assert!(
                receiver_outcome(None, &framed).is_none(),
                "сцена отдала кадр, который приёмник разберёт: он уедет наверх \
                 пакетом, и счёт дропов выйдет нулём"
            );
        }

        // Кадр, который приёмник РАЗБЕРЁТ: маркер плюс структурно валидный
        // заголовок фрагмента. Одного маркера мало — различитель двойной
        // (`IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`).
        let mut parseable = wrapped_announce(Some(&theirs));
        assert!(
            parseable.len() > crate::preauth_frag::HEADER_SIZE,
            "сцена короче заголовка фрагмента — проверять нечего"
        );
        parseable[0] = crate::tcp_client::PREAUTH_FRAG_MARKER;
        parseable[1 + crate::preauth_frag::HS_ID_LEN] = 0; // старший байт seq
        parseable[1 + crate::preauth_frag::HS_ID_LEN + 1] = 0; // seq = 0
        parseable[1 + crate::preauth_frag::HS_ID_LEN + 2] = 0; // старший байт total
        parseable[1 + crate::preauth_frag::HS_ID_LEN + 3] = 1; // total = 1
        assert!(
            receiver_outcome(None, &parseable).is_some(),
            "предикат сцены не отличает кадр, который приёмник РАЗБЕРЁТ, — \
             значит первая половина ничего не сторожит"
        );
    }

    /// Прогнать `frames` кадров через настоящий `recv_loop` по UDP и вернуть
    /// счётчики, дождавшись, пока цикл их досчитает.
    ///
    /// Не дождавшись — ПАДАЕТ, а не отдаёт что успело: частичный счёт
    /// неотличим от неверной раскладки причин, и вызывающий об этом не знает.
    async fn drops_over_udp(
        tx_ifac: Option<IfacContext>,
        rx_ifac: Option<IfacContext>,
        frames: u64,
    ) -> Arc<DataDropCounts> {
        let sender = build_data_socket(0).expect("bind sender");
        let listener = Arc::new(build_data_socket(0).expect("bind listener"));
        let listener_port = listener.local_addr().unwrap().port();

        // Сцена строится ДО цикла: кадр обязан БЫТЬ дропом на этом приёмнике,
        // иначе хелпер меряет не то (`DATA-TEST-SOCKETS-SHARE-A-PORT`).
        let (framed, _) = droppable_frame(tx_ifac.as_ref(), rx_ifac.as_ref());

        let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
        let (packets_tx, _packets_rx) = mpsc::channel(8);
        let drops = Arc::new(DataDropCounts::default());
        let task = tokio::spawn(recv_loop(
            listener,
            vec![addr_rx],
            loopback_peers(),
            rx_ifac,
            IfacVerifyBudget::default(),
            packets_tx,
            Arc::clone(&drops),
            mpsc::channel(1).0,
        ));

        let loopback = "::1".parse::<Ipv6Addr>().unwrap();
        for _ in 0..frames {
            send_to(&sender, loopback, 0, listener_port, &framed)
                .await
                .expect("send");
        }

        // Ждём, пока цикл досчитает, а не спим наугад: иначе «не досчитал» и
        // «не считает вовсе» были бы одним наблюдением.
        // Счёт снимается ПЕРЕД проверкой дедлайна, а не только внутри цикла:
        // иначе истёкший к первой же проверке дедлайн доложил бы ноль, ничего
        // не прочитав, — та же неразличимость, только на один уровень глубже.
        let deadline = tokio::time::Instant::now() + COUNT_DEADLINE;
        let counted = loop {
            let counted = drops.count(DataDrop::IfacMismatch) + drops.count(DataDrop::Unparseable);
            if counted >= frames || tokio::time::Instant::now() >= deadline {
                break counted;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        task.abort();

        // `IFAC-DROP-TEST-DEADLINE-INDISTINGUISHABLE`: выход по счёту и выход
        // по дедлайну обязаны различаться ЗДЕСЬ, а не в вызывающем.
        //
        // Раньше хелпер отдавал частичный счёт, и ноль недождавшегося прибора
        // приезжал в `assert_eq!` вызывающего — красный гейт говорил «раскладка
        // по причинам неверна» там, где цикл просто не успел. Один такой прогон
        // под полной нагрузкой workspace'а чуть не стоил объявленной регрессии
        // в чужом коммите: инструмент, врущий диагнозом, портит все замеры
        // после себя, а не только свой.
        assert!(
            counted >= frames,
            "ПРИБОР НЕ ДОЖДАЛСЯ: {counted} кадров из {frames} за {COUNT_DEADLINE:?}. \
             Это НЕ про раскладку причин — цикл не успел досчитать, и любые числа \
             ниже читать нельзя"
        );
        drops
    }

    /// Шов: цикл обязан вести дропы ЧЕРЕЗ решение, а не мимо него. Если
    /// перестанет — оба числа станут нулями, и это видно.
    ///
    /// И главное здесь — раскладка по причинам. Сосед С сегментом, говорящий
    /// на приёмник БЕЗ сегмента, попадает в `Unparseable`, а не в
    /// `IfacMismatch`: `apply_inbound` без контекста пропускает байты как
    /// есть. Один счётчик «на IFAC» показал бы в этой конфигурации ноль и
    /// сказал бы «сегмент ни при чём» — ровно наоборот.
    #[tokio::test]
    async fn the_loop_routes_drops_through_the_diagnosis_and_splits_them_by_cause() {
        let mismatched = drops_over_udp(Some(seg("alpha")), Some(seg("beta")), 3).await;
        assert_eq!(
            mismatched.count(DataDrop::IfacMismatch),
            3,
            "три кадра чужого сегмента — три дропа"
        );
        assert_eq!(
            mismatched.spoken(DataDrop::IfacMismatch),
            1,
            "сказать обязано один раз, а не три"
        );
        assert_eq!(
            mismatched.count(DataDrop::Unparseable),
            0,
            "чужой сегмент до разбора не доходит"
        );

        let theirs_only = drops_over_udp(Some(seg("alpha")), None, 3).await;
        assert_eq!(
            theirs_only.count(DataDrop::Unparseable),
            3,
            "сегмент у соседа, а не у нас — это НЕ IfacMismatch"
        );
        assert_eq!(theirs_only.spoken(DataDrop::Unparseable), 1);
        assert_eq!(
            theirs_only.count(DataDrop::IfacMismatch),
            0,
            "без своего контекста токен не проверяется вовсе"
        );
    }

    /// `IFAC-AMPLIFIER`: `CAPACITY + K` кадров ОДНОГО честного (своего)
    /// сегмента дают ровно `CAPACITY` доставленных и `K` погашенных бюджетом
    /// — не разбором токена (токен у всех кадров сходится, `IfacMismatch`
    /// остаётся 0). Различает «бюджет работает» от «кадры теряются по
    /// какой-то другой причине» именно этот счётчик, а не факт недостачи.
    ///
    /// Ёмкость здесь — тестовая (5), не продакшн `IFAC_VERIFY_BUDGET_CAPACITY`
    /// (1000): настоящий UDP не гарантирует доставку при отправке быстрее,
    /// чем приёмник вычитывает сокет, и на тысяче кадров подряд по loopback
    /// часть терялась уже на уровне ядра, до всякого бюджета, — тот же класс
    /// хрупкости, которого остальные руки этого файла избегают, держа `FRAMES`
    /// в единицах-десятках.
    #[tokio::test]
    async fn ifac_budget_caps_admission_into_the_expensive_path_then_recovers() {
        const CAPACITY: u32 = 5;
        const OVER_BUDGET: u32 = 3;

        let ours = seg("alpha");
        let framed = wrapped_announce(Some(&ours));

        let sender = build_data_socket(0).expect("bind sender");
        let listener = Arc::new(build_data_socket(0).expect("bind listener"));
        let listener_port = listener.local_addr().unwrap().port();

        let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
        let (packets_tx, mut packets_rx) = mpsc::channel(CAPACITY as usize + OVER_BUDGET as usize);
        let drops = Arc::new(DataDropCounts::default());
        let task = tokio::spawn(recv_loop(
            listener,
            vec![addr_rx],
            loopback_peers(),
            Some(ours),
            IfacVerifyBudget::new(CAPACITY, Duration::from_secs(60)),
            packets_tx,
            Arc::clone(&drops),
            mpsc::channel(1).0,
        ));

        let loopback = "::1".parse::<Ipv6Addr>().unwrap();
        for _ in 0..(CAPACITY + OVER_BUDGET) {
            send_to(&sender, loopback, 0, listener_port, &framed)
                .await
                .expect("send");
        }

        // Справка об исполнении: ждём, пока цикл реально досчитает до ёмкости
        // бюджета, а не спим наугад — иначе «не досчитал» и «бюджет не
        // сработал» были бы одним и тем же наблюдением.
        let mut delivered = 0u32;
        while delivered < CAPACITY {
            match tokio::time::timeout(Duration::from_secs(5), packets_rx.recv()).await {
                Ok(Some(_)) => delivered += 1,
                _ => break,
            }
        }
        task.abort();

        assert_eq!(
            delivered, CAPACITY,
            "ровно ёмкость бюджета обязана дойти наверх"
        );
        assert_eq!(
            drops.count(DataDrop::IfacBudgetExhausted),
            u64::from(OVER_BUDGET),
            "остаток за ёмкостью обязан быть погашен бюджетом, а не потерян молча"
        );
        assert_eq!(
            drops.spoken(DataDrop::IfacBudgetExhausted),
            1,
            "предупредить обязано один раз, а не на каждый погашенный кадр"
        );
        assert_eq!(
            drops.count(DataDrop::IfacMismatch),
            0,
            "это отказ по бюджету, не по токену — токен у всех кадров сходится"
        );
    }
}
