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

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{trace, warn};

use crate::ifac::{apply_inbound, IfacContext};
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
    ifac_mismatch_spoken: AtomicU64,
    unparseable_spoken: AtomicU64,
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
        };
        if seen.fetch_add(1, Ordering::Relaxed) != 0 {
            return None;
        }
        spoken.fetch_add(1, Ordering::Relaxed);
        Some(match (kind, ifac_configured) {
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
            (DataDrop::Unparseable, false) => {
                "auto_iface: кадр соседа не разобрался, а IFAC-сегмент у нас не \
                 настроен — вероятнее всего сегмент настроен у СОСЕДА. Сосед будет \
                 виден, а данные от него не дойдут ни одни"
            }
        })
    }

    /// Сколько дропов этой причины случилось.
    pub fn count(&self, kind: DataDrop) -> u64 {
        match kind {
            DataDrop::IfacMismatch => self.ifac_mismatch.load(Ordering::Relaxed),
            DataDrop::Unparseable => self.unparseable.load(Ordering::Relaxed),
        }
    }

    /// Сколько РАЗ по этой причине было сказано вслух. Пара к [`Self::count`]:
    /// расхождение между ними и есть «предупредили один раз, а случилось N».
    pub fn spoken(&self, kind: DataDrop) -> u64 {
        match kind {
            DataDrop::IfacMismatch => self.ifac_mismatch_spoken.load(Ordering::Relaxed),
            DataDrop::Unparseable => self.unparseable_spoken.load(Ordering::Relaxed),
        }
    }
}

/// Построить unicast IPv6 UDP-сокет на `port` для приёма data-пакетов.
///
/// В отличие от discovery-сокета: НЕТ multicast join, НЕТ MULTICAST_IF (unicast send'ы
/// используют scope_id внутри `SocketAddrV6` вместо global default-iface). SO_REUSEPORT
/// сохранён — два Min на одной машине должны иметь возможность bind'нуть один и тот же
/// data port (приём по dest-IP различает их).
pub fn build_data_socket(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    sock.bind(&bind_addr.into())?;

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// Loop: recv UDP, drop self-echo, снимаем IFAC, парсим через `try_parse_packet`,
/// эмитим вверх.
///
/// Self-echo на data port'у возможен если кто-то по ошибке шлёт нам наш же адрес
/// (например, в multi-instance dev workflow). Фильтруем явно. Адрес читаем из
/// `watch` (`IFACE-AUTO-LIMITS` п.3) — с замороженным при старте значением
/// после смены адреса фильтр перестал бы срабатывать.
///
/// `ifac` (`IFACE-AUTO-LIMITS` п.1): `None` — байты как есть, wire-поведение
/// не меняется; `Some` — кадр без валидного токена сегмента отбрасывается
/// молча, как в reference (`Transport.py:1390-1420`).
pub(crate) async fn recv_loop(
    sock: Arc<UdpSocket>,
    own_addr: watch::Receiver<Ipv6Addr>,
    ifac: Option<IfacContext>,
    tx: mpsc::Sender<(Ipv6Addr, u32, IncomingPacket)>,
    drops: Arc<DataDropCounts>,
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
        if sender == *own_addr.borrow() {
            trace!("data: self-echo dropped");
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
        let sender = build_data_socket(0).expect("bind sender");
        let listener = Arc::new(build_data_socket(0).expect("bind listener"));
        let listener_port = listener.local_addr().unwrap().port();

        let (_addr_tx, addr_rx) = watch::channel("fe80::dead".parse::<Ipv6Addr>().unwrap());
        let (packets_tx, mut packets_rx) = mpsc::channel(4);
        let task = tokio::spawn(recv_loop(
            listener,
            addr_rx,
            rx_ifac,
            packets_tx,
            Arc::new(DataDropCounts::default()),
        ));

        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let packet = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac");

        // Обёртка — там же, где её делает `AutoInterfaceHandle`: до `send_to`.
        let raw = packet.to_bytes();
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
        matches!(outcome, Ok(Some((_, _, IncomingPacket::Announce(_)))))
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
        assert!(
            !delivered_over_udp(Some(seg("alpha")), None).await,
            "IFAC-узел на приёмнике без IFAC: обёрнутые байты не распарсятся"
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
    /// Отвергается ~7% кадров ⇒ 64 подряд отвергнутых — это 1e-72:
    /// исчерпание бюджета означает сломанную посылку, а не невезение.
    const DROP_SCENE_ATTEMPTS: u32 = 64;

    /// Кадр, который приёмник с `rx_ifac` ГАРАНТИРОВАННО дропнет, и число
    /// потраченных на его поиск попыток.
    ///
    /// `DATA-TEST-SOCKETS-SHARE-A-PORT`: наугад построенный кадр этого не
    /// гарантирует, и дефект был именно здесь — не в сокетах и не в цикле.
    /// IFAC-обёртка маскирует байт `flags` (`ifac.rs`), а приёмник БЕЗ
    /// своего сегмента отдаёт кадр парсеру как есть, вместе с
    /// замаскированным байтом. Замер на 25000 кадрах: 1731 (6.9%)
    /// разбираются как валидный пакет — почти все как `Data`, изредка как
    /// `PreauthFragment` (`flags == 0xFF`) — и уезжают НАВЕРХ, в счётчик
    /// дропов не попадая. Все кадры сцены — одни и те же байты, поэтому
    /// счёт получался «0 из 3», а не «2 из 3»: подпись «не поехало» при
    /// полностью исправном приборе.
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
    /// Вторая: отбраковка СРАБОТАЛА хотя бы раз. Наивная сцена (просто
    /// [`wrapped_announce`], как было до лечения) даёт кадр, который
    /// приёмник разбирает, в 6.9% случаев (1731 из 25000 замеренных), так
    /// что на 200 сценах ноль отбраковок выпадает с вероятностью 6e-7.
    /// Ноль здесь читается как «прибор не исполнил переход», а не как
    /// «отбраковывать было нечего».
    #[test]
    fn the_drop_scene_refuses_a_frame_the_receiver_would_parse() {
        const SCENES: u32 = 200;
        let theirs = seg("alpha");

        let mut attempts_spent = 0u32;
        for _ in 0..SCENES {
            let (framed, attempts) = droppable_frame(Some(&theirs), None);
            attempts_spent += attempts;
            assert!(
                receiver_outcome(None, &framed).is_none(),
                "сцена отдала кадр, который приёмник разберёт: он уедет наверх \
                 пакетом, и счёт дропов выйдет нулём"
            );
        }

        assert!(
            attempts_spent > SCENES,
            "{SCENES} сцен построились с первой попытки: отбраковка ни разу не \
             исполнилась, и эта рука ничего не сторожит"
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
            addr_rx,
            rx_ifac,
            packets_tx,
            Arc::clone(&drops),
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
}
