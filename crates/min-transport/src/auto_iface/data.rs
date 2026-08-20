//! Data plane: unicast IPv6 UDP socket на порту `DEFAULT_DATA_PORT (42671)`.
//!
//! В отличие от TCP-транспорта (Шаг 3a), Reticulum packet'ы здесь идут **без HDLC-обвязки** —
//! UDP сам message-oriented, граница датаграммы = граница пакета.
//!
//! Reference: `RNS/Interfaces/AutoInterface.py:incoming_announce` и связанные методы для unicast TX.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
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
) {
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
        let task = tokio::spawn(recv_loop(listener, addr_rx, rx_ifac, packets_tx));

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
}
