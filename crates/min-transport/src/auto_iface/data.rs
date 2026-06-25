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
use tokio::sync::mpsc;
use tracing::{trace, warn};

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

/// Loop: recv UDP, drop self-echo, парсим через `try_parse_packet`, эмитим вверх.
///
/// Self-echo на data port'у возможен если кто-то по ошибке шлёт нам наш же адрес
/// (например, в multi-instance dev workflow). Фильтруем явно.
pub(crate) async fn recv_loop(
    sock: Arc<UdpSocket>,
    own_addr: Ipv6Addr,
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
        if sender == own_addr {
            trace!("data: self-echo dropped");
            continue;
        }

        match try_parse_packet(&buf[..n]) {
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

/// Послать `bytes` unicast'ом одному пиру.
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
    use super::*;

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
}
