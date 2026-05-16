//! IFAC Slice 3c — end-to-end через РЕАЛЬНЫЕ loopback-сокеты.
//!
//! Прогоняет полный transport-стек (`serve` ↔ `TcpAnnounceClient`):
//! настоящий TCP, HDLC-кадрирование, `apply_outbound`/`apply_inbound`,
//! `try_parse_packet`. Тестируем ВОДОПРОВОД (доставка/дроп по членству в
//! сегменте), НЕ крипто — она golden-cross-тестится в `ifac_compat.rs`
//! (advisor: держать тест узким, 4 кейса, `127.0.0.1:0` против flaky-портов).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_transport::{serve, IfacContext, IncomingPacket, ServerEvent, TcpAnnounceClient};

/// IFAC-сегмент с заданным именем сети (общий passphrase, размер 16Б).
fn seg(name: &str) -> IfacContext {
    IfacContext::new(Some(name), Some("pw"), 16)
}

/// Поднять сервер на `127.0.0.1:0`, отправить один announce клиентом,
/// вернуть `true` если сервер доставил `Packet`, `false` если дропнул
/// (таймаут — приходит лишь `PeerConnected`, `Packet` так и не случился).
async fn delivered(server_ifac: Option<IfacContext>, client_ifac: Option<IfacContext>) -> bool {
    let mut server = serve("127.0.0.1:0", server_ifac).await.expect("serve bind");
    let addr = server.local_addr.to_string();

    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let packet = AnnouncePacket::build(&id, &dest, [3u8; 10], b"s3c");

    let mut client = TcpAnnounceClient::connect(&addr, client_ifac)
        .await
        .expect("client connect");
    client.send_announce(&packet).await.expect("send announce");

    // Loopback-доставка — суб-100мс; 1.5с с запасом покрывает доставку и
    // надёжно ловит «дроп» (для дропнутых кейсов придёт только PeerConnected).
    let outcome = tokio::time::timeout(Duration::from_millis(1500), async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::Packet { packet, .. }) => {
                    assert!(
                        matches!(*packet, IncomingPacket::Announce(_)),
                        "доставленный пакет должен быть Announce"
                    );
                    return true;
                }
                Some(_) => continue, // PeerConnected / PeerDisconnected — игнор
                None => return false, // канал закрыт
            }
        }
    })
    .await;
    outcome.unwrap_or(false) // таймаут ⇒ дропнут
}

#[tokio::test]
async fn none_to_none_delivered_backward_compat() {
    assert!(
        delivered(None, None).await,
        "none↔none обязан доставлять (wire backward-compat)"
    );
}

#[tokio::test]
async fn same_segment_delivered() {
    assert!(
        delivered(Some(seg("alpha")), Some(seg("alpha"))).await,
        "одинаковый IFAC-сегмент должен доставлять"
    );
}

#[tokio::test]
async fn mismatched_segment_dropped() {
    assert!(
        !delivered(Some(seg("alpha")), Some(seg("beta"))).await,
        "разные IFAC-сегменты — membership-gate должен дропать"
    );
}

#[tokio::test]
async fn asymmetric_mixed_network_dropped() {
    // non-IFAC клиент → IFAC-сервер: нет 0x80-флага ⇒ дроп на unwrap.
    assert!(
        !delivered(Some(seg("alpha")), None).await,
        "non-IFAC клиент на IFAC-сервере должен дропаться"
    );
    // IFAC-клиент → non-IFAC сервер: сервер отдаёт wrapped-байты в
    // try_parse_packet (panic-safe) — не парсится, Packet не эмитится.
    assert!(
        !delivered(None, Some(seg("alpha"))).await,
        "IFAC-клиент на non-IFAC сервере не должен парситься"
    );
}
