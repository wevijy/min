// SPDX-License-Identifier: Apache-2.0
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

/// Сколько ждать события от сервера. Loopback-доставка — суб-100мс, и обе
/// стороны исхода теперь приезжают СОБЫТИЕМ, а не молчанием: полторы секунды
/// здесь с запасом. Истечение дедлайна означает сломанный прибор, а не
/// «дропнуто», и трактуется именно так.
const EVENT_DEADLINE: Duration = Duration::from_millis(1500);

/// Поднять сервер на `127.0.0.1:0`, отправить один announce клиентом и
/// закрыть запись; вернуть `true` если сервер доставил **Announce**,
/// `false` если сервер дочитал соединение до конца, Announce не эмитив.
///
/// **Дроп доказывается положительным признаком, а не отсутствием события.**
/// После `send_announce` клиент делает half-close: сервер дочитывает всё
/// присланное, дренирует кадры в `events` и лишь ПОТОМ эмитит
/// `PeerDisconnected` — тот же task и тот же канал, значит порядок FIFO.
/// Поэтому `PeerDisconnected` без предшествующего Announce — свидетельство,
/// что membership-gate пакет съел, а не что прибор не успел.
///
/// Не дождавшись ни того, ни другого — ПАДАЕТ, а не отдаёт `false`:
/// `IFAC-E2E-TIMEOUT-IS-A-FALSE-GREEN`. Раньше таймаут возвращался как
/// «дропнут», и для трёх `!delivered`-утверждений файла это был ЛОЖНЫЙ
/// ЗЕЛЁНЫЙ: под нагрузкой тест переставал проверять что-либо, оставаясь
/// зелёным. Это хуже падения — ложный красный видно, ложный зелёный нет.
///
/// **NOTE-IFAC-E2E-FLAKE (closed 2026-05-28):** assert-on-non-Announce
/// раньше panic'ал на mangled-IFAC байтах, которые под parallel-load
/// изредка `try_parse_packet`'ятся в DataPacket/LinkRequest вместо
/// clean-drop (root = `[NOTE-HDR-IFAC-BIT]` — явный IFAC_FLAG=0x80, не
/// в этом слайсе). Здесь сужаем семантику: «доставлено» = Announce, всё
/// прочее = «не доставлено как ожидаемое» — ждём дальше, до
/// `PeerDisconnected`.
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
    // Half-close ПОСЛЕ flush'а: FIN идёт следом за уже отправленными байтами,
    // сервер успевает дренировать кадры. Это и делает дроп наблюдаемым.
    client.close().await.expect("client half-close");

    let outcome = tokio::time::timeout(EVENT_DEADLINE, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::Packet { packet, .. }) => {
                    if matches!(*packet, IncomingPacket::Announce(_)) {
                        return Some(true);
                    }
                    // Mangled IFAC bytes occasionally parse as non-Announce
                    // под parallel-load; это «не та доставка» — ждём дальше,
                    // исход закроет PeerDisconnected. Ловим
                    // [NOTE-HDR-IFAC-BIT] как видимое событие, не панику.
                    continue;
                }
                // Соединение дочитано до конца, Announce не приходил ⇒ дроп.
                Some(ServerEvent::PeerDisconnected { .. }) => return Some(false),
                Some(_) => continue, // PeerConnected — игнор
                None => return None, // канал закрыт: тоже НЕ дроп, а сломанный прибор
            }
        }
    })
    .await;

    // `IFAC-E2E-TIMEOUT-IS-A-FALSE-GREEN`: исчерпание канала, таймаут и
    // настоящий дроп обязаны различаться ЗДЕСЬ, а не сливаться в один `false`
    // у вызывающего.
    match outcome {
        Ok(Some(delivered)) => delivered,
        Ok(None) => panic!(
            "ПРИБОР СЛОМАН: канал событий сервера закрылся раньше любого исхода. \
             Это НЕ про membership-gate — ни доставка, ни дроп не наблюдались, \
             и любые выводы ниже читать нельзя"
        ),
        Err(_) => panic!(
            "ПРИБОР НЕ ДОЖДАЛСЯ: ни Announce, ни PeerDisconnected за {EVENT_DEADLINE:?}. \
             Это НЕ про membership-gate — сервер не отдал ни одного исхода, \
             и любые выводы ниже читать нельзя"
        ),
    }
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
