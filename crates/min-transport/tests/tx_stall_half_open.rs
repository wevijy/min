// SPDX-License-Identifier: Apache-2.0
//! `F12-TX-STALL-UNBOUNDED-AWAIT` gate: broadcast не имеет права вставать
//! навсегда из-за одного пира, который перестал читать.
//!
//! Механизм (до фикса): `handle_client` сливает `out_rx` и пишет в сокет
//! `write_all`. Пир, который принял соединение и не читает, закрывает
//! TCP-окно ⇒ `write_all` встаёт ⇒ `out_rx` перестаёт сливаться ⇒
//! bounded `mpsc(OUTBOUND_CAPACITY)` заполняется ⇒ `Transport::broadcast`
//! у `TcpClientHandle` уходил в `outbound.send().await` без таймаута.
//! Выше по стеку `MultiTransport::broadcast` ждёт готовности ВСЕХ ifaces,
//! поэтому один такой пир вешал любой broadcast узла целиком.
//!
//! `tcp_server` тот же случай решает `try_send` + drop — здесь проверяем,
//! что клиентская половина ведёт себя так же.

use std::time::Duration;

use min_transport::{connect_persistent, serve, Iface, MultiTransport, Transport};
use tokio::net::TcpListener;

/// Крупные пакеты — чтобы socket-буферы loopback'а (tcp_wmem+tcp_rmem,
/// суммарно единицы МиБ) забились за сотни итераций, а не за сотни тысяч.
const JAM_PACKET: usize = 128 * 1024;
/// Бюджет с запасом над суммой максимумов Linux-буферов + сама очередь.
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: было 512 при очереди на 64
/// кадра. Очередь выросла до 512 (одно сегментированное сообщение — до 255
/// кадров, и дроп любого хоронит его целиком), и 512 раундов перестали её
/// переполнять: сцена отчиталась `dropped == 0`, то есть условие не
/// воспроизводилось вовсе. Различитель у теста уже стоял и покраснел —
/// поэтому здесь удвоение, а не «подгоним под зелёный».
const JAM_ROUNDS: usize = 1024;
/// Ни один `broadcast` не имеет права стоять дольше этого: у него
/// best-effort-семантика, а вызывается он прямо из `node_loop`.
const BROADCAST_BUDGET: Duration = Duration::from_secs(3);

/// Пир, который принял соединение и НИКОГДА не читает. `TcpStream`
/// удерживается живым, RST не шлётся — ровно half-open-по-данным.
async fn spawn_deaf_peer() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        // Ни одного read: окно закрывается, писатель встаёт.
        std::future::pending::<()>().await;
        drop(stream);
    });
    (addr, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_broadcast_never_blocks_on_deaf_peer() {
    let (addr, peer) = spawn_deaf_peer().await;
    let client = connect_persistent(&addr, None).await.unwrap();

    let payload = vec![0u8; JAM_PACKET];
    let mut dropped = 0usize;
    for round in 0..JAM_ROUNDS {
        let res = tokio::time::timeout(
            BROADCAST_BUDGET,
            Transport::broadcast(&client, payload.clone()),
        )
        .await;
        let sent = res.unwrap_or_else(|_| {
            panic!("broadcast завис на round {round}: outbound-очередь полна, а send без таймаута")
        });
        if sent == 0 {
            dropped += 1;
        }
    }

    // Различитель: зелёный тест без единого drop'а означал бы, что очередь
    // так и не заполнилась, то есть проверять было нечего.
    assert!(
        dropped > 0,
        "очередь ни разу не переполнилась — сцена не воспроизвела условие \
         (увеличь JAM_ROUNDS/JAM_PACKET)"
    );

    // `F12-BROADCAST-DROP-UNCOUNTED`: потеря обязана быть НАЗВАНА, а не только
    // выведена из уменьшенного числа успешных отправок. «Отправлено нулю
    // пиров» и «пиров нет» до этого выглядели одинаково, то есть ноль читался
    // как «потерь не было».
    assert_eq!(
        Transport::dropped_frames(&client),
        dropped as u64,
        "счётчик обязан назвать ровно те кадры, которые broadcast не смог \
         поставить в очередь"
    );

    peer.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_fanout_survives_one_deaf_iface() {
    // Живой iface: настоящий TCP-сервер (пиров нет — broadcast вернёт 0,
    // но future обязана резолвиться).
    let server = serve("127.0.0.1:0", None).await.unwrap();
    let (addr, peer) = spawn_deaf_peer().await;
    let client = connect_persistent(&addr, None).await.unwrap();

    let multi = MultiTransport::new(vec![Iface::Server(server), Iface::Client(client)]);

    let payload = vec![0u8; JAM_PACKET];
    for round in 0..JAM_ROUNDS {
        tokio::time::timeout(BROADCAST_BUDGET, multi.broadcast(payload.clone()))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "MultiTransport::broadcast завис на round {round}: один глухой iface \
                        держит join-сумму fan-out'а, то есть весь исходящий трафик узла"
                )
            });
    }

    // `F12-BROADCAST-DROP-UNCOUNTED`: разбивка, а не только сумма. На узле с
    // несколькими интерфейсами «сколько потеряли» не отвечает на «какой линк
    // захлёбывается», а лечение у перегруженного TCP-пира и у BLE разное.
    let per_iface = multi.dropped_frames_per_iface();
    assert_eq!(per_iface.len(), 2, "разбивка обязана быть по интерфейсам");
    assert_eq!(
        per_iface[0], 0,
        "сервер без пиров ронять нечему — иначе счётчик считает не то"
    );
    assert!(
        per_iface[1] > 0,
        "глухой iface обязан быть НАЗВАН источником потерь, а не растворён в сумме"
    );
    assert_eq!(
        Transport::dropped_frames(&multi),
        per_iface.iter().sum::<u64>(),
        "сумма обязана сходиться с разбивкой"
    );

    peer.abort();
}
