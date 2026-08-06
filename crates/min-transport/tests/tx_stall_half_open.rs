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
/// Бюджет с запасом над суммой максимумов Linux-буферов + очередь на 64 кадра.
const JAM_ROUNDS: usize = 512;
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

    peer.abort();
}
