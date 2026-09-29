// SPDX-License-Identifier: Apache-2.0
//! `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT` — обе половины строки.
//!
//! Замер, которым строка заведена: 3000 попыток → 3000 установлено, **0
//! отказов**; через 7.5 с простоя все 3000 держатся, RSS 3.9 → 48 МБ.
//! Первая половина — потолок одновременных соединений, вторая — таймаут
//! простоя у `handle_peer`.
//!
//! Обе руки утверждают, что путь ИСПОЛНЕН, а не что «не упало»: у потолка
//! наблюдаемое — счётчик отказов и число записей в карте пиров, у простоя —
//! событие `PeerDisconnected` и виртуальное время, за которое оно наступило.

use std::time::Duration;

use min_transport::{serve, ServerEvent, MAX_TCP_PEERS, PEER_IDLE_TIMEOUT, PEER_WRITE_TIMEOUT};
use tokio::net::TcpStream;

/// Сколько ждём, пока accept-loop переварит пачку соединений. Не сон, а
/// потолок ожидания схождения: фиксированный сон превращает медленную машину
/// во флаки.
const CONVERGENCE_DEADLINE: Duration = Duration::from_secs(10);

/// Первая половина: сверх потолка соединения отвергаются, и отказ посчитан.
///
/// Контроль внутри той же руки — ровно `MAX_TCP_PEERS` записей в карте: без
/// него «отказы есть» было бы неотличимо от «сервер отверг вообще всех».
#[tokio::test]
async fn the_listener_refuses_connections_above_the_cap() {
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let addr = server.local_addr;

    let extra = 4usize;
    let mut held = Vec::with_capacity(MAX_TCP_PEERS + extra);
    for i in 0..(MAX_TCP_PEERS + extra) {
        held.push(
            TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| panic!("подключение №{i} не установилось: {e}")),
        );
    }
    assert_eq!(
        held.len(),
        MAX_TCP_PEERS + extra,
        "счётчик рассмотренного: столько соединений реально установлено"
    );

    // Ждём СХОЖДЕНИЯ счётчика отказов, а не спим наугад.
    let deadline = tokio::time::Instant::now() + CONVERGENCE_DEADLINE;
    while sender.refused_connections() < extra as u64 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "за {CONVERGENCE_DEADLINE:?} отказов {} из {extra}, в карте {} пиров — \
             потолок не сработал",
            sender.refused_connections(),
            sender.peer_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        sender.peer_count(),
        MAX_TCP_PEERS,
        "в карте обязано остаться ровно {MAX_TCP_PEERS} — не больше и не меньше"
    );
    assert_eq!(
        sender.refused_connections(),
        extra as u64,
        "отвергнуты ровно лишние, а не что попало"
    );

    drop(held);
    drop(server);
}

/// Вторая половина: молчащее соединение закрывается нами.
///
/// Время виртуальное (`start_paused`), иначе рука стоила бы 12 минут. Именно
/// поэтому исход проверяется НЕ фактом закрытия, а тем, СКОЛЬКО виртуального
/// времени на него ушло: закрытие «сразу» означало бы любую другую причину
/// (ошибка сокета, EOF, снятая задача), и вывод про таймаут был бы ложным.
#[tokio::test(start_paused = true)]
async fn a_silent_connection_is_closed_after_the_idle_timeout() {
    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let addr = server.local_addr;

    // Соединение держим открытым и не пишем в него ни байта.
    let _idle = TcpStream::connect(addr).await.expect("connect");

    let started = tokio::time::Instant::now();
    let mut saw_connected = false;
    // Внешний потолок втрое выше проверяемого: без него дерево БЕЗ ветви
    // простоя не краснело бы, а висело — таймеров не осталось бы вовсе, и
    // виртуальные часы стояли бы на месте.
    let outcome = tokio::time::timeout(PEER_IDLE_TIMEOUT * 3, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::PeerConnected { .. }) => saw_connected = true,
                Some(ServerEvent::PeerDisconnected { .. }) => return saw_connected,
                Some(_) => continue,
                None => panic!("ПРИБОР СЛОМАН: канал событий закрылся до исхода"),
            }
        }
    })
    .await;
    let saw_connected = outcome.unwrap_or_else(|_| {
        panic!(
            "молчащее соединение не закрылось за {:?} — таймаута простоя нет",
            PEER_IDLE_TIMEOUT * 3
        )
    });
    let waited = tokio::time::Instant::now() - started;

    assert!(
        saw_connected,
        "peer обязан был сперва подключиться — иначе рука мерит не тот путь"
    );
    assert!(
        waited >= PEER_IDLE_TIMEOUT,
        "соединение закрылось через {waited:?} при потолке простоя \
         {PEER_IDLE_TIMEOUT:?} — это НЕ таймаут простоя, а другая причина"
    );
    assert_eq!(
        sender.peer_count(),
        0,
        "запись пира обязана уйти из карты вместе с задачей"
    );
}

/// `TCP-PEER-WRITE-NO-TIMEOUT` (TASK-214): a peer that never reads is closed
/// by us, instead of holding a `MAX_TCP_PEERS` slot for good.
///
/// Before the fix the writer sat in `write_all` with nothing to wake it, and
/// every outbound frame pushed the idle deadline forward. The arm measures
/// the virtual time to `PeerDisconnected`: at least the write timeout (so the
/// close is that timeout and not a socket error), and below the idle timeout
/// (so the idle branch did not do the job).
#[tokio::test(start_paused = true)]
async fn a_peer_that_never_reads_is_closed_after_the_write_timeout() {
    /// Large frames fill the loopback buffers in a few rounds.
    const JAM_PACKET: usize = 128 * 1024;
    const JAM_ROUNDS: usize = 64;

    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let sender = server.sender();
    let _deaf = TcpStream::connect(server.local_addr)
        .await
        .expect("connect");

    match server.events.recv().await {
        Some(ServerEvent::PeerConnected { .. }) => {}
        other => panic!("expected PeerConnected first, got {other:?}"),
    }

    let started = tokio::time::Instant::now();
    let mut queued = 0usize;
    for _ in 0..JAM_ROUNDS {
        queued += sender.broadcast(vec![0u8; JAM_PACKET]).await;
        tokio::task::yield_now().await;
    }
    assert!(
        queued > 0,
        "nothing was queued: the arm never wrote to the peer"
    );

    let outcome = tokio::time::timeout(PEER_IDLE_TIMEOUT * 3, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::PeerDisconnected { .. }) => return,
                Some(_) => continue,
                None => panic!("instrument broken: event channel closed"),
            }
        }
    })
    .await;
    assert!(
        outcome.is_ok(),
        "a peer that never reads still held its slot after {:?}",
        PEER_IDLE_TIMEOUT * 3
    );
    let waited = tokio::time::Instant::now() - started;
    assert!(
        waited >= PEER_WRITE_TIMEOUT && waited < PEER_IDLE_TIMEOUT,
        "closed after {waited:?}: not the write timeout ({PEER_WRITE_TIMEOUT:?})"
    );
    assert_eq!(sender.peer_count(), 0, "the slot must be released");
}
