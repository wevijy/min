// SPDX-License-Identifier: Apache-2.0
//! `TCP-SERVER-SHARED-EVENT-CHANNEL` — замер, которого у строки не было.
//!
//! Все подключённые пиры кладут события в ОДИН канал на
//! [`SERVER_EVENTS_CAPACITY`] слотов (`tcp_server::serve`). `drain_frames`
//! клал туда через `try_send` и при переполнении молча дропал, поэтому слоты
//! были общим ресурсом без доли на источник: их забирал тот, кто успел
//! первым, и пакеты остальных пропадали.
//!
//! Строка была заведена рассуждением («⚠️ Замера нет»), и посылка проверяется
//! здесь. Наблюдаемое выбрано так, чтобы быть детерминированным в ОБОИХ
//! исходах: не «повезло ли тихому пиру поймать свободный слот» (это лотерея),
//! а **сколько из поданных пакетов дошло наверх**. Пир, подавший больше, чем
//! в канале слотов, при `try_send` терял разницу по построению.

use std::time::Duration;

use min_packet::hdlc_encode;
use min_transport::tcp_server::SERVER_EVENTS_CAPACITY;
use min_transport::{serve, IncomingPacket, ServerEvent, PREAUTH_FRAG_MARKER};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// Потолок ожидания схождения. Не сон, а дедлайн: фиксированный сон
/// превращает медленную машину во флаки.
const CONVERGENCE_DEADLINE: Duration = Duration::from_secs(30);

/// Метка шумного пира в теле кадра.
const NOISY_TAG: u8 = 0xAA;
/// Метка тихого пира.
const QUIET_TAG: u8 = 0xBB;
/// Сколько кадров подаёт тихий пир.
const QUIET_FRAMES: usize = 8;

/// Кадр, который `try_parse_packet` принимает и превращает в
/// `IncomingPacket::PreauthFragment`: маркер + 20-байтовый заголовок, у
/// которого старшие байты `seq`/`total` нулевые. Крипто не нужно — сцена про
/// очередь событий, а не про разбор. Источник различается ПО ТЕЛУ, а не по
/// адресу: адрес пришлось бы возвращать из задачи, и рука зависела бы от
/// порядка её запуска.
fn parseable_frame(tag: u8) -> Vec<u8> {
    let mut raw = vec![PREAUTH_FRAG_MARKER];
    let mut header = [0u8; 20];
    header[..16].fill(tag); // hs_id
    header[17] = 1; // seq low  = 1
    header[19] = 1; // total low = 1
    raw.extend_from_slice(&header);
    hdlc_encode(&raw)
}

/// Кадры пишет отдельная задача: под backpressure сервер перестаёт читать
/// сокет, и `write_all` в теле теста заблокировал бы сам приём.
///
/// Возвращает и хендл (чтобы держать соединение открытым), и сигнал «все
/// кадры записаны» — он и есть различитель застоя ниже.
fn spawn_writer(
    addr: std::net::SocketAddr,
    tag: u8,
    frames: usize,
) -> (tokio::task::JoinHandle<()>, oneshot::Receiver<()>) {
    let (done_tx, done_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let mut sock = TcpStream::connect(addr).await.expect("connect");
        let frame = parseable_frame(tag);
        for _ in 0..frames {
            sock.write_all(&frame).await.expect("write");
        }
        sock.flush().await.expect("flush");
        let _ = done_tx.send(());
        // Держим соединение открытым, пока рука разгребает канал.
        tokio::time::sleep(CONVERGENCE_DEADLINE).await;
    });
    (handle, done_rx)
}

/// Шумный пир не имеет права съесть слоты тихого — и не имеет права
/// потерять свои.
///
/// Справка об исполнении — счёт РАССМОТРЕННОГО в обе стороны: `examined`
/// (сколько событий разобрано), `noisy` и `quiet` (сколько пакетов дошло от
/// каждого). Ноль у `quiet` без `examined` читался бы как «никто не слал».
#[tokio::test]
async fn a_flood_neither_starves_the_other_peer_nor_loses_its_own_packets() {
    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr;

    // Шумный подаёт вчетверо больше, чем слотов в общем канале, — при
    // `try_send` разница терялась по построению, без всякой лотереи.
    let noisy_frames = SERVER_EVENTS_CAPACITY * 4;
    let (noisy_task, noisy_done) = spawn_writer(addr, NOISY_TAG, noisy_frames);
    let (quiet_task, _quiet_done) = spawn_writer(addr, QUIET_TAG, QUIET_FRAMES);

    // ПРЕДУСЛОВИЕ сцены, без которого механизма не видно: потребитель должен
    // отстать от производителя. Пока рука не разгребает канал, `try_send`
    // упирается в потолок и всё сверх него теряется НАВСЕГДА — перепосылки
    // на этом слое нет.
    //
    // Ждём не «сколько-нибудь», а различитель: «шумный дописал всё».
    // Досыл через `try_send` не тормозится ничем, поэтому там этот сигнал
    // приходит сразу и означает, что все 4×1024 кадра уже прошли через
    // потолок в 1024 слота. Под backpressure он не придёт вовсе — там
    // отсечка по `STALL`, и это единственное место руки, зависящее от
    // времени. Промах в эту сторону односторонний: короткий `STALL` может
    // лишь ослабить контрфакт, но не сделать зелёным потерявшее пакеты
    // дерево.
    const STALL: Duration = Duration::from_millis(300);
    const SETTLE: Duration = Duration::from_millis(300);
    tokio::select! {
        _ = noisy_done => {}
        _ = tokio::time::sleep(STALL) => {}
    }
    // Записанное в сокет ещё не значит «сервером прочитанное»: буфер ядра на
    // loopback вмещает весь флуд целиком, поэтому сигнал «дописал» приходит
    // раньше, чем сервер до этих байт добрался. `SETTLE` — время на то,
    // чтобы он до них добрался и упёрся в потолок канала.
    tokio::time::sleep(SETTLE).await;

    let mut noisy = 0usize;
    let mut quiet = 0usize;
    let mut examined = 0usize;
    let outcome = tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        while noisy < noisy_frames || quiet < QUIET_FRAMES {
            match server.events.recv().await {
                Some(ServerEvent::Packet { packet, .. }) => {
                    examined += 1;
                    match *packet {
                        IncomingPacket::PreauthFragment(body) if body[0] == NOISY_TAG => noisy += 1,
                        IncomingPacket::PreauthFragment(body) if body[0] == QUIET_TAG => quiet += 1,
                        other => panic!("ПРИБОР СЛОМАН: чужой пакет в сцене: {other:?}"),
                    }
                }
                Some(_) => examined += 1,
                None => panic!("ПРИБОР СЛОМАН: канал событий закрылся до исхода"),
            }
        }
    })
    .await;

    assert!(
        outcome.is_ok(),
        "за {CONVERGENCE_DEADLINE:?} наверх дошло {noisy} из {noisy_frames} пакетов \
         шумного и {quiet} из {QUIET_FRAMES} тихого (разобрано {examined} событий). \
         Общий канал на {SERVER_EVENTS_CAPACITY} слотов дропал всё, что в него \
         не влезло"
    );
    assert_eq!(noisy, noisy_frames, "шумный доставлен целиком");
    assert_eq!(quiet, QUIET_FRAMES, "доля тихого не зависит от шумного");

    noisy_task.abort();
    quiet_task.abort();
    drop(server);
}
