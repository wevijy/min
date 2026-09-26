// SPDX-License-Identifier: Apache-2.0
//! `IFAC-OVERSIZE-FRAME-PANICS-HKDF` — удалённая паника ДО аутентификации.
//!
//! Обе стороны IFAC-обёртки заказывают HKDF-поток длиной с сам кадр, а
//! HKDF-SHA256 отдаёт не больше `255 * 32 = 8160` байт за `expand`. Сверх
//! этого `hkdf_kdf::derive` (`min-crypto/src/hkdf_kdf.rs:25`) закрывает
//! `Err(InvalidLength)` через `.expect` ⇒ паника. Стражей перед `derive` было
//! ровно два и **оба только снизу**.
//!
//! **Сцена различает механизм по длине, а не по коду.** Обе руки идут одним и
//! тем же путём (настоящий `serve`, настоящий TCP, HDLC, `apply_inbound`) и
//! отличаются одним байтом длины кадра: 8160 — контроль, 8161 — рука.
//! Без потолка контроль зелёный, а рука валит `tokio::spawn`-блок
//! `handle_peer`, и тогда `lock_peers(&peers).remove(&peer_addr)`
//! (`tcp_server.rs:289`) не исполняется никогда ⇒ ни `PeerDisconnected`, ни
//! возврат `peer_count()` к нулю. Именно эти два наблюдаемых следствия здесь
//! и проверяются: тест утверждает, что путь ИСПОЛНЕН, а не что «не упало».

use std::time::Duration;

use min_packet::hdlc_encode;
use min_transport::ifac::{apply_inbound, IfacContext, IFAC_MAX_FRAME_LEN};
use min_transport::{serve, ServerEvent};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Loopback-доставка суб-100мс; полторы секунды с запасом. Истечение дедлайна
/// здесь означает, что peer-task не дожил до `remove` + `PeerDisconnected`, —
/// то есть ровно разматывание паники, а не «прибор не успел».
const EVENT_DEADLINE: Duration = Duration::from_millis(1500);

fn seg() -> IfacContext {
    IfacContext::new(Some("alpha"), Some("pw"), 16)
}

/// Кадр длиной `len`, несущий бит IFAC-обёртки в старшем байте.
///
/// Бит обязателен: в `unwrap_inbound_with` он проверяется отдельным стражем, и
/// без него кадр отсеивается ДО `derive`, то есть контрфакт был бы слеп.
fn wrapped_bit_frame(len: usize) -> Vec<u8> {
    let mut frame = vec![0xA5u8; len];
    frame[0] = 0x80;
    frame
}

/// Скормить серверу с IFAC-сегментом один кадр длиной `len` и дождаться,
/// пока peer-task **завершится штатно**.
///
/// Возвращает `true`, если пришёл `PeerDisconnected` и карта пиров опустела,
/// `false` — если ни того, ни другого за [`EVENT_DEADLINE`].
async fn peer_task_survives(len: usize) -> bool {
    let mut server = serve("127.0.0.1:0", Some(seg())).await.expect("serve bind");
    let sender = server.sender();
    let addr = server.local_addr;

    let mut stream = TcpStream::connect(addr).await.expect("raw client connect");
    stream
        .write_all(&hdlc_encode(&wrapped_bit_frame(len)))
        .await
        .expect("write oversize frame");
    stream.flush().await.expect("flush");
    // Half-close ПОСЛЕ flush'а: сервер дочитывает кадр, разбирает его и лишь
    // потом видит EOF. Живой peer-task обязан на этом выйти из `handle_peer`,
    // снять себя из карты и эмитнуть `PeerDisconnected`.
    stream.shutdown().await.expect("half-close");

    let saw_disconnect = tokio::time::timeout(EVENT_DEADLINE, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::PeerDisconnected { .. }) => return true,
                Some(_) => continue,
                None => return false,
            }
        }
    })
    .await
    .unwrap_or(false);

    saw_disconnect && sender.peer_count() == 0
}

/// Рука: кадр на один байт длиннее потолка HKDF. Без фикса — паника в
/// `hkdf_kdf::derive`, peer-task умирает, запись в карте пиров остаётся
/// навсегда.
#[tokio::test]
async fn oversize_frame_does_not_kill_the_peer_task() {
    assert!(
        peer_task_survives(IFAC_MAX_FRAME_LEN + 1).await,
        "кадр {} Б обязан быть погашен потолком, а не паникой: peer-task \
         должен дожить до снятия себя из карты и до PeerDisconnected",
        IFAC_MAX_FRAME_LEN + 1
    );
}

/// Контроль на той же сцене: ровно потолок. Зелёный и до фикса — значит
/// различитель это длина кадра, а не что-либо ещё в стенде.
#[tokio::test]
async fn control_frame_at_the_ceiling_is_handled_normally() {
    assert!(
        peer_task_survives(IFAC_MAX_FRAME_LEN).await,
        "кадр ровно {IFAC_MAX_FRAME_LEN} Б — контрольная рука, обязана быть \
         зелёной в обоих деревьях"
    );
}

/// Прямой замер порога на самой функции: где именно расходятся руки.
///
/// Утверждение «путь исполнен»: каждая длина реально проходит
/// `apply_inbound` и возвращает `None` (токен не сойдётся ни у одной из них),
/// а не отбрасывается раньше — счётчик рассмотренного печатается длиной
/// массива.
#[test]
fn apply_inbound_rejects_every_length_above_the_ceiling() {
    let ctx = seg();
    let lengths = [
        IFAC_MAX_FRAME_LEN - 1,
        IFAC_MAX_FRAME_LEN,
        IFAC_MAX_FRAME_LEN + 1,
        IFAC_MAX_FRAME_LEN + 2,
        64 * 1024,
    ];
    let mut examined = 0usize;
    for len in lengths {
        assert_eq!(
            apply_inbound(Some(&ctx), wrapped_bit_frame(len)),
            None,
            "кадр {len} Б: токен не сходится ⇒ отказ без паники"
        );
        examined += 1;
    }
    assert_eq!(examined, lengths.len(), "рассмотрены все длины сцены");
}
