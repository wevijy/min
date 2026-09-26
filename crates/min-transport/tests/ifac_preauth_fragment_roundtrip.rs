// SPDX-License-Identifier: Apache-2.0
//! ПРИЁМКА лечения `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`: preauth-фрагмент
//! переживает свой собственный IFAC-сегмент.
//!
//! **Чем этот файл был.** Замером дефекта: `wrap_outbound` ставит бит
//! IFAC-обёртки безусловно (`raw[0] | 0x80`, `ifac.rs:154`), а `unwrap_inbound`
//! снимает его так же безусловно (`unmasked[0] & 0x7F`, `:213`). Для кадра, у
//! которого бит стоял ИЗНАЧАЛЬНО, это не круговая операция: маркер `0xFF`
//! восстанавливался как `0x7F`, подпись считалась уже по другим байтам, токен
//! не сходился, и кадр гиб внутри своего же сегмента. Замер: **0 фрагментов
//! из 3** с сегментом против 3 из 3 без него.
//!
//! **Что изменилось.** Ветка C: маркер переехал на `0x0A` (бита 7 нет), а
//! различитель pre-auth стал двойным — маркер И структурные нули заголовка
//! (`preauth_frag::header_high_bytes_are_free`). IFAC не тронут ни одной
//! строкой, поэтому гейт чужого сегмента и golden-векторы остались зелёными.
//! Замер после лечения: **3 из 3** с сегментом.
//!
//! Рука осталась сквозной — настоящие `serve` и `connect_persistent`,
//! настоящий сокет, боевой `PreauthFragmenter` и боевой marker-байт
//! (`min_node::pq_link::frame_fragment`). Две руки, обе читаются, различаются
//! РОВНО одним: есть ли у обеих сторон IFAC-сегмент. В каждой руке —
//! положительный контроль тем же сокетом, иначе «доехало» неотличимо от
//! «сокет работал».

// Печать — назначение файла (замерный стенд), а не отладочный след.
#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_transport::preauth_frag::PreauthFragmenter;
use min_transport::tcp_client::{connect_persistent, PREAUTH_FRAG_MARKER};
use min_transport::{serve, IfacContext, IncomingPacket, ServerEvent};

/// Столько фрагментов даёт `PAYLOAD` при `MTU`.
const FRAGMENTS: usize = 3;
const MTU: usize = 400;
const PAYLOAD: usize = 900;

fn seg(name: &str) -> IfacContext {
    IfacContext::new(Some(name), Some("pw"), 16)
}

/// Боевые байты фрагмента: тот же `PreauthFragmenter`, что зовёт
/// `min_node::pq_link::frame_fragment`, плюс marker-байт впереди.
fn framed_fragments() -> Vec<Vec<u8>> {
    PreauthFragmenter::new(MTU)
        .fragment([9u8; 16], &vec![0xA7u8; PAYLOAD])
        .iter()
        .map(|f: &Vec<u8>| {
            let mut out = vec![PREAUTH_FRAG_MARKER];
            out.extend_from_slice(f);
            out
        })
        .collect()
}

struct Arm {
    sent: usize,
    fragments: usize,
    control: usize,
    other: usize,
}

/// Послать `FRAGMENTS` фрагментов и один announce-контроль через настоящий
/// TCP; вернуть, что увидел приёмник.
///
/// Контроль идёт ПОСЛЕДНИМ и по тому же сокету: поток TCP упорядочен, а
/// сервер разбирает кадры по одному, поэтому его приход означает, что все
/// фрагменты выше уже дообработаны. Без него ноль фрагментов был бы
/// неотличим от «сокет не доехал».
async fn arm(server_ifac: Option<IfacContext>, client_ifac: Option<IfacContext>) -> Arm {
    let mut server = serve("127.0.0.1:0", server_ifac).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let client = connect_persistent(&addr, client_ifac)
        .await
        .expect("client connect");
    let tx = client.sender();

    let frags = framed_fragments();
    for f in &frags {
        assert_eq!(
            f[0], PREAUTH_FRAG_MARKER,
            "боевой фрагмент обязан выходить с marker-байтом"
        );
        tx.send(f.clone()).await.expect("send fragment");
    }

    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let control = AnnouncePacket::build(&id, &dest, [3u8; 10], b"ctl").to_bytes();
    tx.send(control).await.expect("send control");

    let mut out = Arm {
        sent: frags.len(),
        fragments: 0,
        control: 0,
        other: 0,
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, server.events.recv()).await {
            Ok(Some(ServerEvent::Packet { packet, .. })) => match *packet {
                IncomingPacket::PreauthFragment(_) => out.fragments += 1,
                IncomingPacket::Announce(_) => {
                    out.control += 1;
                    break;
                }
                _ => out.other += 1,
            },
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    out
}

fn dump(label: &str, a: &Arm) {
    println!("--- {label} ---");
    println!("отправлено preauth-фрагментов   : {}", a.sent);
    println!("приёмник увидел PreauthFragment : {}", a.fragments);
    println!("положительный контроль Announce : {}", a.control);
    println!("прочее                          : {}", a.other);
}

#[tokio::test]
async fn a_preauth_fragment_survives_its_own_ifac_segment() {
    println!("== preauth-фрагмент через настоящий TCP ==");

    let plain = arm(None, None).await;
    dump("обе стороны БЕЗ сегмента (контроль прибора)", &plain);
    assert_eq!(
        plain.control, 1,
        "ПРИБОР СЛОМАН: контрольный announce не доехал даже без IFAC"
    );
    assert_eq!(
        plain.fragments, FRAGMENTS,
        "ПРИБОР СЛОМАН: без IFAC фрагменты обязаны доезжать все — \
         числа второй руки после этого читать нельзя"
    );

    let segmented = arm(Some(seg("alpha")), Some(seg("alpha"))).await;
    dump("обе стороны С ОДНИМ сегментом", &segmented);
    assert_eq!(
        segmented.control, 1,
        "ПРИБОР СЛОМАН: контрольный announce не доехал внутри сегмента, \
         значит ноль фрагментов ниже — про сокет, а не про обёртку"
    );
    assert_eq!(
        segmented.fragments, FRAGMENTS,
        "РЕГРЕСС `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`: внутри своего сегмента \
         доехало {} фрагментов из {} — свой же сегмент снова роняет собственное \
         PQ-рукопожатие",
        segmented.fragments, FRAGMENTS
    );
    assert_eq!(
        segmented.other, 0,
        "фрагмент доехал чем-то другим — маркер распознан не тем армом"
    );
}
