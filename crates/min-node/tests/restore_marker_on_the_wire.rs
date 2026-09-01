#![allow(clippy::print_stdout)]
//! `RESTORE-MARKER-BROADCASTS-MLS-EPOCH-IN-CLEAR` — прибор к `UNCONFIRMED`.
//!
//! Запись подана с ярлыком «провод не снимался» и сама назвала различитель:
//! тест на `LinkRequest::to_bytes` — искать 24 байта маркера в кадре и
//! утверждать их читаемость без ключа.
//!
//! Оба исхода прочитаны ДО прогона:
//! · байты находятся в кадре и читаются как число ⇒ утечка есть, и её надо
//!   мерить не «в коде нет шифрования», а найденным смещением;
//! · байты в кадре не находятся (перешифрованы, переставлены, чем-то
//!   прикрыты) ⇒ посылка ОПРОВЕРГНУТА.
//!
//! Рука ничего не чинит: лечение меняет ФОРМАТ провода
//! (`min-packet/src/link.rs`), а это не зона руки C. Здесь снимается ярлык и
//! фиксируется число, на которое лечение потом сошлётся.

use min_identity::PrivateIdentity;
use min_node::link_initiator::build_restore_link_request;
use min_ratchet::{Identity, Session, StateFingerprint};

/// Найти подпоследовательность. Прибор пассивного наблюдателя: он НЕ знает
/// раскладки кадра и ищет байты как есть.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn marker_bytes(fp: &StateFingerprint) -> Vec<u8> {
    let mut v = fp.epoch.to_be_bytes().to_vec();
    v.extend_from_slice(&fp.fingerprint);
    v
}

/// Настоящий MLS-state, а не выдуманный отпечаток: реконнект читает ровно
/// такой снимок (`node.rs:8686` — `Session::from_snapshot(&row.blob)
/// .state_fingerprint()`).
fn real_fingerprint_twice() -> (StateFingerprint, StateFingerprint, Vec<u8>) {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_id = Identity::from_min_identity(&alice).expect("alice mls");
    let bob_id = Identity::from_min_identity(&bob).expect("bob mls");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut session = Session::create_group(alice_id).expect("create_group");
    session.add_member(&bob_kp).expect("add_member");
    let blob = session.snapshot().expect("snapshot");
    // Два реконнекта подряд читают ОДИН И ТОТ ЖЕ снимок из store.
    let a = Session::from_snapshot(&blob)
        .expect("restore 1")
        .state_fingerprint();
    let b = Session::from_snapshot(&blob)
        .expect("restore 2")
        .state_fingerprint();
    (a, b, blob)
}

/// 24 байта маркера лежат в кадре открытым текстом, и epoch читается числом.
#[test]
fn the_marker_is_readable_in_the_frame_without_any_key() {
    let (fp, _, _) = real_fingerprint_twice();
    let peer = PrivateIdentity::generate();
    let built = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp,
    );
    let wire = built.lr.to_bytes();

    let needle = marker_bytes(&fp);
    let at = find(&wire, &needle).expect(
        "ПОСЫЛКА ОПРОВЕРГНУТА: 24 байта маркера в кадре не найдены — \
         значит что-то их прикрывает",
    );
    let epoch_read = u64::from_be_bytes(wire[at..at + 8].try_into().unwrap());
    println!(
        "MEASURE LR={} B; маркер найден на смещении {at}; epoch прочитан \
         без ключа = {epoch_read} (истинный {})",
        wire.len(),
        fp.epoch
    );
    println!(
        "MEASURE 24 байта маркера = {}",
        hex::encode(&wire[at..at + 24])
    );
    assert_eq!(
        epoch_read, fp.epoch,
        "epoch читается из кадра как обычное число"
    );
    assert_eq!(
        &wire[at + 8..at + 24],
        &fp.fingerprint,
        "отпечаток лежит в кадре как есть"
    );
}

/// Коррелятор: та же пара, два реконнекта — 24 байта совпадают, тогда как
/// остальной кадр весь разный.
///
/// Это и есть «маркер отменяет ровно ту анонимность, которую даёт
/// эфемерность»: без маркера два LR неслинкуемы, с маркером слинкуемы
/// по 24 байтам.
#[test]
fn two_reconnects_of_the_same_pair_carry_the_same_twentyfour_bytes() {
    let (fp_a, fp_b, _blob) = real_fingerprint_twice();
    assert_eq!(
        fp_a, fp_b,
        "справка об исполнении: реконнект действительно читает то же значение"
    );

    let peer = PrivateIdentity::generate();
    let w1 = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp_a,
    )
    .lr
    .to_bytes();
    let w2 = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp_b,
    )
    .lr
    .to_bytes();

    let needle = marker_bytes(&fp_a);
    let at1 = find(&w1, &needle).expect("маркер в первом кадре");
    let at2 = find(&w2, &needle).expect("маркер во втором кадре");

    // Контроль эфемерности: всё остальное обязано различаться, иначе рука
    // мерила бы «два одинаковых кадра», а не «одинаковый маркер».
    let differing = w1.iter().zip(w2.iter()).filter(|(a, b)| a != b).count();
    println!(
        "MEASURE кадр={} B; маркер на {at1}/{at2}; различающихся байт вне \
         маркера = {differing} из {}",
        w1.len(),
        w1.len() - 24
    );
    assert_eq!(at1, at2, "маркер стоит на одном и том же смещении");
    assert_eq!(
        &w1[at1..at1 + 24],
        &w2[at2..at2 + 24],
        "коррелятор: 24 байта повторяются между реконнектами"
    );
    assert!(
        differing > 32,
        "справка об исполнении: эфемерные ключи действительно сменились — \
         различается {differing} байт"
    );
}

/// Контроль, без которого предыдущая рука не значила бы ничего: обычный LR
/// той же пары такого повторяющегося куска НЕ несёт.
#[test]
fn a_vanilla_link_request_carries_no_such_repeating_run() {
    use min_node::link_initiator::build_direct_link_request;
    let peer = PrivateIdentity::generate();
    let w1 = build_direct_link_request([0x11; min_identity::ADDRESS_LEN], peer.public().to_bytes())
        .lr
        .to_bytes();
    let w2 = build_direct_link_request([0x11; min_identity::ADDRESS_LEN], peer.public().to_bytes())
        .lr
        .to_bytes();

    // Самый длинный общий кусок в 24 байта, который повторился бы у двух
    // vanilla-LR. Заголовок и адрес назначения общие по построению — их и
    // ищем как положительный контроль работоспособности прибора.
    let mut longest_shared = 0usize;
    let mut run = 0usize;
    for (a, b) in w1.iter().zip(w2.iter()) {
        if a == b {
            run += 1;
            longest_shared = longest_shared.max(run);
        } else {
            run = 0;
        }
    }
    println!(
        "MEASURE vanilla LR={} B; самый длинный совпадающий прогон = \
         {longest_shared} байт (заголовок+dest_hash)",
        w1.len()
    );
    assert!(
        longest_shared >= 17,
        "положительный контроль: заголовок и адрес обязаны совпасть — прибор жив"
    );
    assert!(
        longest_shared < 40,
        "у vanilla-LR за общим заголовком идут эфемерные ключи, а не \
         стабильный коррелятор — {longest_shared} байт"
    );
}
