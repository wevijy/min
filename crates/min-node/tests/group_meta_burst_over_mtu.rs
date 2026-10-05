// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` — красная рука: **самый большой
//! meta-пакет проекта меряется и сверяется с потолком одного кадра.**
//!
//! Соседний замер (`wire_group_meta_budget`) пинит одиночные Welcome и Commit.
//! Он не меряет то, чем групповая мета уходит на самом деле с
//! `GROUP-BURST-SORTS-RECIPIENTS`: **залп** — один пакет, несущий Welcome И
//! Commit сразу (`build_mls_add_burst`: арм `kp_resp` и повтор в
//! `group_pending`). Именно он дал `len=4040 max=499` в логе ночной сессии,
//! и до этого файла ни один тест его размер не снимал.
//!
//! Рука отвечает на один вопрос числом: **влезает ли мета в один кадр.**
//! Ответ «нет» — не «нет проверки в коде», а измеренная величина против
//! [`mtu::ORIGINATOR_WIRE_MAX`].
//!
//! Контроль, без которого числа читать нельзя: тот же путь на ПУСТЫХ
//! артефактах обязан влезать. Иначе «не влезает» означало бы «накладные пути
//! таковы всегда», и предмет строки (размер артефактов MLS) был бы ни при чём.

#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_packet::{mtu, DataPacket, CONTEXT_NONE};

/// The single-packet envelope a send goes under (TASK-170 §8), under a
/// fixture pair: what is measured is its length, not its key.
fn seal_under_pair(recipient: &PublicIdentity, plaintext: &[u8]) -> Vec<u8> {
    min_crypto::pair_envelope::seal(recipient, &[0x5E; 32], plaintext)
}

/// Длины MLS-артефактов — вход замера, а не его утверждение. Взяты из
/// `wire_group_meta_budget` (замер 2026-08-06), где они и пинятся.
const WELCOME_ARTIFACT_2: usize = 847;
const WELCOME_ARTIFACT_6: usize = 1803;
const COMMIT_ARTIFACT_2: usize = 743;
const COMMIT_ARTIFACT_6: usize = 1143;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Полный wire залпа (`Welcome` + `Commit` + адрес новичка в одном LXMF),
/// каким он уходит из `send_opportunistic`: подписанный LXMF под
/// identity-конвертом внутри `DataPacket`.
fn burst_wire_len(welcome_len: usize, commit_len: usize) -> usize {
    let owner = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let newcomer = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let target = lxmf_dest(&newcomer.public());
    let welcome = vec![0x11u8; welcome_len];
    let commit = vec![0x33u8; commit_len];

    let lxmf = min_lxmf::build_mls_add_burst(
        &owner,
        dest,
        1_700_000_000.0,
        &target,
        &welcome,
        &[0x55u8; 16],
        &commit,
        &[dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let envelope = seal_under_pair(&recipient.public(), &lxmf);
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// Приговор строки, снятый прибором: залп не влезает в один кадр НИКОГДА,
/// начиная с двухчленной группы.
#[test]
fn add_burst_never_fits_one_packet() {
    let budget = mtu::ORIGINATOR_WIRE_MAX;
    let b2 = burst_wire_len(WELCOME_ARTIFACT_2, COMMIT_ARTIFACT_2);
    let b6 = burst_wire_len(WELCOME_ARTIFACT_6, COMMIT_ARTIFACT_6);
    // Контроль: тот же сборщик на пустых артефактах. Если и он не влезает,
    // предмет замера — накладные пути, а не размер меты.
    let empty = burst_wire_len(0, 0);
    println!("burst wire: empty={empty} @2={b2} @6={b6}; budget={budget}");

    assert!(
        empty <= budget,
        "контрольная рука: пустой залп {empty} Б обязан влезать в {budget} — \
         иначе замер мерит накладные пути, а не размер меты",
    );
    // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: 123 B less than with the owner
    // anchor this measurement used to carry (2031 / 3387). TASK-170 step 6д:
    // sealed under a pair, as the send path is, +8 B of pair hint. TASK-234:
    // +74 B for the named forwarders (3 × 24 B in one bin).
    assert_eq!((b2, b6), (1990, 3346), "залп на проводе: 2 / 6 членов");
    assert!(
        b2 > budget * 4,
        "минимальный залп {b2} Б обязан быть кратно за бюджетом {budget}",
    );
    assert!(b6 > budget * 6, "залп на 6 членов {b6} Б против {budget}");
}

/// Во что обойдётся нарезка залпа Resource'ом — число частей, а не мнение.
#[test]
fn add_burst_takes_a_handful_of_resource_parts() {
    let sdu = min_resource::consts::SDU;
    let b2 = burst_wire_len(WELCOME_ARTIFACT_2, COMMIT_ARTIFACT_2);
    let b6 = burst_wire_len(WELCOME_ARTIFACT_6, COMMIT_ARTIFACT_6);
    assert_eq!(
        // TASK-234: the forwarders' 74 B tip the 6-member burst over a part.
        (b2.div_ceil(sdu), b6.div_ceil(sdu)),
        (5, 9),
        "частей Resource'а на залп: 2 / 6 членов при SDU {sdu}",
    );
}
