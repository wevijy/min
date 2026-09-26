#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `SPOOL-FLOOD-GUARD-COUNTS-ROWS-NOT-BYTES` — прибор к `UNCONFIRMED` записи
//! и красно-зелёная пара к её лечению.
//!
//! Запись подана с ярлыком: «что тело в 1 МиБ доезжает до
//! `spool_locked_inbound`, а не отсекается раньше по Resource-пути». И там же
//! назван различитель: рука, гоняющая `ingest_link_lxmf` с крупным вложением
//! на locked-Store, замер `spool_count` и объёма.
//!
//! Оба исхода прочитаны ДО прогона:
//! · тело доезжает ⇒ страж считает строки, а на диск ложатся мегабайты —
//!   посылка записи верна, и потолок стража надо мерить в байтах;
//! · тело отсекается раньше ⇒ посылка ОПРОВЕРГНУТА, и надо назвать, ЧТО
//!   именно её опровергло, а не чинить несуществующее.
//!
//! Прогон дал ТРЕТИЙ, промежуточный ответ, и обе половины важны:
//! **число записи неверно, механизм записи верен.** 1 МиБ до спула не
//! доезжает — `min_lxmf` режет любое bin/str-поле на `MAX_BIN_OR_STR_BYTES`
//! = 512 КиБ, — но 512 КиБ доезжает ЦЕЛИКОМ, и потолок стража был 250 МиБ, а
//! не «~единицы МБ» из его собственного комментария.

use min_identity::{Destination, PrivateIdentity};
use min_node::handlers::ingest_link_lxmf;
use min_node::Clock;
use min_path::PathTable;

/// Не `MAX_EFFICIENT_SIZE` (1 МиБ), как говорит запись, а ИЗМЕРЕННЫЙ потолок
/// вложения, доезжающего до спула: `min_lxmf` `MAX_BIN_OR_STR_BYTES`
/// (`min-lxmf/src/consts.rs:403`, применяется в `decode.rs:155`).
///
/// Литерал намеренный — константа `pub(crate)`, а трипвайр обязан краснеть от
/// смены значения, а не следовать за ним. Порог снят рукой
/// `where_the_attachment_ceiling_actually_is` ниже.
const ATTACHMENT: usize = 524_288;
/// Копии приватных констант `handlers.rs`. Тоже литералы, по той же причине.
const MAX_SPOOL_ROWS_MIRROR: i64 = 500;
const MAX_SPOOL_BYTES_MIRROR: usize = 32 * 1024 * 1024;

struct Scene {
    me: PrivateIdentity,
    my_dest: [u8; min_identity::ADDRESS_LEN],
    sender: PrivateIdentity,
    table: PathTable,
    store: min_store::Store,
}

fn scene() -> Scene {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let sender = PrivateIdentity::generate();
    let sender_lxmf = Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();

    let mut table = PathTable::new();
    table.record(
        &min_packet::AnnouncePacket::build(&sender, &sender_lxmf, [0x42; 10], b""),
        sender.public(),
    );
    assert!(
        table
            .get(&sender_lxmf.hash)
            .is_some_and(|e| e.public_identity.is_pq_bound()),
        "заготовка: отправитель обязан быть привязанным, иначе сработает \
         удержание, а не спул"
    );

    let mut store = min_store::Store::open_in_memory().expect("store");
    store.lock();
    assert!(store.is_locked(), "заготовка: DEK свёрнут — путь спула жив");
    assert_eq!(
        store.spool_count().expect("spool_count"),
        0,
        "справка об исполнении: до прогона спул пуст"
    );
    Scene {
        me,
        my_dest: my_lxmf.hash,
        sender,
        table,
        store,
    }
}

impl Scene {
    /// Подать `n` сообщений с вложением в `attach` байт. Возвращает, сколько
    /// разобралось (справка об исполнении — не сколько легло в спул).
    fn flood(&self, n: usize, attach: usize) -> usize {
        let mut parsed = 0usize;
        for i in 0..n {
            let files = if attach == 0 {
                Vec::new()
            } else {
                vec![(format!("big{i}.bin"), vec![i as u8; attach])]
            };
            let wire = min_lxmf::build_with_attachments(
                &self.sender,
                self.my_dest,
                1700.0 + i as f64,
                b"vlozhenie",
                None,
                None,
                None,
                &files,
            );
            let out = ingest_link_lxmf(
                Clock::real(),
                &wire,
                &self.table,
                Some(&self.store),
                &self.me,
                true,
                None,
            );
            assert!(out.is_some(), "сообщение {i} обязано разобраться");
            parsed += 1;
        }
        parsed
    }

    fn spool_bytes(&self) -> usize {
        self.store
            .spool_list()
            .expect("spool_list")
            .iter()
            .map(|(_, sealed)| sealed.len())
            .sum()
    }
}

/// Факт, которого в записи не было точным: вложение доезжает до спула ЦЕЛИКОМ,
/// и одна строка спула весит полмегабайта.
///
/// Это и есть снятие ярлыка `UNCONFIRMED` — с поправкой на размер.
#[test]
fn an_attachment_reaches_the_spool_whole() {
    let s = scene();
    const MESSAGES: usize = 12;
    assert_eq!(
        s.flood(MESSAGES, ATTACHMENT),
        MESSAGES,
        "справка об исполнении: подан весь поток"
    );

    let rows = s.store.spool_count().expect("spool_count");
    let bytes = s.spool_bytes();
    assert_eq!(
        rows, MESSAGES as i64,
        "справка об исполнении: в спул легли ровно поданные сообщения"
    );
    let per_row = bytes / rows as usize;
    println!("MEASURE вложение={ATTACHMENT} B × {MESSAGES} ⇒ строк={rows} байт={bytes}");
    println!(
        "MEASURE байт на строку = {per_row}; при потолке в {MAX_SPOOL_ROWS_MIRROR} строк \
         и БЕЗ байтовой оси это было бы {} МиБ",
        per_row * MAX_SPOOL_ROWS_MIRROR as usize / (1024 * 1024)
    );
    assert!(
        per_row > ATTACHMENT,
        "вложение обязано доехать до спула целиком, а не быть срезанным — \
         {per_row} байт на строку"
    );
}

/// Зелёная рука: поток крупных вложений упирается в БАЙТЫ, а не в строки.
///
/// ДО правки страж считал только строки: его собственный вывод на этой сцене
/// был «12 из 500», то есть 80 сообщений легли бы все восемьдесят — 41 МиБ.
#[test]
fn a_flood_of_attachments_is_bounded_in_bytes() {
    let s = scene();
    const MESSAGES: usize = 80;
    assert_eq!(
        s.flood(MESSAGES, ATTACHMENT),
        MESSAGES,
        "справка об исполнении: подан весь поток — отказ произошёл в страже, \
         а не в разборе"
    );

    let rows = s.store.spool_count().expect("spool_count");
    let bytes = s.spool_bytes();
    println!(
        "MEASURE поток {MESSAGES}×{ATTACHMENT} B ⇒ строк={rows} байт={bytes} \
         ({} МиБ) при бюджете {} МиБ",
        bytes / (1024 * 1024),
        MAX_SPOOL_BYTES_MIRROR / (1024 * 1024)
    );
    assert!(
        rows < MESSAGES as i64,
        "страж обязан был отказать: легло {rows} из {MESSAGES}"
    );
    assert!(
        rows < MAX_SPOOL_ROWS_MIRROR,
        "отказ пришёл раньше потолка строк — значит от байтовой оси, \
         а не от старой"
    );
    assert!(
        bytes <= MAX_SPOOL_BYTES_MIRROR + rows as usize * 512,
        "бюджет обязан держаться: {bytes} байт"
    );
}

/// Контроль, без которого зелёная рука выше читалась бы как «страж стал
/// отказывать всем»: мелкие сообщения получают ПРЕЖНИЙ бюджет строк целиком.
#[test]
fn small_messages_still_get_the_whole_row_budget() {
    let s = scene();
    let n = MAX_SPOOL_ROWS_MIRROR as usize;
    assert_eq!(s.flood(n, 0), n, "справка об исполнении: подан весь поток");
    let rows = s.store.spool_count().expect("spool_count");
    let bytes = s.spool_bytes();
    println!(
        "MEASURE голых DM подано={n} легло={rows} байт={bytes} \
         ({} на строку)",
        bytes / rows.max(1) as usize
    );
    assert_eq!(
        rows, MAX_SPOOL_ROWS_MIRROR,
        "поведение мелких сообщений правка менять не должна"
    );

    // И 501-е по-прежнему отвергается — старая ось на месте.
    assert_eq!(s.flood(1, 0), 1);
    assert_eq!(
        s.store.spool_count().expect("spool_count"),
        MAX_SPOOL_ROWS_MIRROR,
        "потолок строк никуда не делся"
    );
}

/// Где потолок вложения на самом деле — и почему число записи («1 МиБ») было
/// неверным.
///
/// Побочная находка, из-за которой рука и осталась в дереве: на 524_289 байтах
/// сообщение разбирается УСПЕШНО, а вложение исчезает молча — ни ошибки, ни
/// признака у получателя. Это не предмет данной строки и живёт не в
/// `min-node`, но число отсюда, и без него потолок стража считался бы вдвое
/// большим, чем он есть.
#[test]
fn where_the_attachment_ceiling_actually_is() {
    let me = PrivateIdentity::generate();
    let dst = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let mut probed = 0usize;
    for (n, expect_files) in [(524_288usize, 1usize), (524_289, 0), (1024 * 1024 - 1, 0)] {
        let wire = min_lxmf::build_with_attachments(
            &me,
            dst.hash,
            1700.0,
            b"c",
            None,
            None,
            None,
            &[("f.bin".to_string(), vec![7u8; n])],
        );
        let m = min_lxmf::parse(&wire).expect("сообщение разбирается в любом случае");
        println!(
            "MEASURE attach={n} wire={} files={} first_len={:?}",
            wire.len(),
            m.files.len(),
            m.files.first().map(|f| f.1.len())
        );
        assert_eq!(
            m.files.len(),
            expect_files,
            "порог MAX_BIN_OR_STR_BYTES сдвинулся — пересчитать потолок спула"
        );
        probed += 1;
    }
    assert_eq!(probed, 3, "справка об исполнении: сняты все три точки");
}
