// SPDX-License-Identifier: Apache-2.0
//! `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST` — снятие `UNCONFIRMED` строки.
//!
//! Строка утверждала последствие («другой `msg_hash`»), но помечала его
//! `UNCONFIRMED`: «расхождение хэшей замером не снималось». Различитель она же
//! и назвала — собрать wire дважды, с двумя файлами и с одним первым, при
//! ОДНОМ `wire_ts`, и сравнить `truncated_hash`. Здесь он и стоит.
//!
//! Что это доказывает: долговременная очередь хранит ровно один файл
//! (`outbox.file_name`/`file_bytes` — одна пара колонок), поэтому пересборка
//! сообщения с ≥2 вложениями даёт ДРУГОЙ wire и другой `msg_hash`, а
//! `outbox_by_msg_hash` перестаёт находить строку по ACK первой попытки.
//! Доккомментарий пересборки обещает обратное («байт-идентична первой»).
//!
//! Рука остаётся зелёной и после лечения: лечение — честный отказ на входе
//! (либо колонка под весь список), а не изменение того, как список ложится в
//! wire. Здесь проверяется именно свойство wire.

use min_identity::{Destination, PrivateIdentity};
use min_lxmf::build_with_attachments;

/// Один и тот же момент для всех сборок: `wire_ts` — единственное, что
/// делает пересборку байт-идентичной, и он обязан быть закреплён, иначе
/// рука мерила бы часы, а не список вложений.
const WIRE_TS: f64 = 1_700_000_000.5;

fn build(me: &PrivateIdentity, dest: [u8; 24], files: &[(String, Vec<u8>)]) -> Vec<u8> {
    build_with_attachments(me, dest, WIRE_TS, b"body", None, None, None, files)
}

#[test]
fn dropping_files_beyond_the_first_changes_the_message_hash() {
    let me = PrivateIdentity::generate();
    let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let first = ("a.txt".to_string(), b"AAAA".to_vec());
    let second = ("b.txt".to_string(), b"BBBB".to_vec());
    let both = vec![first.clone(), second];

    let wire_both = build(&me, dest, &both);
    let wire_only_first = build(&me, dest, std::slice::from_ref(&first));

    // Справка об исполнении: обе сборки прошли путь вложений — второй файл
    // реально попал в wire, а не был отброшен самим билдером.
    assert!(
        wire_both.len() > wire_only_first.len(),
        "сцена: два файла обязаны дать более длинный wire ({} против {})",
        wire_both.len(),
        wire_only_first.len()
    );

    // Контроль детерминизма: тот же список при том же `wire_ts` даёт
    // побайтно тот же wire. Без него расхождение ниже можно было бы списать
    // на недетерминированную подпись.
    assert_eq!(
        build(&me, dest, &both),
        wire_both,
        "пересборка тем же списком обязана быть байт-идентичной"
    );

    assert_ne!(
        min_identity::truncated_hash(&wire_both),
        min_identity::truncated_hash(&wire_only_first),
        "потеря второго файла обязана менять msg_hash — на нём стоит ACK"
    );
}
