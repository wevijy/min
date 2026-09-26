#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `RESTORE-MARKER-BROADCASTS-MLS-EPOCH-IN-CLEAR` — прибор к `UNCONFIRMED`,
//! ПЕРЕВЁРНУТЫЙ после лечения (волна 4, рука N, RESTORE-MARKER-UNLINKABLE).
//!
//! Рука C подала этот файл с ярлыком «провод не снимался»: тест на
//! `LinkRequest::to_bytes`, ищущий байты маркера в кадре как есть, без
//! знания раскладки (пассивный наблюдатель). Функция `find` и общая форма
//! прибора сохранены НЕТРОНУТЫМИ — меняются только утверждения, которые он
//! проверяет, потому что лечение поменяло формат провода
//! (`min-packet/src/link.rs`: `RestoreMarker` теперь `{epoch, salt,
//! blinded}`, `RESTORE_MARKER_LEN` 24 → 40).
//!
//! **До правки этого файла** (цитата реального падения, ветка ещё не
//! закоммичена; дерево этой правки — рука N, `RESTORE-MARKER-UNLINKABLE`;
//! лог `test_zone.log:1373-1400`):
//! ```text
//! test the_marker_is_readable_in_the_frame_without_any_key ... FAILED
//! test two_reconnects_of_the_same_pair_carry_the_same_twentyfour_bytes ... FAILED
//! thread 'the_marker_is_readable_in_the_frame_without_any_key' panicked at
//!   .../restore_marker_on_the_wire.rs:69:35:
//!   ПОСЫЛКА ОПРОВЕРГНУТА: 24 байта маркера в кадре не найдены — значит
//!   что-то их прикрывает
//! thread 'two_reconnects_of_the_same_pair_carry_the_same_twentyfour_bytes'
//!   panicked at .../restore_marker_on_the_wire.rs:126:34: маркер в первом кадре
//! test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out
//! ```
//! Это не регрессия лечения: старые тесты искали 24-байтный
//! `epoch‖fingerprint` как непрерывную последовательность — после лечения
//! такой последовательности в кадре нет по построению (между `epoch` и
//! `blinded` теперь лежит 16 байт `salt`, а `blinded ≠ fingerprint`).
//!
//! **Независимая пара до/после для самого коррелятора** (другой прибор,
//! та же посылка): `link_restore_marker_unlinkable.rs::
//! restore_marker_wire_bytes_differ_across_reconnects` — до лечения
//! `MARKER_RECONNECTS=8 MARKER_COLLISIONS_WITH_FIRST=7` (7 из 7 повторных
//! реконнектов совпадали с первым байт-в-байт по полю маркера, exit 101),
//! после — 0 из 7.
//!
//! Оба исхода прочитаны ДО перезаписи:
//! · 16 байт `fingerprint` в кадре не находятся ⇒ лечение снимает
//!   коррелятор (зелёно);
//! · находятся ⇒ лечение не сработало, несмотря на зелёный `cargo check`
//!   (посылка ОПРОВЕРГНУТА, конкретно для этого прибора).
//!
//! Рука ничего не чинит в коде: лечение уже применено в `min-packet/src/
//! link.rs` и `min-node/src/link_initiator.rs`. Здесь переворачивается
//! утверждение прибора на новый формат провода.

use min_identity::PrivateIdentity;
use min_node::link_initiator::build_restore_link_request;
use min_packet::link::{RestoreMarker, RESTORE_MARKER_LEN};
use min_ratchet::{Identity, Session, StateFingerprint};

/// Найти подпоследовательность. Прибор пассивного наблюдателя: он НЕ знает
/// раскладки кадра и ищет байты как есть.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Сколько раз игла встречается в кадре. Нужна не для ассертов, а как
/// **справка об исполнении локатора**: 8 байт малого epoch'а — это семь нулей
/// и байт, и такая последовательность попадается в кадре не единожды.
fn occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

/// Уложенные 40 байт маркера ровно так, как их кладёт `RestoreMarker::pack`
/// (`pack` приватна, поэтому раскладка повторена здесь — и это осознанно:
/// тест обязан знать раскладку провода независимо от реализации, иначе он
/// проверял бы реализацию самой собой).
fn packed_marker(m: &RestoreMarker) -> Vec<u8> {
    let mut v = m.epoch.to_be_bytes().to_vec();
    v.extend_from_slice(&m.salt);
    v.extend_from_slice(&m.blinded);
    assert_eq!(v.len(), RESTORE_MARKER_LEN, "раскладка маркера разошлась");
    v
}

/// Найти маркер в кадре **по всем 40 байтам**, а не по одному открытому полю.
///
/// ⚠️ Локатор по 8 байтам epoch'а (первая редакция переворота) различителем
/// НЕ является: `find` отдаёт первое вхождение, а `00 00 00 00 00 00 00 01`
/// встречается в кадре и вне маркера. При промахе локатора оба ассерта
/// перевёрнутых тестов становятся тавтологиями — `epoch_read == fp.epoch`
/// истинен по построению иглы, а «маркеры различаются» истинно всегда,
/// потому что на случайном смещении лежат эфемерные ключи. Здесь игла
/// содержит `salt` (16 случайных байт), то есть попадание доказано
/// содержимым, а не надеждой.
fn locate_marker(wire: &[u8], m: &RestoreMarker) -> usize {
    let needle = packed_marker(m);
    find(wire, &needle).expect(
        "маркер не найден в кадре целиком — либо раскладка провода \
         разошлась с тестом, либо LR его не несёт",
    )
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

/// Пункт 4 схемы лечения: `epoch` остаётся в открытом виде НАМЕРЕННО (это
/// ведущая колонка индекса `mls_state` — принятая утечка «счётчика
/// активности»). Половина посылки, которая и правда была багом —
/// `fingerprint` читался как есть, без ключа, — перевёрнута: сырых 16 байт
/// отпечатка в кадре больше нет, вместо них `blinded =
/// SHA-256(fingerprint‖salt)[:16]`.
///
/// Обе половины утверждаются РАЗДЕЛЬНО намеренно: единый ассерт вида
/// «маркер целиком не находится» стал бы зелёным и от одной только смены
/// длины (24→40), без всякого блиндирования — это не доказывало бы, что
/// отпечаток прикрыт, только что что-то изменилось в размере.
#[test]
fn epoch_stays_in_clear_but_fingerprint_no_longer_does() {
    let (fp, _, _) = real_fingerprint_twice();
    let peer = PrivateIdentity::generate();
    let built = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp,
    );
    let wire = built.lr.to_bytes();

    let marker = built.lr.restore_marker.expect("restore-LR несёт маркер");
    let at = locate_marker(&wire, &marker);
    let epoch_needle = fp.epoch.to_be_bytes();
    let epoch_read = u64::from_be_bytes(wire[at..at + 8].try_into().unwrap());
    println!(
        "MEASURE LR={} B; маркер найден на смещении {at} по всем \
         {RESTORE_MARKER_LEN} байтам; epoch читается без ключа = \
         {epoch_read} (истинный {}). Справка о локаторе: 8 байт epoch'а \
         встречаются в ЭТОМ кадре {} раз — уникальность здесь случайная, \
         не гарантированная (см. epoch_needle_uniqueness_is_not_guaranteed)",
        wire.len(),
        fp.epoch,
        occurrences(&wire, &epoch_needle)
    );
    assert_eq!(
        epoch_read, fp.epoch,
        "epoch читается из кадра как обычное число — так и задумано"
    );

    let fingerprint_at = find(&wire, &fp.fingerprint);
    println!(
        "MEASURE сырой fingerprint в кадре найден: {}",
        fingerprint_at.is_some()
    );
    assert!(
        fingerprint_at.is_none(),
        "ЛЕЧЕНИЕ НЕ ПОДТВЕРЖДЕНО: сырые 16 байт fingerprint всё ещё лежат \
         в кадре как есть на смещении {fingerprint_at:?}"
    );
}

/// Коррелятор снят: та же пара, тот же MLS-снимок, два реконнекта подряд —
/// все `RESTORE_MARKER_LEN` (40) байт маркера теперь РАЗНЫЕ, потому что
/// `salt` свежий на каждый вызов и `blinded` от него зависит.
///
/// Контроль эфемерности (`differing > 32`, как и в неперевёрнутой версии)
/// сохранён: он отвечает за то, что рука мерит именно маркер на фоне
/// сменившихся эфемерных ключей, а не сравнивает два случайно одинаковых
/// кадра.
#[test]
fn two_reconnects_of_the_same_pair_no_longer_share_marker_bytes() {
    let (fp_a, fp_b, _blob) = real_fingerprint_twice();
    assert_eq!(
        fp_a, fp_b,
        "справка об исполнении: реконнект действительно читает то же значение"
    );

    let peer = PrivateIdentity::generate();
    let lr1 = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp_a,
    )
    .lr;
    let lr2 = build_restore_link_request(
        [0x11; min_identity::ADDRESS_LEN],
        peer.public().to_bytes(),
        fp_b,
    )
    .lr;
    let m1 = lr1.restore_marker.expect("первый restore-LR несёт маркер");
    let m2 = lr2.restore_marker.expect("второй restore-LR несёт маркер");
    let w1 = lr1.to_bytes();
    let w2 = lr2.to_bytes();

    // Локатор — по всем 40 байтам маркера, взятым из самой структуры
    // построенного LR. По одному открытому `epoch` искать нельзя: промах
    // локатора уводит чтение на эфемерные ключи, которые различаются
    // ВСЕГДА, и тест позеленел бы на невылеченном коде.
    let at1 = locate_marker(&w1, &m1);
    let at2 = locate_marker(&w2, &m2);

    let marker1 = &w1[at1..at1 + RESTORE_MARKER_LEN];
    let marker2 = &w2[at2..at2 + RESTORE_MARKER_LEN];

    // Считаем расхождение ИМЕННО вне маркера: иначе число включает сам
    // маркер и превышает знаменатель, как это и печаталось до правки
    // («95 из 94»).
    let outside = |i: usize| !(at1..at1 + RESTORE_MARKER_LEN).contains(&i);
    let differing = w1
        .iter()
        .zip(w2.iter())
        .enumerate()
        .filter(|(i, (a, b))| outside(*i) && a != b)
        .count();
    println!(
        "MEASURE кадр={} B; маркер на {at1}/{at2}; различающихся байт вне \
         маркера = {differing} из {}",
        w1.len(),
        w1.len() - RESTORE_MARKER_LEN
    );
    assert_eq!(
        at1, at2,
        "epoch стоит на одном и том же смещении — так и задумано (пункт 4 схемы)"
    );
    assert_ne!(
        marker1, marker2,
        "ЛЕЧЕНИЕ НЕ ПОДТВЕРЖДЕНО: {RESTORE_MARKER_LEN} байт маркера между \
         реконнектами совпали — коррелятор жив"
    );
    assert!(
        differing > 32,
        "справка об исполнении: эфемерные ключи действительно сменились — \
         различается {differing} байт"
    );
}

/// **Прибор к утверждению «локатор по 8 байтам epoch'а ненадёжен».**
///
/// Утверждение о поведении кода, добытое рассуждением, обязано назвать
/// прибор — вот он. Строим N кадров и считаем, у скольких игла `epoch`
/// встречается не единожды. Оба исхода прочитаны заранее:
/// · доля > 0 ⇒ наивный локатор промахивается на живых данных, и переход на
///   поиск по всем 40 байтам обязателен;
/// · доля = 0 ⇒ на epoch = 1 и текущей длине кадра столкновений не
///   случается, то есть опасность пока теоретическая. Локатор по маркеру
///   всё равно остаётся — он не полагается на удачу, — но заявлять
///   «наивный не работает» после такого замера нельзя.
///
/// Границу называю сразу: замер сделан на ОДНОМ значении epoch (то, что
/// даёт свежесозданная MLS-группа). У большого epoch'а старших нулей
/// меньше, и вероятность столкновения только падает; опасен как раз малый
/// epoch, и он здесь и меряется.
///
/// **Результат замера (2026-09-01): 0 из 512 кадров, максимум вхождений 1.**
/// То есть исходное предсказание «наивный локатор промахивается» на этой
/// сцене НЕ подтвердилось: при epoch = 1 и кадре 134 Б столкновений не
/// случается. Предсказание было рассуждением, замер его снял — и записано
/// это здесь, а не выкинуто, потому что иначе следующая рука повторит
/// рассуждение с тем же результатом.
///
/// Локатор по всем 40 байтам всё равно остаётся, и причина у него теперь
/// другая, не вероятностная: он **доказывает попадание содержимым** (в игле
/// лежат 16 случайных байт `salt` из самой структуры), тогда как локатор по
/// игле-epoch'у делает ассерт `epoch_read == fp.epoch` тавтологией — он
/// читает ровно те байты, по которым искал, на любом найденном смещении.
#[test]
fn epoch_needle_uniqueness_is_not_guaranteed() {
    let (fp, _, _) = real_fingerprint_twice();
    let needle = fp.epoch.to_be_bytes();

    const FRAMES: usize = 512;
    let mut non_unique = 0usize;
    let mut max_seen = 0usize;
    for _ in 0..FRAMES {
        let peer = PrivateIdentity::generate();
        let wire = build_restore_link_request(
            [0x11; min_identity::ADDRESS_LEN],
            peer.public().to_bytes(),
            fp,
        )
        .lr
        .to_bytes();
        let n = occurrences(&wire, &needle);
        max_seen = max_seen.max(n);
        if n != 1 {
            non_unique += 1;
        }
    }
    println!(
        "MEASURE epoch={} ; кадров рассмотрено {FRAMES}; с неединственным \
         вхождением иглы = {non_unique}; максимум вхождений в одном кадре = \
         {max_seen}",
        fp.epoch
    );
    assert!(
        max_seen >= 1,
        "справка об исполнении: игла обязана находиться хотя бы раз — \
         иначе прибор мерит не то"
    );
}

/// Контроль, без которого предыдущие руки не значили бы ничего: обычный LR
/// той же пары такого повторяющегося куска не несёт. Не тронут: перепрогнан
/// отдельно (`--nocapture`) и подтверждён числом — `longest_shared = 27`
/// байт для LR=94 B, с запасом ниже `RESTORE_MARKER_LEN` (40) и выше
/// нижнего порога (17); порог `< 40` не привязан к новой длине маркера
/// случайно — совпадение с `RESTORE_MARKER_LEN` в исходном коде руки C было
/// коинциденцией, а не завязкой.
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

    // Самый длинный общий кусок, который повторился бы у двух vanilla-LR.
    // Заголовок и адрес назначения общие по построению — их и ищем как
    // положительный контроль работоспособности прибора.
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
