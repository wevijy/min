#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-WIRE-RESOURCE-CUT` — вторая половина базы: Welcome и Commit.
//!
//! `welcome_and_commit_headroom_is_measured` меряет размер MLS-АРТЕФАКТА
//! (`welcome_bytes` / `commit_bytes`) и сверяет его с cap'ом поля 8 КиБ.
//! На проводе едет не артефакт, а пакет вокруг него, и именно пакет
//! сравнивается с MTU. Здесь меряется этот второй размер.
//!
//! Замер намеренно НЕ трогает `GroupRegistry`: артефакт подаётся
//! синтетический известной длины, меряются накладные пути. Так тест не
//! зависит от MLS-слоя и остаётся non-circular — а реальные длины
//! артефактов берутся из соседнего замера как ВХОД.
//!
//! Вывод, ради которого замер делается: сколько частей Resource'а
//! потребует каждый класс трафика. Это и есть вход в решение «где резать».

/// TASK-170 §4: the budget carrier is the v3 envelope under a pair.
fn identity_encrypt(recipient: &min_identity::PublicIdentity, plain: &[u8]) -> Vec<u8> {
    min_crypto::pair_envelope::seal(recipient, &[0x5E; 32], plain)
}
use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_packet::{mtu, DataPacket, CONTEXT_NONE};

/// Длины MLS-артефактов из `welcome_and_commit_headroom_is_measured`
/// (замер 2026-08-06). Входные данные, не утверждение этого теста.
const WELCOME_ARTIFACT_2_MEMBERS: usize = 847;
const WELCOME_ARTIFACT_6_MEMBERS: usize = 1803;
const COMMIT_ARTIFACT_2_MEMBERS: usize = 743;
const COMMIT_ARTIFACT_6_MEMBERS: usize = 1143;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Полный wire для Welcome с артефактом длиной `artifact_len`.
/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: no owner anchor rides the LXMF any
/// more (the owner is bound inside the Welcome), so the Welcome is wrapped
/// exactly as production sends it.
fn welcome_wire_len(artifact_len: usize) -> usize {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let artifact = vec![0x11u8; artifact_len];

    let lxmf = min_lxmf::build_mls_welcome(&sender, dest, 1_700_000_000.0, &artifact)
        .expect("fits the cap");
    let envelope = identity_encrypt(&recipient.public(), &lxmf);
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// Полный wire для Commit с артефактом длиной `artifact_len`.
fn commit_wire_len(artifact_len: usize) -> usize {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let artifact = vec![0x33u8; artifact_len];

    let lxmf = min_lxmf::build_mls_commit(&sender, dest, 1_700_000_000.0, &artifact)
        .expect("fits the cap");
    let envelope = identity_encrypt(&recipient.public(), &lxmf);
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// Сколько частей Resource'а нужно на груз `payload` при SDU `sdu`.
fn parts_needed(payload: usize, sdu: usize) -> usize {
    payload.div_ceil(sdu)
}

/// Накладные Welcome/Commit над артефактом — постоянны и раскладываются.
#[test]
fn group_meta_wire_overhead_is_measured() {
    // Оба артефакта заведомо > 255 Б ⇒ msgpack bin16 на всех реальных
    // длинах; меряем в этом классе и проверяем постоянство.
    let w_lo = welcome_wire_len(800) - 800;
    let w_hi = welcome_wire_len(2000) - 2000;
    let c_lo = commit_wire_len(700) - 700;
    let c_hi = commit_wire_len(2000) - 2000;

    assert_eq!(
        w_lo, w_hi,
        "накладные Welcome не зависят от длины артефакта"
    );
    assert_eq!(c_lo, c_hi, "накладные Commit не зависят от длины артефакта");

    // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE removed the owner anchor from the
    // Welcome LXMF (it cost 124 B here: pubkey 32 + signature 64 + msgpack
    // framing). Both are now wrapped the same way; the one byte left is the
    // key name, `min:mls_welcome` against `min:mls_commit`.
    assert_eq!(
        (c_lo, w_lo),
        (256, 257),
        "накладные над артефактом: Commit / Welcome",
    );
    assert_eq!(
        w_lo - c_lo,
        "min:mls_welcome".len() - "min:mls_commit".len(),
        "Welcome дороже Commit только на длину имени ключа"
    );
}

/// Приговор: оба класса за бюджетом ВСЕГДА, начиная с 2-членной группы.
/// Это не риск больших групп — это отказ группового трафика на любом
/// RNS-интерфейсе с жёстким MTU 500.
#[test]
fn welcome_and_commit_never_fit_one_packet() {
    let budget = mtu::ORIGINATOR_WIRE_MAX;

    let w2 = welcome_wire_len(WELCOME_ARTIFACT_2_MEMBERS);
    let w6 = welcome_wire_len(WELCOME_ARTIFACT_6_MEMBERS);
    let c2 = commit_wire_len(COMMIT_ARTIFACT_2_MEMBERS);
    let c6 = commit_wire_len(COMMIT_ARTIFACT_6_MEMBERS);

    assert_eq!((w2, w6), (1104, 2060), "Welcome на проводе: 2 / 6 членов");
    assert_eq!((c2, c6), (999, 1399), "Commit на проводе: 2 / 6 членов");

    for (label, len) in [
        ("Welcome@2", w2),
        ("Welcome@6", w6),
        ("Commit@2", c2),
        ("Commit@6", c6),
    ] {
        assert!(
            len > budget,
            "{label} = {len} Б обязан быть за бюджетом {budget} — если влез, \
             пересчитай посылку GROUP-WIRE-RESOURCE-CUT",
        );
    }

    // Самый маленький групповой meta-пакет уже вдвое больше бюджета.
    assert!(
        c2 > budget * 2,
        "даже минимальный Commit ({c2} Б) вдвое за бюджетом {budget}",
    );
}

/// Во что обойдётся нарезка: число частей Resource'а на класс.
/// Отвечает на «где резать» числом, а не мнением.
#[test]
fn resource_parts_per_class_are_measured() {
    let sdu = min_resource::consts::SDU;
    // `PKT-F12b`: якорь нарезки — НАШ бюджет Link'а, а не RNS-овский 431.
    // Свойство пинит `min-resource`; здесь число нужно лишь как вход.
    assert_eq!(sdu, min_packet::mtu::LINK_MDU, "SDU Resource'а");

    // Текст на 1 КБ — обычное сообщение, ради которого всё и затевается.
    let app_1k = 1024 + 412;
    let w6 = welcome_wire_len(WELCOME_ARTIFACT_6_MEMBERS);
    let c6 = commit_wire_len(COMMIT_ARTIFACT_6_MEMBERS);

    assert_eq!(
        (
            parts_needed(app_1k, sdu),
            parts_needed(w6, sdu),
            parts_needed(c6, sdu),
        ),
        (4, 5, 4),
        "частей Resource'а: app-msg 1 КБ / Welcome@6 / Commit@6",
    );

    // Порядок величин: нарезка нужна на единицы частей, а не на сотни.
    // Значит узкое место — не пропускная способность Resource'а, а то,
    // что групповому трафику НЕЧЕМ его запустить: Resource в min-node
    // живёт только поверх Link'а, а групповой путь Link'ов не поднимает.
    assert!(
        parts_needed(w6, sdu) < 10,
        "нарезка укладывается в единицы частей",
    );
}

// ---------------------------------------------------------------------------
// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: send-половина — нарезка.
// ---------------------------------------------------------------------------

/// Полный wire ОДНОГО фрагмента нарезки с чанком `chunk_len`.
/// `index`/`total` — вход, а не константа: в msgpack'е значение стоит байт
/// до 127, два до 255 и три от 256, и длинная нарезка иначе вылезла бы за
/// бюджет только на своих последних фрагментах.
fn frag_wire_len(chunk_len: usize, index: u16, total: u16) -> usize {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let chunk = vec![0x55u8; chunk_len];
    let blob_id = [0x66u8; min_lxmf::GROUP_META_FRAG_ID_LEN];

    let lxmf = min_lxmf::build_group_meta_frag(
        &sender,
        dest,
        1_700_000_000.0,
        &blob_id,
        index,
        total,
        &chunk,
    );
    let envelope = identity_encrypt(&recipient.public(), &lxmf);
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// Накладные фрагмента над чанком постоянны внутри msgpack-класса и
/// различаются между классами. Замер, а не арифметика: именно этим числом
/// выведен `GROUP_META_FRAG_CHUNK_BYTES`.
#[test]
fn group_meta_frag_overhead_is_measured() {
    // bin8-класс чанка (< 256 Б) — тот, в котором нарезка и работает.
    let lo_small = frag_wire_len(1, 0, 1) - 1;
    let lo_big = frag_wire_len(200, 0, 1) - 200;
    assert_eq!(
        lo_small, lo_big,
        "накладные фрагмента не зависят от длины чанка внутри класса"
    );

    // Тот же чанк, но `index`/`total` за 127 и за 255: по байту на каждое
    // поле за каждый переход класса.
    let mid = frag_wire_len(200, 254, 255) - 200;
    let hi = frag_wire_len(200, 1022, 1023) - 200;
    assert_eq!(
        (lo_big, mid, hi),
        (273, 275, 277),
        "накладные фрагмента на проводе: малые / u8-большие / u16 index+total",
    );
    // Из них 108 Б — заголовок пакета и конверт v3, остальное LXMF-обвязка.
    assert_eq!(
        hi - mtu::HEADER_MINSIZE_SINGLE - mtu::SINGLE_ENVELOPE_OVERHEAD,
        169,
        "LXMF-обвязка фрагмента (число, из которого выведен чанк)",
    );
}

/// Приговор send-половины: фрагмент с чанком
/// [`min_node::GROUP_META_FRAG_CHUNK_BYTES`] влезает в бюджет originator'а
/// ровно на байте, а на байт длиннее — уже нет.
///
/// Рука сторожит **число, а не имя**: увеличение константы ломает первую
/// половину, уменьшение — вторую. Литерал рядом стоит затем, чтобы тихая
/// смена значения была видна в диффе.
#[test]
fn group_meta_frag_chunk_is_the_exact_boundary() {
    let chunk = min_node::GROUP_META_FRAG_CHUNK_BYTES;
    assert_eq!(
        chunk, 198,
        "чанк нарезки (замер 2026-10-01, u16-индекс, конверт v3)"
    );

    // Худший случай индексации — им и меряем: он же и самый длинный.
    let last = min_lxmf::MAX_GROUP_META_FRAG_PARTS;
    let at = frag_wire_len(chunk, last - 2, last - 1);
    let over = frag_wire_len(chunk + 1, last - 2, last - 1);
    assert_eq!(
        at,
        mtu::ORIGINATOR_WIRE_MAX,
        "фрагмент с полным чанком обязан лечь ровно в бюджет",
    );
    assert!(
        over > mtu::ORIGINATOR_WIRE_MAX,
        "чанк на байт длиннее ({over} Б) обязан вылезти за {} — иначе бюджет \
         недобран",
        mtu::ORIGINATOR_WIRE_MAX,
    );

    // Цена нарезки в частях для замеренных классов. Режется ВЕСЬ signed-wire
    // LXMF'а, то есть пакет без заголовка и конверта.
    let w6 = welcome_wire_len(WELCOME_ARTIFACT_6_MEMBERS)
        - mtu::HEADER_MINSIZE_SINGLE
        - mtu::SINGLE_ENVELOPE_OVERHEAD;
    let c6 = commit_wire_len(COMMIT_ARTIFACT_6_MEMBERS)
        - mtu::HEADER_MINSIZE_SINGLE
        - mtu::SINGLE_ENVELOPE_OVERHEAD;
    assert_eq!(
        (parts_needed(w6, chunk), parts_needed(c6, chunk)),
        (10, 7),
        "частей нарезки: Welcome@6 / Commit@6",
    );
    // Замеренные классы от потолка частей на два порядка.
    assert!(
        parts_needed(w6, chunk) < min_node::MAX_GROUP_META_FRAG_PARTS,
        "нарезка обязана укладываться в потолок частей",
    );
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: залп добавления, собранный НА ОБОИХ
/// потолках носимой формы, обязан резаться сегментированным носителем.
///
/// `const _: () = assert!` в `node.rs` сверяет сумму самих cap'ов с ёмкостью
/// нарезки и накладных LXMF не видит вовсе. Здесь собирается настоящий пакет
/// — Welcome ровно [`min_lxmf::MAX_WELCOME_CARRIED_BYTES`], Commit ровно
/// [`min_lxmf::MAX_COMMIT_CARRIED_BYTES`], — и считаются его части.
///
/// Почему именно залп, а не Welcome отдельно: `GROUP-BURST-SORTS-RECIPIENTS`
/// везёт Welcome и Commit ОДНИМ сообщением всем адресатам, и это самый
/// длинный wire, который сборщику разрешено выпустить. Влезает он — влезает
/// и всё остальное.
#[test]
fn carried_caps_fit_the_segmented_carrier() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let target = lxmf_dest(&PrivateIdentity::generate().public());
    let welcome = vec![0x11u8; min_lxmf::MAX_WELCOME_CARRIED_BYTES as usize];
    let commit = vec![0x33u8; min_lxmf::MAX_COMMIT_CARRIED_BYTES as usize];
    let group_id = vec![0x55u8; 16];

    let signed = min_lxmf::build_mls_add_burst(
        &sender,
        dest,
        1_700_000_000.0,
        &target,
        &welcome,
        &group_id,
        &commit,
        &[dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("сборщик обязан выпускать залп РОВНО на своих потолках");

    // Накладные залпа над двумя артефактами — замер, а не арифметика.
    let overhead = signed.len() - welcome.len() - commit.len();
    println!(
        "burst at caps: signed={} B, overhead={} B, parts={}",
        signed.len(),
        overhead,
        parts_needed(signed.len(), min_node::GROUP_META_FRAG_CHUNK_BYTES) + 1,
    );
    // 220, а не 218: Welcome на потолке длиннее 65 535 Б и стоит в bin32.
    // TASK-234: +74 Б списка пересыльщиков (3 × 24 Б одним bin).
    assert_eq!(overhead, 294, "накладные залпа над Welcome+Commit (замер)");

    // Одна часть уходит под паритет — её и добавляем к данным.
    let parts = parts_needed(signed.len(), min_node::GROUP_META_FRAG_CHUNK_BYTES) + 1;
    assert!(
        parts <= min_node::MAX_GROUP_META_FRAG_PARTS,
        "залп на потолках режется на {parts} частей при потолке {} — сборщик \
         выпускает то, что носитель не увезёт",
        min_node::MAX_GROUP_META_FRAG_PARTS,
    );
    // Запас назван числом: молчаливое «влезло впритык» и «влезло с запасом»
    // до этой строки выглядели одинаково.
    assert_eq!(
        (parts, min_node::MAX_GROUP_META_FRAG_PARTS - parts),
        (913, 111),
        "частей у залпа на потолках и запас до потолка индекса",
    );
}
