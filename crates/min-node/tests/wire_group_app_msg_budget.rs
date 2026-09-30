// SPDX-License-Identifier: Apache-2.0
//! `GROUP-WIRE-RESOURCE-CUT` — база замера: сколько РЕАЛЬНО занимает на
//! проводе групповое app-сообщение и где проходит потолок текста.
//!
//! Зачем отдельный замер. Числа `plaintext + 412` и «≈63 Б текста» жили
//! только в комментариях (`node.rs` send_opportunistic,
//! `min-lxmf/src/lib.rs`, шапка `group_wire_size_gate.rs`) и не были
//! запинены ни одним assert'ом. Хуже: та же шапка рядом утверждает, что
//! «hello mesh» (10 Б) даёт wire 432 Б, а из правила `plaintext + 412`
//! выходит 422 — два числа в одном абзаце противоречат друг другу, и по
//! коду нельзя было сказать, какое из них враньё. Здесь оба проверяются
//! сложением по слоям, без обращения к самим комментариям.
//!
//! Замер зеркалит реальный send-path группового app-msg
//! (`NodeCommand::SendGroupMessage` → `send_opportunistic`):
//!   build_mls_app_msg(me, dest, ts, group_id, ciphertext)
//!     → min_crypto::pair_envelope::seal(recipient_pub, seed, ·) // v3 envelope
//!     → DataPacket::new(dest, envelope, CONTEXT_NONE).to_bytes()
//!
//! MLS в измерение не втягивается намеренно: `ciphertext` подаётся
//! синтетический известной длины, а накладные MLS уже запинены отдельно
//! (`ratchet_session::secure_path_overhead_is_measured`: 145..=146 Б над
//! открытым телом, верхняя граница = `MLS_APP_OVERHEAD_MAX`). Так замер
//! остаётся non-circular и не зависит от `group_session.rs`.

/// TASK-170 §4: the budget carrier is the v3 envelope under a pair.
fn identity_encrypt(recipient: &min_identity::PublicIdentity, plain: &[u8]) -> Vec<u8> {
    min_crypto::pair_envelope::seal(recipient, &[0x5E; 32], plain)
}
use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::group_app::GROUP_APP_HEADER_LEN;
use min_packet::{mtu, DataPacket, CONTEXT_NONE};

/// Заголовок LXMF: `destination_hash ‖ source_hash ‖ ed25519_signature`.
/// Собран из публичных констант `min-lxmf` — сам `HEADER_LEN` приватен, а
/// повторять «112» литералом значило бы потерять связь с шириной адреса.
const LXMF_HEADER_LEN: usize =
    min_lxmf::DESTINATION_LEN + min_lxmf::DESTINATION_LEN + min_lxmf::SIGNATURE_LEN;

/// openmls 0.8 генерирует `group_id` длиной 16 Б (`GroupId::random`).
/// Взято именно 16, а не 32 из doc-комментария `min-lxmf`: длина входит в
/// msgpack-префикс и, соврав здесь, соврём во всём замере.
const GROUP_ID_LEN: usize = 16;

/// Накладные MLS над открытым телом, верхняя граница; запинены в
/// `ratchet_session::secure_path_overhead_is_measured`.
const MLS_APP_OVERHEAD_MAX: usize = 146;
/// Нижняя граница того же замера.
const MLS_APP_OVERHEAD_MIN: usize = 145;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Полный wire групповго app-msg при шифротексте длиной `ct_len`.
fn wire_len_for_ciphertext(ct_len: usize) -> usize {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let group_id = vec![0x5Au8; GROUP_ID_LEN];
    let ciphertext = vec![0xA7u8; ct_len];

    let lxmf = min_lxmf::build_mls_app_msg(&sender, dest, 1_700_000_000.0, &group_id, &ciphertext);
    let envelope = identity_encrypt(&recipient.public(), &lxmf);
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// Накладные всего пути над ШИФРОТЕКСТОМ (без MLS): wire − ct_len.
/// Раскладываются без остатка, поэтому меряем на нескольких длинах — если
/// где-то поедет msgpack-префикс, разница это покажет.
#[test]
fn group_app_msg_wire_overhead_is_measured() {
    // bin8 (ct ≤ 255) и bin16 (ct > 255) — msgpack меняет префикс длины,
    // и именно на этой границе накладные подрастают на байт.
    let small = wire_len_for_ciphertext(100);
    let boundary_lo = wire_len_for_ciphertext(255);
    let boundary_hi = wire_len_for_ciphertext(256);
    let large = wire_len_for_ciphertext(1000);

    let ovh_small = small - 100;
    let ovh_lo = boundary_lo - 255;
    let ovh_hi = boundary_hi - 256;
    let ovh_large = large - 1000;

    // Накладные над шифротекстом постоянны внутри своего msgpack-класса.
    assert_eq!(
        ovh_small, ovh_lo,
        "bin8-класс: накладные не зависят от длины"
    );
    assert_eq!(
        ovh_hi, ovh_large,
        "bin16-класс: накладные не зависят от длины"
    );
    assert_eq!(
        ovh_hi,
        ovh_lo + 1,
        "переход bin8→bin16 стоит ровно 1 байт префикса",
    );

    // Раскладка без остатка: header + identity-envelope + LXMF-header +
    // msgpack-каркас. Первые три — именованные константы, четвёртая
    // получается вычитанием и потому названа явно.
    let named = mtu::HEADER_MINSIZE_SINGLE + mtu::SINGLE_ENVELOPE_OVERHEAD + LXMF_HEADER_LEN;
    let msgpack_frame = ovh_lo - named;
    assert_eq!(
        (
            mtu::HEADER_MINSIZE_SINGLE,
            mtu::SINGLE_ENVELOPE_OVERHEAD,
            LXMF_HEADER_LEN
        ),
        (27, 81, 112),
        "составные части накладных",
    );
    assert_eq!(
        ovh_lo,
        named + msgpack_frame,
        "накладные раскладываются без остатка",
    );

    // Гвоздь замера: конкретные числа. Если они поедут — поедет и вывод
    // ниже про потолок текста, поэтому пинятся здесь, а не в комментарии.
    assert_eq!(
        (ovh_lo, ovh_hi),
        (275, 276),
        "накладные над ШИФРОТЕКСТОМ (bin8 / bin16)",
    );
    assert_eq!(msgpack_frame, 55, "msgpack-каркас fields[0xFD]+group_id");
}

/// Правило «текст + накладные»: подтверждается ли оно, и на какой длине.
/// `wire = text + GROUP_APP_HEADER_LEN(9) + MLS(145..=146) + ovh(275..=276)`;
/// до конверта v3 (TASK-170 §4) — `text + 421`, до заголовка живого
/// сообщения (TASK-170 §5) — `text + 412`.
#[test]
fn plaintext_to_wire_rule_is_measured() {
    let ovh_bin8 = wire_len_for_ciphertext(255) - 255;
    let ovh_bin16 = wire_len_for_ciphertext(256) - 256;

    // Короткий текст: MLS-минимум + bin8.
    let rule_low = GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MIN + ovh_bin8;
    // Длинный: MLS-максимум + bin16.
    let rule_high = GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MAX + ovh_bin16;

    assert_eq!(
        rule_low, 429,
        "«text + 429» верно для КОРОТКОГО текста (ct ≤ 255 ⇒ bin8)",
    );
    assert_eq!(
        rule_high, 431,
        "для длинного текста правило даёт 431, а не 429 — расхождение реально",
    );

    // «hello mesh» (10 Б): 431 Б до конверта v3, 422 Б до заголовка, шапка
    // `group_wire_size_gate.rs` когда-то утверждала 432.
    let hello_mesh = 10 + rule_low;
    assert_eq!(hello_mesh, 439, "«hello mesh» = 439 Б на проводе");
}

/// Потолок открытого текста, который ещё уезжает ОДНИМ пакетом, и то,
/// насколько его хватает. Это и есть цель `GROUP-WIRE-RESOURCE-CUT`.
#[test]
fn single_packet_text_budget_is_measured() {
    let ovh_bin8 = wire_len_for_ciphertext(255) - 255;
    let per_msg = GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MIN + ovh_bin8;

    // Бюджет отправителя: пакет обязан пережить релей (HEADER_1 → HEADER_2
    // добавляет transport_id), поэтому потолок 475, а не 500.
    let budget = mtu::ORIGINATOR_WIRE_MAX;
    assert_eq!(budget, 475, "ORIGINATOR_WIRE_MAX");

    let max_text = budget - per_msg;
    assert_eq!(
        max_text, 46,
        "потолок текста в одном пакете — 46 байт (54 до конверта v3, 63 до заголовка TASK-170)",
    );

    // Проверка не арифметикой, а сборкой: 46 Б текста влезают, 47 — нет.
    let fits = wire_len_for_ciphertext(max_text + GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MIN);
    let overflows =
        wire_len_for_ciphertext(max_text + 1 + GROUP_APP_HEADER_LEN + MLS_APP_OVERHEAD_MIN);
    assert!(
        mtu::ensure_relayable(&vec![0u8; fits]).is_ok(),
        "{max_text} Б текста ({fits} Б wire) обязаны влезать в бюджет",
    );
    assert!(
        mtu::ensure_relayable(&vec![0u8; overflows]).is_err(),
        "{} Б текста ({overflows} Б wire) обязаны выходить за бюджет",
        max_text + 1,
    );

    // 54 байта — это меньше, чем одна строка чата. Именно поэтому
    // «превышение видно, но не устранено» = блокер interop'а с RNS-узлами
    // (LoRa/RNode, жёсткий MTU 500), а не косметика.
    assert!(
        max_text < 100,
        "потолок текста ниже 100 Б ⇒ обычное сообщение НЕ помещается",
    );
}
