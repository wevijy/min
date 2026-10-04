// SPDX-License-Identifier: Apache-2.0
//! `RELAY-DOES-NOT-CHECK-MTU` — блокер снят, релей роняет негабарит.
//!
//! Строка ждала двух предшественников. Первым была несегментированная
//! групповая мета (4040 Б одним кадром); её сняла send-половина сегментации
//! (`3f96fc1`). Вторым и последним был 1-1 PQXDH/MLS handshake поверх Link'а
//! (PQXDH → MLS, `min_node::ratchet_session`) — контрфакт на рамке `e622a90`
//! показал, что после первого предшественника из живого трафика негабарит
//! производит ровно он: **4 срабатывания в `ble_relay_e2e`**, все одного
//! класса (`target=link_id`, `context=0x10` = [`CONTEXT_RATCHET`]):
//!
//! | длина на релее | токен | адресат | контекст |
//! |---|---|---|---|
//! | 988 Б | 945 | `link_id` | `0x10` |
//! | 1711 Б ×2 | 1668 | `link_id` | `0x10` |
//! | 2052 Б | 2009 | `link_id` | `0x10` |
//!
//! Групповая мета в этом списке не встречается: адресуется destination'у
//! (`target=single`), и с `3f96fc1` плюс `e622a90` она режется на фрагменты,
//! которые проходят relay штатно (см. [`group_meta_fragment_now_fits_the_relay_ceiling`]).
//!
//! # Решение (R): Resource поверх уже поднятого Link'а
//!
//! Средняя строка таблицы раскладывается без остатка и без единого «примерно»
//! (проверяется рукой [`the_measured_length_decomposes_without_remainder`]):
//!
//! ```text
//!   1 + 32 + 1568  = 1601   PQXDH-бандл: ML-KEM-1024 encapsulation key
//!   1 + 24 + 1601  = 1626   BUNDLE_REQUEST (subtype + dest_hash + бандл)
//!        1626 + 42 = 1668   + LINK_ENVELOPE_OVERHEAD (`seal_link`)
//!          19 + .. = 1687   HEADER_1 к `link_id`
//!        1687 + 24 = 1711   + `transport_id`, дописанный релеем
//! ```
//!
//! Потолок 499 Б меньше одного только ML-KEM-1024-ключа (1568 Б) — втрое: это
//! не «чуть-чуть не влезло», а структурная невозможность. PQ-гибрид у нас
//! базовый (`WIRE-CRYPTO-2`), ключ такой длины на проводе будет всегда, и
//! никакая фрагментация СЫРОГО relayed-кадра это не лечит (относить сюда
//! `min_transport::preauth_frag`/`PreauthFragmenter` — мимо: он стоит на
//! pre-Link-пути, а не на этом).
//!
//! Лечение — тот же приём, что и у групповой меты, но на уровень выше: не
//! резать, а переносить негабаритные handshake-стадии на Resource-транспорт
//! (`min-resource`) поверх уже установленного Link'а
//! (`min_node::node::send_ratchet_stage`,
//! `min_node::ratchet_session::wrap_handshake_resource`). BUNDLE_REQUEST —
//! единственная стадия, адресованная стороне без ещё-заведённого
//! `dest_for_link`, поэтому перед ним на Link уходит пустой raw-маркер
//! (`F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`), сообщающий получателю «жди
//! Resource-груз здесь»; RESPONSE_AND_KP и WELCOME маркера не требуют — они
//! всегда ответ на что-то, уже знающее свой `link_id`.
//!
//! Две другие длины (988 и 2052) — остальные два субтипа того же
//! handshake'а по форме их кодеков (`WELCOME` = `1 + 4 + welcome`,
//! `RESPONSE_AND_KP` = `1 + 1601 + 4 + psk_id + 4 + key_package`); субтип на
//! релее не наблюдаем — там уже шифротекст, — поэтому раскладкой ниже пинится
//! только тот, чья длина ФИКСИРОВАНА конструкцией.
//!
//! # Чем эти руки краснеют
//!
//! Первая ([`pq_handshake_over_link_no_longer_takes_the_raw_relay_path`])
//! пинит и раскладку длины (чтобы она не потерялась вместе с историей), и сам
//! дроп на голом relay для кадра такой длины — покраснеет, если дроп когда-
//! нибудь уберут, не сняв Resource-замену.
//!
//! Третья ([`group_meta_fragment_now_fits_the_relay_ceiling`]) сторожит уже
//! снятую половину: что штатный групповой путь негабарита не производит.
//! Первая про неё ничего не знает, и одна другую не заменяет.

// Руки печатают снятые длины: это и есть содержание замера.
#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::relay::{oversize_for_relay, prepare_relayed_data};
use min_packet::{mtu, DataPacket, CONTEXT_NONE, CONTEXT_RATCHET, LINK_ID_LEN};

/// The single-packet envelope a send goes under (TASK-170 §8), under a
/// fixture pair: what is measured is its length, not its key.
fn seal_under_pair(recipient: &PublicIdentity, plaintext: &[u8]) -> Vec<u8> {
    min_crypto::pair_envelope::seal(recipient, &[0x5E; 32], plaintext)
}

/// Потолок отрелеенного кадра, вбитый ЛИТЕРАЛОМ (`MTU(500) - IFAC(1)`).
/// Привязка по имени константы следовала бы за её значением и от смены
/// потолка не покраснела бы; расхождение литерала с модулем бюджета ловит
/// [`the_measured_length_decomposes_without_remainder`].
const RELAY_CEILING_BYTES: usize = 499;

/// Бюджет кадра originator'а, вбитый литералом по той же причине.
const ORIGINATOR_BUDGET_BYTES: usize = 475;

/// Длина `BUNDLE_REQUEST` на проводе — первого сообщения PQXDH-handshake'а:
/// `1 (subtype) + 24 (dest_hash) + 1601 (бандл = 1 + 32 + 1568)`.
///
/// Литерал, а не `min_ratchet::handshake::BUNDLE_REQUEST_WIRE_LEN`: рука
/// обязана краснеть от смены значения, а не молча следовать за ним.
const BUNDLE_REQUEST_WIRE_BYTES: usize = 1626;

/// Замер зонда на `e622a90`: столько весит отрелеенная копия этого кадра.
const MEASURED_RELAYED_WIRE_BYTES: usize = 1711;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// Кадр `CONTEXT_RATCHET` к `link_id` с handshake-нагрузкой `plain_len`,
/// собранный как его собирает `sender::send_ratchet_over_link`: нагрузка
/// уходит под `seal_link`, то есть длиннее ровно на
/// [`mtu::LINK_ENVELOPE_OVERHEAD`].
fn ratchet_link_packet(plain_len: usize) -> DataPacket {
    let token = vec![0xA5u8; plain_len + mtu::LINK_ENVELOPE_OVERHEAD];
    DataPacket::new_for_link([0x7C; LINK_ID_LEN], token, CONTEXT_RATCHET)
}

/// **Блокер снят:** первое сообщение PQXDH-handshake'а по-прежнему не влезло
/// бы в плечо с честным MTU 500 (раскладка ниже всё ещё верна — ни при какой
/// сегментации групповой меты это число не станет меньше), но этим путём оно
/// больше и не едет. `RELAY-DOES-NOT-CHECK-MTU` (R): негабаритные
/// handshake-стадии уходят Resource'ом по уже поднятому Link'у
/// (`node::send_ratchet_stage`), а голый relay (`relay::prepare_relayed_data`)
/// честно роняет то, что не влезает, вместо того чтобы проносить сырым.
#[test]
fn pq_handshake_over_link_no_longer_takes_the_raw_relay_path() {
    let our = [1; ADDRESS_LEN];
    let pkt = ratchet_link_packet(BUNDLE_REQUEST_WIRE_BYTES);

    // Раскладка длины всё ещё верна: если бы эта стадия релеилась сырым
    // кадром (чего она больше не делает), он весил бы ровно
    // MEASURED_RELAYED_WIRE_BYTES и превышал потолок втрое.
    let mut would_be_relayed = pkt.clone();
    would_be_relayed.hops = would_be_relayed.hops.saturating_add(1);
    would_be_relayed.transport_id = Some(our);
    println!(
        "BUNDLE_REQUEST сырым кадром весил бы: {} Б при потолке {RELAY_CEILING_BYTES} Б \
         (превышение {} Б) — но релеем таким больше не идёт",
        would_be_relayed.wire_len(),
        would_be_relayed.wire_len() - RELAY_CEILING_BYTES,
    );
    assert_eq!(
        would_be_relayed.wire_len(),
        MEASURED_RELAYED_WIRE_BYTES,
        "длина разошлась с замером зонда на `e622a90` — перепрогони контрфакт",
    );
    assert_eq!(
        oversize_for_relay(&would_be_relayed),
        Some(MEASURED_RELAYED_WIRE_BYTES),
        "превышение обязано быть НАБЛЮДАЕМО, а не только строкой лога",
    );
    assert!(
        would_be_relayed.wire_len() > RELAY_CEILING_BYTES * 3,
        "блокер не был «на чуть-чуть»: одного ML-KEM-1024-ключа (1568 Б) уже \
         втрое больше потолка {RELAY_CEILING_BYTES} Б",
    );

    // И именно поэтому голый relay теперь его роняет: для такой длины путь
    // больше не «проехать сырым», а Resource по Link'у.
    assert!(
        prepare_relayed_data(&pkt, our).is_none(),
        "негабаритный кадр обязан дропаться на голом relay — легитимный \
         трафик такой длины идёт Resource'ом, а не сырым relay",
    );
}

/// Раскладка длины без остатка: 1711 собирается из объявленных ширин, а не
/// повторяет замер. Без этой руки предыдущая зеленела бы и на случайно
/// совпавшем числе, а литералы разъехались бы с модулем бюджета молча.
#[test]
fn the_measured_length_decomposes_without_remainder() {
    assert_eq!(
        (
            mtu::HEADER_MINSIZE_LINK,
            mtu::LINK_ENVELOPE_OVERHEAD,
            mtu::RELAY_GROWTH,
            mtu::RELAYED_WIRE_MAX,
            mtu::ORIGINATOR_WIRE_MAX,
        ),
        (19, 42, 24, RELAY_CEILING_BYTES, ORIGINATOR_BUDGET_BYTES),
        "ширины сменились — пересчитай раскладку ниже глазами",
    );
    assert_eq!(
        mtu::HEADER_MINSIZE_LINK
            + mtu::LINK_ENVELOPE_OVERHEAD
            + BUNDLE_REQUEST_WIRE_BYTES
            + mtu::RELAY_GROWTH,
        MEASURED_RELAYED_WIRE_BYTES,
        "раскладка не сходится с замером зонда",
    );
}

/// **Снятая половина:** штатный групповой путь негабарита больше не
/// производит — фрагмент нарезки проходит релей с запасом.
///
/// Меряется САМЫЙ ДЛИННЫЙ фрагмент, а не средний: `index`/`total` от 128
/// стоят в msgpack'е на байт дороже каждый и от 256 — ещё на байт, поэтому
/// длинная нарезка вылезла бы за бюджет только на своих последних частях.
///
/// Справка об исполнении обязательна: собранный wire разбирается обратно и
/// обязан оказаться `min:group_meta_frag` с теми же `index`/`total`/длиной
/// чанка. Без неё «пролез» означало бы «нечего было мерить».
#[test]
fn group_meta_fragment_now_fits_the_relay_ceiling() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let chunk_len = min_node::GROUP_META_FRAG_CHUNK_BYTES;
    let blob_id = [0x66u8; min_lxmf::GROUP_META_FRAG_ID_LEN];

    let signed = min_lxmf::build_group_meta_frag(
        &sender,
        dest,
        1_700_000_000.0,
        &blob_id,
        min_lxmf::MAX_GROUP_META_FRAG_PARTS - 2,
        min_lxmf::MAX_GROUP_META_FRAG_PARTS - 1,
        &vec![0x55u8; chunk_len],
    );

    let parsed = min_lxmf::parse(&signed).expect("фрагмент обязан разбираться");
    let frag = parsed
        .group_meta_frag
        .expect("построен обязан быть именно `min:group_meta_frag`");
    assert_eq!(
        (frag.index, frag.total, frag.chunk.len()),
        (
            min_lxmf::MAX_GROUP_META_FRAG_PARTS - 2,
            min_lxmf::MAX_GROUP_META_FRAG_PARTS - 1,
            chunk_len
        ),
        "разобрался не тот фрагмент, что строился",
    );

    let envelope = seal_under_pair(&recipient.public(), &signed);
    let pkt = DataPacket::new(dest, envelope, CONTEXT_NONE);
    let originator_len = pkt.to_bytes().len();
    println!(
        "фрагмент нарезки: чанк={chunk_len} Б, originator={originator_len} Б \
         при бюджете {ORIGINATOR_BUDGET_BYTES} Б"
    );
    assert!(
        originator_len <= ORIGINATOR_BUDGET_BYTES,
        "фрагмент нарезки {originator_len} Б вылез за бюджет originator'а \
         {ORIGINATOR_BUDGET_BYTES} Б — сегментация перестала укладываться в MTU",
    );

    let relayed =
        prepare_relayed_data(&pkt, [1; ADDRESS_LEN]).expect("сегодня релей не роняет ничего");
    assert_eq!(
        relayed.wire_len(),
        originator_len + mtu::RELAY_GROWTH,
        "релей дописывает ровно `transport_id`",
    );
    assert!(
        relayed.wire_len() <= RELAY_CEILING_BYTES,
        "отрелеенный фрагмент {} Б за потолком {RELAY_CEILING_BYTES} Б — \
         включённый дроп убил бы групповую мету снова",
        relayed.wire_len(),
    );
    assert_eq!(
        oversize_for_relay(&relayed),
        None,
        "фрагмент нарезки не имеет права считаться негабаритом",
    );
}
