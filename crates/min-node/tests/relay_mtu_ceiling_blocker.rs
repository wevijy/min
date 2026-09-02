//! `RELAY-DOES-NOT-CHECK-MTU` — что уже не мешает включить потолок, и что
//! мешает до сих пор.
//!
//! Строка ждала предшественника: пока групповая мета уходила одним кадром на
//! 4040 Б, любой честный потолок на релее убивал её. Предшественник лёг
//! (`3f96fc1`, send-половина сегментации), и контрфакт перепрогнан на рамке
//! `e622a90` — **не рассуждением, а прибором**:
//!
//! | рука | красных бинарей | красных рук | строк `test result:` |
//! |---|---|---|---|
//! | база (дропа нет) | 0 | 0 | 117 |
//! | контрфакт (дроп есть) | 2 | 3 | 117 |
//!
//! Бинарей 116 (115 интеграционных + `unittests`); 117-я строка — `Doc-tests`,
//! она не бинарь. Счёт красных ведётся по бинарям, поэтому «2», а не «3».
//!
//! Рамка сдвинулась на `e755136`, пока замер шёл, и это ничего не двигает:
//! `relay.rs` и `mtu.rs` там байт-в-байт те же, а единственный новый бинарь
//! (`welcome_anchor_substitution_by_member`, `98c2fa0`) прогнан отдельно в
//! обоих плечах и зелёный в обоих — 4/4 с дропом и 4/4 без.
//!
//! Из двух красных **один — по построению**: в `min-node` unittests две руки
//! `relay.rs` пинят ровно «негабарит ретранслируется» и обязаны краснеть от
//! дропа. Настоящий красный ровно **один**:
//! `ble_relay_e2e::relay_forwards_secure_1to1_body_across_dual_transport`
//! (таймаут 30.15 с). До сегментации красных было **7** — это НЕ замер этой
//! руки: число из `CONTINUITY.md`, сессия `night-work-01-09-26`, рамка
//! `4b7bdee`. Предшественник свою часть снял, но потолок отпер НЕ полностью.
//!
//! # Кто остался, и это не групповая мета
//!
//! Третий прогон той же сцены — с зондом на месте дропа и без самого
//! дропа — даёт перепись
//! негабарита целиком: **7 срабатываний**, из них 3 в `unittests` (это входы
//! самих рук выше, а не трафик) и **4 в `ble_relay_e2e`**. Все четыре одного
//! класса:
//!
//! | длина на релее | токен | адресат | контекст |
//! |---|---|---|---|
//! | 988 Б | 945 | `link_id` | `0x10` |
//! | 1711 Б ×2 | 1668 | `link_id` | `0x10` |
//! | 2052 Б | 2009 | `link_id` | `0x10` |
//!
//! Ни одной групповой сцены в этом списке нет, и это счёт, а не впечатление:
//! бинарей с `group` в имени — **30 из 115 интеграционных**, срабатываний в
//! них — **0**
//! (`group_add_member_3node_e2e`, `group_5node_capstone`,
//! `group_meta_over_mtu_live_e2e` в том числе). Групповая мета адресуется
//! destination'у (`target=single`), и с `3f96fc1` (send-нарезка) плюс
//! `e622a90` (негабарит едет Resource'ом по поднятому Link'у) она режется;
//! здесь же адресат — `link_id`, а `0x10` это [`CONTEXT_RATCHET`], то есть
//! **1-1 secure-handshake поверх Link'а** (PQXDH → MLS,
//! `min_node::ratchet_session`).
//!
//! # Почему это не лечится сегментацией меты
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
//! Потолок 499 Б меньше одного только ML-KEM-1024-ключа (1568 Б) — втрое.
//! Это не «чуть-чуть не влезло» и не вопрос параметров: PQ-гибрид у нас
//! базовый (`WIRE-CRYPTO-2`), ключ такой длины на проводе будет всегда.
//! Лечится либо фрагментацией handshake'а — механизм в проекте ЕСТЬ
//! (`min_transport::preauth_frag`, `PreauthFragmenter`), но стоит он на
//! pre-Link-пути, а не на этом, — либо переносом на Resource. Дроп на релее
//! до того ставить нельзя: он убьёт установление secure-1-1 через транзит.
//!
//! Две другие длины (988 и 2052) — остальные два субтипа того же
//! handshake'а по форме их кодеков (`WELCOME` = `1 + 4 + welcome`,
//! `RESPONSE_AND_KP` = `1 + 1601 + 4 + psk_id + 4 + key_package`); субтип на
//! релее не наблюдаем — там уже шифротекст, — поэтому здесь пинится только
//! тот, чья длина ФИКСИРОВАНА конструкцией.
//!
//! # Чем эти руки краснеют
//!
//! Первая пинит ДЕФЕКТ, а не лечение, и это осознанно: строка остаётся
//! открытой, а её единственным свидетелем иначе был бы абзац в леджере. Она
//! покраснеет, когда handshake начнёт влезать в бюджет плеча, — читать это
//! надо как «блокер снят, перепрогони контрфакт», а не как поломку.
//!
//! Третья, наоборот, сторожит уже снятую половину: что штатный групповой путь
//! негабарита больше не производит. Первая про неё ничего не знает, и одна
//! другую не заменяет.

// Руки печатают снятые длины: это и есть содержание замера.
#![allow(clippy::print_stdout)]

use min_crypto::encrypt as identity_encrypt;
use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::relay::{oversize_for_relay, prepare_relayed_data};
use min_packet::{mtu, DataPacket, CONTEXT_NONE, CONTEXT_RATCHET, LINK_ID_LEN};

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

/// **Блокер:** первое сообщение PQXDH-handshake'а не влезает в плечо с
/// честным MTU 500 — и не влезет ни при какой сегментации групповой меты.
#[test]
fn pq_handshake_over_link_still_exceeds_the_relay_ceiling() {
    let our = [1; ADDRESS_LEN];
    let pkt = ratchet_link_packet(BUNDLE_REQUEST_WIRE_BYTES);

    let relayed = prepare_relayed_data(&pkt, our)
        .expect("сегодня негабарит ретранслируется — потолок не боевой");
    println!(
        "BUNDLE_REQUEST на релее: {} Б при потолке {RELAY_CEILING_BYTES} Б \
         (превышение {} Б)",
        relayed.wire_len(),
        relayed.wire_len() - RELAY_CEILING_BYTES,
    );

    assert_eq!(
        relayed.wire_len(),
        MEASURED_RELAYED_WIRE_BYTES,
        "длина разошлась с замером зонда на `e622a90` — перепрогони контрфакт",
    );
    assert_eq!(
        oversize_for_relay(&relayed),
        Some(MEASURED_RELAYED_WIRE_BYTES),
        "превышение обязано быть НАБЛЮДАЕМО, а не только строкой лога",
    );
    assert!(
        relayed.wire_len() > RELAY_CEILING_BYTES * 3,
        "блокер не «на чуть-чуть»: одного ML-KEM-1024-ключа (1568 Б) уже \
         втрое больше потолка {RELAY_CEILING_BYTES} Б",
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
/// стоят в msgpack'е на байт дороже каждый, поэтому нарезка из двух сотен
/// частей вылезла бы за бюджет только на последних сорока.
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
        254,
        255,
        &vec![0x55u8; chunk_len],
    );

    let parsed = min_lxmf::parse(&signed).expect("фрагмент обязан разбираться");
    let frag = parsed
        .group_meta_frag
        .expect("построен обязан быть именно `min:group_meta_frag`");
    assert_eq!(
        (frag.index, frag.total, frag.chunk.len()),
        (254, 255, chunk_len),
        "разобрался не тот фрагмент, что строился",
    );

    let envelope = identity_encrypt(&recipient.public(), &signed);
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
