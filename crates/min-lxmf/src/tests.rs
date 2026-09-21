//! Тесты крейта — вынесены при разбиении `lib.rs` на модули.

use super::*;
use min_identity::{Destination, PrivateIdentity, PublicIdentity};

fn make_dest(recipient: &PublicIdentity) -> [u8; DESTINATION_LEN] {
    Destination::single_input(recipient, "lxmf", &["delivery"])
        .unwrap()
        .hash
}

#[test]
fn build_then_parse_then_verify_roundtrip() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());

    let wire = build(&alice, bob_dest, 1_700_000_000.5, b"hello, bob");
    let msg = parse(&wire).unwrap();
    assert_eq!(msg.destination_hash, bob_dest);
    // source_hash = LXMF delivery-dest отправителя (как python-LXMF), не identity-hash.
    assert_eq!(msg.source_hash, make_dest(&alice.public()));
    assert_eq!(msg.content, b"hello, bob");
    assert_eq!(msg.title, b"");
    assert!((msg.timestamp - 1_700_000_000.5).abs() < 1e-6);

    verify(&msg, &alice.public(), &wire).unwrap();
}

/// PROD-WIRE-TS-GUARD: NaN/±Inf wire-timestamp нормализуется в 0.0 на parse
/// (иначе `(ts*1000.0) as i64` дал бы 0/i64::MAX и сломал сортировку). verify
/// проходит — guard трогает лишь поле, не подписанные байты.
#[test]
fn parse_sanitizes_nonfinite_timestamp() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let wire = build(&alice, bob_dest, bad, b"x");
        let msg = parse(&wire).unwrap();
        assert_eq!(msg.timestamp, 0.0, "non-finite ts {bad} → 0.0");
        // Подпись охватывает сырой payload (с NaN-байтами) ⇒ verify цел.
        verify(&msg, &alice.public(), &wire).unwrap();
    }
    // Конечные значения (включая «будущие») проходят нетронутыми.
    let wire = build(&alice, bob_dest, 4_000_000_000.0, b"x");
    assert_eq!(parse(&wire).unwrap().timestamp, 4_000_000_000.0);
}

#[test]
fn finite_or_zero_unit() {
    assert_eq!(finite_or_zero(1.5), 1.5);
    assert_eq!(finite_or_zero(0.0), 0.0);
    assert_eq!(finite_or_zero(-2.0), -2.0);
    assert_eq!(finite_or_zero(f64::NAN), 0.0);
    assert_eq!(finite_or_zero(f64::INFINITY), 0.0);
    assert_eq!(finite_or_zero(f64::NEG_INFINITY), 0.0);
}

#[test]
fn verify_fails_with_wrong_source_pubkey() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mallory = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());

    let wire = build(&alice, bob_dest, 1.0, b"x");
    let msg = parse(&wire).unwrap();
    assert!(matches!(
        verify(&msg, &mallory.public(), &wire),
        Err(LxmfError::BadSourceKey)
    ));
}

#[test]
fn transient_id_is_full_sha256_and_stable() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let wire = build(&alice, make_dest(&bob.public()), 1.0, b"hi");
    let t1 = transient_id(&wire);
    let t2 = transient_id(&wire);
    assert_eq!(t1, t2, "детерминирован");
    assert_eq!(t1.len(), 32, "полный SHA-256, не truncated");
    // Чувствителен к содержимому.
    let mut tampered = wire.clone();
    let n = tampered.len();
    tampered[n - 1] ^= 0x01;
    assert_ne!(transient_id(&tampered), t1);
}

#[test]
fn propagation_batch_roundtrip() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let m1 = build(&alice, bob_dest, 1.0, b"first");
    let m2 = build(&alice, bob_dest, 2.0, b"second");

    let encoded = encode_propagation_batch(1700.5, &[m1.clone(), m2.clone()]).unwrap();
    let (timebase, msgs) = parse_propagation_batch(&encoded).unwrap();
    assert!((timebase - 1700.5).abs() < 1e-6);
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0], m1);
    assert_eq!(msgs[1], m2);
    // Распарсенное сообщение всё ещё валидный LXMF.
    let parsed = parse(&msgs[0]).unwrap();
    assert_eq!(parsed.content, b"first");
}

#[test]
fn parse_propagation_batch_rejects_bad_shape() {
    // 3-элементный outer вместо 2 → BadPayloadShape.
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 3).unwrap();
    rmp::encode::write_f64(&mut buf, 1.0).unwrap();
    rmp::encode::write_array_len(&mut buf, 0).unwrap();
    rmp::encode::write_nil(&mut buf).unwrap();
    assert!(matches!(
        parse_propagation_batch(&buf),
        Err(LxmfError::BadPayloadShape)
    ));
}

#[test]
fn verify_fails_with_tampered_content() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());

    let mut wire = build(&alice, bob_dest, 1.0, b"original");
    let len = wire.len();
    wire[len - 1] ^= 0x01;
    let msg = parse(&wire).unwrap();
    assert!(matches!(
        verify(&msg, &alice.public(), &wire),
        Err(LxmfError::BadSignature)
    ));
}

// --- MSGR-EPHEMERAL E2: ttl wire roundtrip + forward-compat decode ---

#[test]
fn build_with_ttl_roundtrips_and_build_is_none() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());

    let w = build_with_ttl(&alice, bob_dest, 1.0, b"eph", Some(3600));
    assert_eq!(parse(&w).unwrap().ttl_secs, Some(3600));
    // verify покрывает signed_part (поля под подписью).
    let m = parse(&w).unwrap();
    verify(&m, &alice.public(), &w).unwrap();

    // build() (без ttl) и build_with_ttl(None)/Some(0) ⇒ None и
    // байт-идентичны (regression: signed_part==wire, пустой fields).
    let plain = build(&alice, bob_dest, 1.0, b"eph");
    assert_eq!(parse(&plain).unwrap().ttl_secs, None);
    assert_eq!(build_with_ttl(&alice, bob_dest, 1.0, b"eph", None), plain);
    assert_eq!(
        build_with_ttl(&alice, bob_dest, 1.0, b"eph", Some(0)),
        plain
    );
}

/// Хелпер: собрать payload `[ts,"",content,fields]` и завернуть в
/// dummy header (parse не верифицирует подпись).
fn wire_with_fields(content: &[u8], fields: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    rmp::encode::write_array_len(&mut payload, 4).unwrap();
    rmp::encode::write_f64(&mut payload, 1.0).unwrap();
    rmp::encode::write_bin(&mut payload, b"").unwrap();
    rmp::encode::write_bin(&mut payload, content).unwrap();
    payload.extend_from_slice(fields);
    let mut wire = vec![0u8; HEADER_LEN];
    wire.extend_from_slice(&payload);
    wire
}

#[test]
fn decode_ttl_zero_is_none() {
    // fields = {0xFD: {"min:ttl_s": 0}} → 0 трактуется как выкл.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 0).unwrap();
    assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().ttl_secs, None);
}

#[test]
fn decode_forward_compat_malformed_0xfd_and_unknown_keys() {
    // (a) 0xFD-значение не map (битьё/чужой клиент) → ttl None, parse OK.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_str(&mut f, "garbage-not-a-map").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.content, b"x"); // payload по-прежнему распарсен

    // (b) только чужие поля (FIELD_TELEMETRY=0x02 с bin) → None, не падает.
    let mut g = Vec::new();
    rmp::encode::write_map_len(&mut g, 1).unwrap();
    rmp::encode::write_uint(&mut g, 0x02).unwrap();
    rmp::encode::write_bin(&mut g, b"\x00\x01foreign").unwrap();
    assert_eq!(parse(&wire_with_fields(b"y", &g)).unwrap().ttl_secs, None);

    // (c) 0xFD map без "min:ttl_s" (другой min:-ключ) → None.
    let mut h = Vec::new();
    rmp::encode::write_map_len(&mut h, 1).unwrap();
    rmp::encode::write_uint(&mut h, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut h, 1).unwrap();
    rmp::encode::write_str(&mut h, "min:other").unwrap();
    rmp::encode::write_uint(&mut h, 42).unwrap();
    assert_eq!(parse(&wire_with_fields(b"z", &h)).unwrap().ttl_secs, None);
}

// --- MSGR-REPLY R1: reply snippet codec (roundtrip, cap, forward-compat) ---

#[test]
fn reply_roundtrip_cap_and_combo() {
    let a = PrivateIdentity::generate();
    let d = make_dest(&PrivateIdentity::generate().public());

    // reply-only roundtrip + signature покрывает поле.
    let w = build_with_fields(&a, d, 1.0, b"body", None, Some("quoted bit"));
    let m = parse(&w).unwrap();
    assert_eq!(m.reply_quote.as_deref(), Some("quoted bit"));
    assert_eq!(m.ttl_secs, None);
    verify(&m, &a.public(), &w).unwrap();

    // ttl + reply вместе.
    let w2 = build_with_fields(&a, d, 1.0, b"b", Some(3600), Some("q"));
    let m2 = parse(&w2).unwrap();
    assert_eq!(
        (m2.ttl_secs, m2.reply_quote.as_deref()),
        (Some(3600), Some("q"))
    );

    // char-safe cap: >120 символов → ровно 120 (не байт-срез UTF-8).
    let long: String = "д".repeat(300); // 2-байтные кодпоинты
    let wl = build_with_fields(&a, d, 1.0, b"b", None, Some(&long));
    let got = parse(&wl).unwrap().reply_quote.unwrap();
    assert_eq!(got.chars().count(), MAX_REPLY_CHARS);
    assert!(got.chars().all(|c| c == 'д')); // не порвали кодпоинт

    // None/пусто ⇒ байт-идентично build() (regression-safe).
    let plain = build(&a, d, 1.0, b"b");
    assert_eq!(build_with_fields(&a, d, 1.0, b"b", None, None), plain);
    assert_eq!(build_with_fields(&a, d, 1.0, b"b", None, Some("")), plain);
    assert_eq!(parse(&plain).unwrap().reply_quote, None);
}

#[test]
fn decode_reply_oversized_ignored_keeps_ttl() {
    // 0xFD = { "min:ttl_s": 7, "min:reply": <600-байтная строка> }.
    // Порядок-независимый decode: ttl извлекается, reply отвергается
    // (> MAX_REPLY_BYTES) — parse НЕ падает (forward-compat/DoS).
    let huge = "a".repeat(600);
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 7).unwrap();
    rmp::encode::write_str(&mut f, "min:reply").unwrap();
    rmp::encode::write_str(&mut f, &huge).unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.ttl_secs, Some(7), "ttl извлечён несмотря на битый reply");
    assert_eq!(m.reply_quote, None, "oversized reply отвергнут");

    // reply рядом с чужим inner-ключом → reply всё равно извлекается.
    let mut g = Vec::new();
    rmp::encode::write_map_len(&mut g, 1).unwrap();
    rmp::encode::write_uint(&mut g, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut g, 2).unwrap();
    rmp::encode::write_str(&mut g, "x:foreign").unwrap();
    rmp::encode::write_array_len(&mut g, 0).unwrap();
    rmp::encode::write_str(&mut g, "min:reply").unwrap();
    rmp::encode::write_str(&mut g, "ok").unwrap();
    assert_eq!(
        parse(&wire_with_fields(b"y", &g))
            .unwrap()
            .reply_quote
            .as_deref(),
        Some("ok"),
    );
}

#[test]
fn build_read_receipt_roundtrip_and_signed() {
    // MSGR-READ S1: read_to f64 → wire → parse → ts матчится; верифицируется.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let cursor_ts = 1_700_000_123.456;
    let w = build_read_receipt(&alice, bob_dest, 1.0, cursor_ts);
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    assert_eq!(m.read_to, Some(cursor_ts), "cursor дошёл");
    assert!(m.content.is_empty(), "read-receipt без контента");
    assert!(m.title.is_empty(), "read-receipt без title");
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.reply_quote, None);
    assert!(m.image.is_none() && m.files.is_empty());
}

#[test]
fn read_to_decoded_alongside_ttl_and_reply_any_order() {
    // 0xFD = { min:read_to: f64, min:ttl_s: 3, min:reply: "hi" }
    // в произвольном порядке — все три извлекаются (forward-compat).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 3).unwrap();
    rmp::encode::write_str(&mut f, "min:read_to").unwrap();
    rmp::encode::write_f64(&mut f, 42.5).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 3).unwrap();
    rmp::encode::write_str(&mut f, "min:reply").unwrap();
    rmp::encode::write_str(&mut f, "hi").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.read_to, Some(42.5));
    assert_eq!(m.ttl_secs, Some(3));
    assert_eq!(m.reply_quote.as_deref(), Some("hi"));
}

#[test]
fn read_to_wrong_type_ignored_does_not_break_parse() {
    // min:read_to с не-f64 значением (str) ⇒ read_to=None, parse не падает
    // (forward-compat). Соседний ttl всё ещё извлечён.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 7).unwrap();
    rmp::encode::write_str(&mut f, "min:read_to").unwrap();
    rmp::encode::write_str(&mut f, "not-a-float").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.ttl_secs, Some(7));
    assert_eq!(m.read_to, None, "wrong-type read_to молча игнорируется");
}

#[test]
fn build_without_read_to_is_byte_identical_to_pre_read_to() {
    // Regression: read_to=None путь — bytes без MIN_READ_TO_KEY
    // (build/build_with_ttl/reply остаются байт-идентичны прежним).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let plain = build(&alice, bob_dest, 1.0, b"hello");
    assert!(!plain.windows(11).any(|w| w == b"min:read_to"));
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hello", Some(60));
    assert!(!with_ttl.windows(11).any(|w| w == b"min:read_to"));
}

// --- MSGR-REACT S1: emoji-реакции через парные min:react_t/_e ---

#[test]
fn build_reaction_roundtrip_and_signed() {
    // Roundtrip + Ed25519-verify: target_ts И emoji дошли в reaction.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let target_ts = 1_700_000_123.456;
    let w = build_reaction(&alice, bob_dest, 1.0, target_ts, "👍");
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    let r = m.reaction.expect("reaction присутствует");
    assert!((r.target_ts - target_ts).abs() < 1e-9, "ts матчится");
    assert_eq!(r.emoji, "👍");
    assert!(m.content.is_empty() && m.title.is_empty());
    // Не задевает другие поля.
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.reply_quote, None);
    assert_eq!(m.read_to, None);
}

#[test]
fn build_reaction_unreact_preserves_empty_emoji() {
    // emoji="" = семантический unreact (явно снято) — пара ключей
    // всё равно отправлена; reaction.emoji=="" различает «нет»
    // (reaction=None) от «снято» (reaction=Some{e:""}).
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let w = build_reaction(&alice, bob_dest, 1.0, 42.5, "");
    let r = parse(&w)
        .unwrap()
        .reaction
        .expect("парные ключи отправлены");
    assert_eq!(r.target_ts, 42.5);
    assert_eq!(r.emoji, "", "пустая ⇒ unreact-семантика сохранена");
}

#[test]
fn reaction_decoded_alongside_other_min_fields_any_order() {
    // 0xFD с произвольным порядком ttl/reply/read_to/react_t/react_e —
    // forward-compat: все поля извлекаются.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 5).unwrap();
    rmp::encode::write_str(&mut f, "min:react_e").unwrap();
    rmp::encode::write_str(&mut f, "❤️").unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 3).unwrap();
    rmp::encode::write_str(&mut f, "min:react_t").unwrap();
    rmp::encode::write_f64(&mut f, 100.25).unwrap();
    rmp::encode::write_str(&mut f, "min:read_to").unwrap();
    rmp::encode::write_f64(&mut f, 50.0).unwrap();
    rmp::encode::write_str(&mut f, "min:reply").unwrap();
    rmp::encode::write_str(&mut f, "hi").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.ttl_secs, Some(3));
    assert_eq!(m.reply_quote.as_deref(), Some("hi"));
    assert_eq!(m.read_to, Some(50.0));
    let r = m.reaction.expect("react собран из пары в произв. порядке");
    assert_eq!(r.target_ts, 100.25);
    assert_eq!(r.emoji, "❤️");
}

#[test]
fn reaction_atomic_pair_partial_keys_ignored() {
    // Только react_t (без react_e) ⇒ reaction=None (атомарность пары).
    // Только react_e (без react_t) ⇒ тоже None.
    // Любой невалидный тип у одного ⇒ оба ⇒ None.
    let mk = |single_key: &str, encode: &dyn Fn(&mut Vec<u8>)| {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, single_key).unwrap();
        encode(&mut f);
        wire_with_fields(b"x", &f)
    };
    let only_ts = mk("min:react_t", &|b| {
        rmp::encode::write_f64(b, 1.5).unwrap();
    });
    assert!(parse(&only_ts).unwrap().reaction.is_none(), "ts без e");
    let only_e = mk("min:react_e", &|b| {
        rmp::encode::write_str(b, "👍").unwrap();
    });
    assert!(parse(&only_e).unwrap().reaction.is_none(), "e без ts");

    // wrong-type react_t (str вместо f64) — пара невалидна.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:react_t").unwrap();
    rmp::encode::write_str(&mut f, "not-float").unwrap();
    rmp::encode::write_str(&mut f, "min:react_e").unwrap();
    rmp::encode::write_str(&mut f, "👍").unwrap();
    assert!(parse(&wire_with_fields(b"x", &f))
        .unwrap()
        .reaction
        .is_none());
}

#[test]
fn reaction_emoji_oversized_dropped_pair_invalid() {
    // emoji-строка длиннее MAX_REACT_EMOJI_BYTES (declared span gate) ⇒
    // emoji=None ⇒ пара невалидна ⇒ reaction=None. Adversarial-DoS-резист.
    let huge = "x".repeat(1024);
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:react_t").unwrap();
    rmp::encode::write_f64(&mut f, 1.0).unwrap();
    rmp::encode::write_str(&mut f, "min:react_e").unwrap();
    rmp::encode::write_str(&mut f, &huge).unwrap();
    assert!(parse(&wire_with_fields(b"x", &f))
        .unwrap()
        .reaction
        .is_none());
}

#[test]
fn reaction_non_finite_ts_dropped() {
    // NaN/Inf target_ts ⇒ reaction=None (несравнимо с lxmf_timestamp_f64
    // cursor; explicit finite-guard в extract).
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:react_t").unwrap();
        rmp::encode::write_f64(&mut f, bad).unwrap();
        rmp::encode::write_str(&mut f, "min:react_e").unwrap();
        rmp::encode::write_str(&mut f, "👍").unwrap();
        assert!(parse(&wire_with_fields(b"x", &f))
            .unwrap()
            .reaction
            .is_none());
    }
}

#[test]
fn build_without_reaction_is_byte_identical_to_pre_react() {
    // Regression: react=None путь — bytes без react-ключей. build/
    // build_with_ttl/reply/read_receipt остаются байт-идентичны прежним.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let plain = build(&alice, bob_dest, 1.0, b"hello");
    assert!(!plain
        .windows(12)
        .any(|w| w == b"min:react_t" || w == b"min:react_e"));
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hello", Some(60));
    assert!(!with_ttl
        .windows(12)
        .any(|w| w == b"min:react_t" || w == b"min:react_e"));
    let receipt = build_read_receipt(&alice, bob_dest, 1.0, 42.0);
    assert!(!receipt
        .windows(12)
        .any(|w| w == b"min:react_t" || w == b"min:react_e"));
}

// --- MSGR-CHANNEL C-S1: min:channel wire-extension ---

#[test]
fn build_channel_post_roundtrips_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let roster_id_hex = "aabbccddeeff00112233445566778899";
    let w = build_channel_post(&alice, bob_dest, 1.0, b"hello channel", roster_id_hex);
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    assert_eq!(m.channel_id.as_deref(), Some(roster_id_hex));
    assert_eq!(m.content, b"hello channel");
    // Не задевает другие поля.
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.reply_quote, None);
    assert_eq!(m.read_to, None);
    assert!(m.reaction.is_none());
}

#[test]
fn build_without_channel_id_is_byte_identical_to_pre_channel() {
    // Regression: channel=None путь — bytes без min:channel ключа.
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    assert!(!plain.windows(11).any(|w| w == b"min:channel"));
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    assert!(!with_ttl.windows(11).any(|w| w == b"min:channel"));
    let receipt = build_read_receipt(&alice, bob_dest, 1.0, 42.0);
    assert!(!receipt.windows(11).any(|w| w == b"min:channel"));
    let react = build_reaction(&alice, bob_dest, 1.0, 5.0, "👍");
    assert!(!react.windows(11).any(|w| w == b"min:channel"));
}

#[test]
fn channel_id_invalid_length_dropped_at_decode() {
    // Слишком короткий hex — decoder возвращает channel_id=None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:channel").unwrap();
    rmp::encode::write_str(&mut f, "abc123").unwrap(); // 6 chars
    assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().channel_id, None);
}

#[test]
fn channel_id_non_hex_chars_dropped_at_decode() {
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:channel").unwrap();
    rmp::encode::write_str(&mut f, "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap(); // 32 не-hex
    assert_eq!(parse(&wire_with_fields(b"x", &f)).unwrap().channel_id, None);
}

#[test]
fn channel_id_invalid_input_to_encode_drops_silently() {
    // sender передал bad hex → encoder dropнул поле (НЕ panic'нет).
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let bad = "not-hex-at-all-1234567890123456"; // 32 char но не hex
    let w = build_channel_post(&alice, bob_dest, 1.0, b"x", bad);
    let m = parse(&w).unwrap();
    assert_eq!(
        m.channel_id, None,
        "невалидный hex отбрасывается encoder'ом"
    );
    // Wire НЕ содержит min:channel (поле полностью отсутствует).
    assert!(!w.windows(11).any(|w| w == b"min:channel"));
}

// --- MSGR-EDITDEL B2: edit/delete wire ---

#[test]
fn build_edit_message_roundtrips_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let target = 1_700_000_123.5;
    let w = build_edit_message(&alice, bob_dest, 1.0, target, "исправлено");
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    let e = m.edit_ref.expect("edit_ref present");
    assert!((e.target_ts - target).abs() < 1e-9);
    assert_eq!(e.new_content, "исправлено");
    assert!(m.content.is_empty() && m.title.is_empty(), "meta-msg");
    assert!(m.delete_target_ts.is_none(), "edit ≠ delete");
    // Не задевает другие поля.
    assert_eq!(m.ttl_secs, None);
    assert_eq!(m.reply_quote, None);
    assert_eq!(m.read_to, None);
    assert!(m.reaction.is_none());
    assert_eq!(m.channel_id, None);
}

#[test]
fn build_delete_message_roundtrips_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let target = 42.0;
    let w = build_delete_message(&alice, bob_dest, 2.0, target);
    let m = parse(&w).unwrap();
    assert!(verify(&m, &alice.public(), &w).is_ok());
    assert_eq!(m.delete_target_ts, Some(target));
    assert!(m.edit_ref.is_none(), "delete ≠ edit (no pair)");
    assert!(m.content.is_empty() && m.title.is_empty());
}

#[test]
fn build_without_edit_delete_is_byte_identical_to_pre_editdel() {
    // Regression: edit_ref+delete_target=None → bytes без новых ключей.
    let alice = PrivateIdentity::generate();
    let bob_dest = make_dest(&PrivateIdentity::generate().public());
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    assert!(!plain
        .windows(10)
        .any(|w| w == b"min:edit_t" || w == b"min:edit_c" || w == b"min:del_t"));
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    assert!(!with_ttl.windows(10).any(|w| w == b"min:edit_t"));
    let react = build_reaction(&alice, bob_dest, 1.0, 5.0, "👍");
    assert!(!react.windows(9).any(|w| w == b"min:del_t"));
}

#[test]
fn edit_pair_partial_keys_dropped_atomic() {
    // Только min:edit_t без min:edit_c ⇒ edit_ref=None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:edit_t").unwrap();
    rmp::encode::write_f64(&mut f, 1.0).unwrap();
    assert!(parse(&wire_with_fields(b"x", &f))
        .unwrap()
        .edit_ref
        .is_none());

    // Только min:edit_c — тоже невалидно.
    let mut g = Vec::new();
    rmp::encode::write_map_len(&mut g, 1).unwrap();
    rmp::encode::write_uint(&mut g, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut g, 1).unwrap();
    rmp::encode::write_str(&mut g, "min:edit_c").unwrap();
    rmp::encode::write_str(&mut g, "orphan").unwrap();
    assert!(parse(&wire_with_fields(b"x", &g))
        .unwrap()
        .edit_ref
        .is_none());
}

#[test]
fn edit_oversized_content_dropped_at_decode() {
    // 8193 байт > MAX_EDIT_CONTENT_BYTES=8192 ⇒ content=None ⇒ pair invalid.
    let huge = "a".repeat((MAX_EDIT_CONTENT_BYTES + 1) as usize);
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:edit_t").unwrap();
    rmp::encode::write_f64(&mut f, 1.0).unwrap();
    rmp::encode::write_str(&mut f, "min:edit_c").unwrap();
    rmp::encode::write_str(&mut f, &huge).unwrap();
    assert!(parse(&wire_with_fields(b"x", &f))
        .unwrap()
        .edit_ref
        .is_none());
}

#[test]
fn delete_non_finite_ts_dropped() {
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_str(&mut f, "min:del_t").unwrap();
        rmp::encode::write_f64(&mut f, bad).unwrap();
        assert!(parse(&wire_with_fields(b"x", &f))
            .unwrap()
            .delete_target_ts
            .is_none());
    }
}

#[test]
fn channel_id_decoded_alongside_other_min_fields_any_order() {
    let rid = "0123456789abcdef0123456789abcdef";
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 3).unwrap();
    // Произвольный порядок: channel перед ttl и reply.
    rmp::encode::write_str(&mut f, "min:channel").unwrap();
    rmp::encode::write_str(&mut f, rid).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 60).unwrap();
    rmp::encode::write_str(&mut f, "min:reply").unwrap();
    rmp::encode::write_str(&mut f, "q").unwrap();
    let m = parse(&wire_with_fields(b"x", &f)).unwrap();
    assert_eq!(m.channel_id.as_deref(), Some(rid));
    assert_eq!(m.ttl_secs, Some(60));
    assert_eq!(m.reply_quote.as_deref(), Some("q"));
}

// --- GROUP-leave/remove-wire: min:rost_leave + min:rost_rem_r/_m ---

fn roster_id_hex() -> String {
    "0123456789abcdef0123456789abcdef".to_string()
}
fn member_identity_hex() -> String {
    // 128 char hex.
    "00112233445566778899aabbccddeeff\
     00112233445566778899aabbccddeeff\
     00112233445566778899aabbccddeeff\
     00112233445566778899aabbccddeeff"
        .to_string()
}

#[test]
fn build_roster_leave_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let rid = roster_id_hex();
    let w = build_roster_leave(&alice, bob_dest, 1.0, &rid);
    let m = parse(&w).expect("parse leave");
    assert_eq!(m.roster_leave.as_deref(), Some(rid.as_str()));
    assert!(m.title.is_empty() && m.content.is_empty());
    // SEC-5 surface: meta-only.
    assert!(m.roster_remove.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn build_roster_remove_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let rid = roster_id_hex();
    let mid = member_identity_hex();
    let w = build_roster_remove(&alice, bob_dest, 1.0, &rid, &mid);
    let m = parse(&w).expect("parse remove");
    let r = m.roster_remove.clone().expect("roster_remove present");
    assert_eq!(r.roster_id_hex, rid);
    assert_eq!(r.member_identity_hex, mid);
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(m.roster_leave.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn no_roster_keys_byte_identical_to_pre_carry() {
    // Regression: build_with_ttl без rost_* должен оставить wire
    // байт-идентичным к билду до carry.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let wire_with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    // Wire НЕ содержит min:rost_leave / min:rost_rem_r/_m.
    assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_leave"));
    assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_rem_r"));
    assert!(!wire_with_ttl.windows(14).any(|w| w == b"min:rost_rem_m"));
}

#[test]
fn roster_remove_atomic_pair_missing_one_key_ignored() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    // Сконструируем wire с ОДНИМ rost_rem_r без rost_rem_m.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:rost_rem_r").unwrap();
    rmp::encode::write_str(&mut f, &roster_id_hex()).unwrap();
    // Используем существующий wire-helper из tests-mod.
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    // Atomic pair: одного ключа недостаточно — поле игнорируется.
    assert!(m.roster_remove.is_none());
    let _ = alice;
    let _ = bob_dest;
}

#[test]
fn roster_leave_invalid_hex_length_ignored() {
    let alice = PrivateIdentity::generate();
    let _ = alice;
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:rost_leave").unwrap();
    // Кривая длина (4 hex вместо 32).
    rmp::encode::write_str(&mut f, "abcd").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.roster_leave.is_none());
}

// --- ONBOARD-3 join-wire: min:rost_join (+ парный min:channel) ---

#[test]
fn build_roster_join_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let owner_dest = [3u8; DESTINATION_LEN];
    let rid = roster_id_hex();
    let sig = [0x5Au8; ROSTER_JOIN_SIG_LEN];
    let w = build_roster_join(&alice, owner_dest, 1.0, &rid, &sig);
    let m = parse(&w).expect("parse join");
    assert_eq!(m.roster_join_sig, Some(sig), "подпись доезжает целиком");
    assert_eq!(
        m.channel_id.as_deref(),
        Some(rid.as_str()),
        "roster_id едет парным min:channel — на нём же держится скип inbox'а",
    );
    assert!(m.title.is_empty() && m.content.is_empty());
    // SEC-5 surface: соседние roster-поля не выписаны.
    assert!(m.roster_leave.is_none());
    assert!(m.roster_remove.is_none());
    assert!(m.relayed_from.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// Контроль к предыдущей руке: сборщик БЕЗ join-подписи не выписывает ключ
/// вовсе. Без него «поле пришло» не отличить от «поле выписывается всегда».
#[test]
fn channel_post_carries_no_join_key() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let rid = roster_id_hex();
    let w = build_channel_post(&alice, bob_dest, 1.0, b"post", &rid);
    let m = parse(&w).expect("parse post");
    assert_eq!(m.channel_id.as_deref(), Some(rid.as_str()));
    assert!(m.roster_join_sig.is_none());
    assert!(!w.windows(13).any(|c| c == b"min:rost_join"));
}

/// Одинокая подпись без channel-метки адресует ноль roster'ов. Encode такую
/// пару не выписывает вовсе — проверяем по БАЙТАМ провода, а не по разбору:
/// разбор молчаливо игнорирует и то, что всё-таки уехало.
#[test]
fn join_sig_without_channel_tag_is_not_written() {
    let alice = PrivateIdentity::generate();
    let owner_dest = [3u8; DESTINATION_LEN];
    let sig = [0x5Au8; ROSTER_JOIN_SIG_LEN];
    // Тот же сборщик, но с заведомо невалидной channel-меткой: encode её
    // отфильтрует, и подпись обязана уйти следом.
    let w = build_roster_join(&alice, owner_dest, 1.0, "не-hex", &sig);
    assert!(
        !w.windows(13).any(|c| c == b"min:rost_join"),
        "без валидного min:channel подпись на провод не идёт",
    );
    let m = parse(&w).expect("parse");
    assert!(m.roster_join_sig.is_none());
    assert!(m.channel_id.is_none());
}

/// Forward-compat: чужая длина подписи ⇒ поле игнорируется, parse не падает.
/// Одновременно это страж паники на несовпадающей длине.
#[test]
fn join_sig_of_wrong_length_ignored() {
    for len in [0usize, 32, 63, 65, 128] {
        let mut f = Vec::new();
        rmp::encode::write_map_len(&mut f, 1).unwrap();
        rmp::encode::write_uint(&mut f, 0xFD).unwrap();
        rmp::encode::write_map_len(&mut f, 2).unwrap();
        rmp::encode::write_str(&mut f, "min:channel").unwrap();
        rmp::encode::write_str(&mut f, &roster_id_hex()).unwrap();
        rmp::encode::write_str(&mut f, "min:rost_join").unwrap();
        rmp::encode::write_bin(&mut f, &vec![0x11u8; len]).unwrap();
        let wire = wire_with_fields(b"", &f);
        let m = parse(&wire).expect("parse");
        assert!(
            m.roster_join_sig.is_none(),
            "длина {len} принята, а должна быть отвергнута",
        );
        // Парная channel-метка при этом уцелела — игнорируется ровно поле.
        assert!(
            m.channel_id.is_some(),
            "длина {len}: channel-метка потеряна"
        );
    }
}

// --- GROUP-FS F3: KeyPackage exchange (min:kp_req / min:kp_resp) ---

#[test]
fn build_kp_request_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let w = build_kp_request(&alice, bob_dest, 1.5);
    let m = parse(&w).expect("parse kp_req");
    assert!(m.kp_request, "kp_request marker должен быть true");
    assert!(m.kp_response.is_none(), "kp_response не выписан");
    assert!(m.title.is_empty() && m.content.is_empty());
    // SEC-5 surface: ни одно из меток ttl/reply/typing/etc. не set.
    assert_eq!(m.ttl_secs, None);
    assert!(!m.typing);
    assert!(m.roster_leave.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn build_kp_response_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    // Opaque KP-bytes (proxy for tls_codec(KeyPackage)). Реальный KP
    // ~500B; здесь используем неmagic-bytes 256B + sentinels.
    let kp: Vec<u8> = (0..256u32).map(|i| (i ^ 0xA5) as u8).collect();
    let w = build_kp_response(&alice, bob_dest, 2.0, &kp);
    let m = parse(&w).expect("parse kp_resp");
    assert!(!m.kp_request, "request marker не set");
    assert_eq!(m.kp_response.as_deref(), Some(kp.as_slice()));
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn kp_response_oversize_dropped_at_encode() {
    // Sender путь: KP длиннее MAX_KP_RESP_BYTES молча НЕ выписывается
    // в wire (force-Resource-path semantic). Receiver видит «нет поля».
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_KP_RESP_BYTES as usize) + 1];
    let w = build_kp_response(&alice, bob_dest, 1.0, &huge);
    let m = parse(&w).expect("parse");
    assert!(
        m.kp_response.is_none(),
        "oversize KP не должен попадать в wire"
    );
    // Wire НЕ содержит ключ — meta_count=0 ⇒ всё ещё валидная LXMF.
    assert!(!w.windows(11).any(|w| w == b"min:kp_resp"));
}

#[test]
fn kp_response_oversize_dropped_at_decode() {
    // Receiver: даже если злонамеренный sender проигнорировал cap и
    // выписал больший blob — receiver его игнорирует (DoS-резист).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
    // Превышение cap'а ровно на 1 байт.
    let huge: Vec<u8> = vec![0u8; (MAX_KP_RESP_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не должен падать на adversarial blob");
    assert!(m.kp_response.is_none(), "receiver dropнул oversize KP");
}

#[test]
fn kp_response_at_cap_accepted() {
    // Boundary: ровно MAX_KP_RESP_BYTES — принимается. Это запинивает
    // cap'у в decode-инварианте.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let kp: Vec<u8> = vec![0x42; MAX_KP_RESP_BYTES as usize];
    let w = build_kp_response(&alice, bob_dest, 1.0, &kp);
    let m = parse(&w).expect("parse");
    assert_eq!(m.kp_response.as_deref(), Some(kp.as_slice()));
}

#[test]
fn no_kp_keys_byte_identical_to_pre_f3() {
    // Regression: все прежние builders без kp_* должны оставлять wire
    // байт-идентичным к билду до F3. Проверяем 4 ключевых: build,
    // build_with_ttl, build_with_fields, build_typing.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    let with_reply = build_with_fields(&alice, bob_dest, 1.0, b"hi", None, Some("q"));
    let typing = build_typing(&alice, bob_dest, 1.0);
    for w in [&plain, &with_ttl, &with_reply, &typing] {
        assert!(
            !w.windows(10)
                .any(|s| s == b"min:kp_req" || s == b"min:kp_res"),
            "wire не должен содержать kp_* ключи"
        );
    }
}

// --- SCRSEC-2: min:noss (screen-policy A) + min:ss_taken (уведомление) ---

#[test]
fn build_screen_policy_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    for want in [true, false] {
        let w = build_screen_policy(&alice, bob_dest, 1.0, want, false);
        let m = parse(&w).expect("parse screen_policy");
        assert_eq!(m.noss, Some(want));
        assert!(m.title.is_empty() && m.content.is_empty());
        // SEC-5 surface: meta-only, не задеваем соседние маркеры.
        assert!(!m.ss_taken && !m.typing);
        verify(&m, &alice.public(), &w).expect("verify signature");
    }
}

// --- MSGR-PROFILE (единица 16): min:avatar, микро-аватар по сети ---

/// РУКА «ПОСЛЕ»: аватар в пределах потолка доезжает байт-в-байт.
#[test]
fn avatar_roundtrip_within_cap() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let webp: Vec<u8> = (0..MAX_AVATAR_BYTES as u8).collect();
    let w = build_avatar(&alice, bob_dest, 1.0, &webp);
    let m = parse(&w).expect("parse avatar");
    assert_eq!(m.avatar.as_deref(), Some(webp.as_slice()));
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// ПРИЁМНЫЙ КАП: на байт длиннее потолка — аватара нет вовсе. Не обрезаем:
/// обрезанный WebP это битая картинка, а не маленькая.
#[test]
fn avatar_over_the_cap_is_dropped_not_truncated() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let too_big = vec![7u8; MAX_AVATAR_BYTES + 1];
    let w = build_avatar(&alice, bob_dest, 1.0, &too_big);
    let m = parse(&w).expect("parse");
    assert_eq!(m.avatar, None, "перебор потолка ⇒ поля нет");
    assert!(
        !w.windows(10).any(|s| s == b"min:avatar"),
        "и на провод такой аватар не выписывается"
    );
}

/// КОНТРОЛЬ: ключ не протекает в соседние пакеты, а пустой аватар — не
/// аватар (иначе «фото есть, но нулевой длины» стало бы отдельным
/// состоянием, которое нечем отличить от «фото нет»).
#[test]
fn control_avatar_key_absent_elsewhere_and_empty_is_none() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    for w in [
        build(&alice, bob_dest, 1.0, b"hi"),
        build_typing(&alice, bob_dest, 1.0),
        build_screen_policy(&alice, bob_dest, 1.0, true, true),
    ] {
        assert!(!w.windows(10).any(|s| s == b"min:avatar"));
        assert_eq!(parse(&w).expect("parse").avatar, None);
    }
    let empty = build_avatar(&alice, bob_dest, 1.0, &[]);
    assert_eq!(parse(&empty).expect("parse").avatar, None);
}

// --- FWD-POLICY (единица 15): min:nofwd в том же policy-сообщении ---

/// РУКА «ПОСЛЕ»: оба флага политики доезжают независимо друг от друга.
/// Четыре комбинации, чтобы «доехало» не спуталось с «совпало».
#[test]
fn policy_carries_both_flags_independently() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    for noss in [true, false] {
        for nofwd in [true, false] {
            let w = build_screen_policy(&alice, bob_dest, 1.0, noss, nofwd);
            let m = parse(&w).expect("parse policy");
            assert_eq!(m.noss, Some(noss), "screen-policy испорчена");
            assert_eq!(m.nofwd, Some(nofwd), "forward-policy испорчена");
            assert!(m.title.is_empty() && m.content.is_empty());
            verify(&m, &alice.public(), &w).expect("verify signature");
        }
    }
}

/// РУКА «ДО»: пакет старого клиента — тот же policy БЕЗ ключа `min:nofwd`
/// (ровно то, что собирал прежний builder: `nofwd` по умолчанию `None`).
/// Читается как «не просил», а не как «просил false» и не как ошибка.
#[test]
fn arm_before_policy_without_the_key_reads_as_not_asked() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let payload = encode_payload(EncodePayloadArgs {
        timestamp: 1.0,
        noss: Some(true),
        ..Default::default()
    });
    let w = assemble_signed_wire(&alice, bob_dest, &payload);
    assert!(
        !w.windows(9).any(|s| s == b"min:nofwd"),
        "рука «до» обязана быть без нового ключа — иначе она не «до»"
    );
    let m = parse(&w).expect("parse old policy");
    assert_eq!(m.noss, Some(true), "старый флаг читается как раньше");
    assert_eq!(m.nofwd, None, "нового ключа не было ⇒ None");
}

/// КОНТРОЛЬ: новый ключ не появляется в пакетах, которые его не несут —
/// обычное сообщение, typing и уведомление о скриншоте остаются прежними
/// (mirror `no_kp_keys_byte_identical_to_pre_f3`).
#[test]
fn control_nofwd_key_absent_from_other_builders() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let typing = build_typing(&alice, bob_dest, 1.0);
    let ss = build_screenshot_taken(&alice, bob_dest, 1.0);
    for w in [&plain, &typing, &ss] {
        assert!(
            !w.windows(9).any(|s| s == b"min:nofwd"),
            "ключ политики не должен протекать в чужие пакеты"
        );
        assert_eq!(parse(w).expect("parse").nofwd, None);
    }
}

#[test]
fn build_screenshot_taken_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let w = build_screenshot_taken(&alice, bob_dest, 1.0);
    let m = parse(&w).expect("parse screenshot_taken");
    assert!(m.ss_taken);
    assert_eq!(m.noss, None);
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

#[test]
fn no_scrsec_keys_byte_identical() {
    // Regression: builders без scrsec не содержат min:noss / min:ss_taken
    // ⇒ wire байт-идентичен прежнему (append-в-конце meta-map).
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    let typing = build_typing(&alice, bob_dest, 1.0);
    for w in [&plain, &with_ttl, &typing] {
        assert!(!w.windows(8).any(|s| s == b"min:noss"));
        assert!(!w.windows(11).any(|s| s == b"min:ss_take"));
    }
}

#[test]
fn scrsec_forward_compat_non_bool_ignored() {
    // Чужой клиент с min:noss=str / min:ss_taken=str ⇒ noss=None,
    // ss_taken=false (parse не падает, forward-compat).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:noss").unwrap();
    rmp::encode::write_str(&mut f, "yes").unwrap();
    rmp::encode::write_str(&mut f, "min:ss_taken").unwrap();
    rmp::encode::write_str(&mut f, "yes").unwrap();
    let m = parse(&wire_with_fields(b"", &f)).expect("parse");
    assert_eq!(m.noss, None);
    assert!(!m.ss_taken);
}

#[test]
fn scrsec_coexists_with_other_min_fields_any_order() {
    // Адверсариальный wire: min:ttl_s + min:noss(false) в произвольном
    // порядке (parse порядок-независим). Оба извлекаются.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:noss").unwrap();
    rmp::encode::write_bool(&mut f, false).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 60).unwrap();
    let m = parse(&wire_with_fields(b"", &f)).expect("parse");
    assert_eq!(m.ttl_secs, Some(60));
    assert_eq!(m.noss, Some(false));
}

#[test]
fn kp_keys_coexist_with_other_min_fields_any_order() {
    // Адверсариальный wire: 0xFD с min:ttl_s + min:kp_req + min:kp_resp
    // в произвольном порядке (parse порядок-независим). Все три
    // должны быть извлечены.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 3).unwrap();
    // Намеренно «неправильный» порядок: kp_resp → ttl → kp_req.
    let kp_bytes = b"opaque-keypackage-bytes-here";
    rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
    rmp::encode::write_bin(&mut f, kp_bytes).unwrap();
    rmp::encode::write_str(&mut f, "min:ttl_s").unwrap();
    rmp::encode::write_uint(&mut f, 60).unwrap();
    rmp::encode::write_str(&mut f, "min:kp_req").unwrap();
    rmp::encode::write_bool(&mut f, true).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert_eq!(m.ttl_secs, Some(60));
    assert!(m.kp_request);
    assert_eq!(m.kp_response.as_deref(), Some(kp_bytes.as_slice()));
}

#[test]
fn kp_request_wrong_type_ignored() {
    // Forward-compat: чужой клиент с min:kp_req=str ⇒ kp_request=false.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:kp_req").unwrap();
    rmp::encode::write_str(&mut f, "yes").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(!m.kp_request);
}

#[test]
fn kp_response_wrong_type_ignored() {
    // min:kp_resp = str (а не bin) ⇒ parse не падает, поле дропается.
    // (read_bin_or_str технически принимает str, но это OK — главное
    // что parse не падает на adversarial типе).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
    // Целое вместо bin ⇒ форвард-компат drop.
    rmp::encode::write_uint(&mut f, 42).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.kp_response.is_none());
}

// --- GROUP-FS F4: MLS Welcome (min:mls_welcome) ---

#[test]
fn build_mls_welcome_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    // Proxy для tls_codec Welcome bytes; реальный размер ~1.5-2.5KB
    // тестируется golden в min-node/tests/group_first_welcome_e2e.rs.
    let welcome: Vec<u8> = (0..1024u32).map(|i| (i ^ 0xC3) as u8).collect();
    let w = build_mls_welcome(&alice, bob_dest, 3.0, &welcome).expect("fits the cap");
    let m = parse(&w).expect("parse welcome");
    assert_eq!(m.mls_welcome.as_deref(), Some(welcome.as_slice()));
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(!m.kp_request);
    assert!(m.kp_response.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: этот тест ПЕРЕВЁРНУТ. До 2026-09-21 он
/// звался `welcome_oversize_dropped_at_encode` и требовал, чтобы Welcome за
/// cap'ом молча не попадал в wire — то есть фиксировал как ожидаемое ровно то
/// поведение, из-за которого группа переставала принимать людей, никому об
/// этом не сказав. Требование теперь другое: **названный отказ**.
#[test]
fn welcome_oversize_is_refused_at_build() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_CARRIED_BYTES as usize) + 1];
    let err = build_mls_welcome(&alice, bob_dest, 1.0, &huge).expect_err("must refuse");
    assert_eq!(
        err,
        GroupMetaTooLarge::Welcome {
            len: (MAX_WELCOME_CARRIED_BYTES as usize) + 1,
            cap: MAX_WELCOME_CARRIED_BYTES,
        },
        "отказ обязан называть и длину, и cap: без них отправителю нечего показать"
    );
    // Ровно на потолке — проходит: граница названа, а не «где-то там».
    build_mls_welcome(&alice, bob_dest, 1.0, &huge[..huge.len() - 1])
        .expect("ровно на потолке сборщик обязан выписывать");
}

#[test]
fn welcome_oversize_dropped_at_decode() {
    // Adversarial: sender проигнорировал cap ⇒ receiver всё равно дропает.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не должен падать");
    assert!(m.mls_welcome.is_none());
}

#[test]
fn welcome_at_cap_accepted() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let w_bytes: Vec<u8> = vec![0x77; MAX_WELCOME_BYTES as usize];
    let w = build_mls_welcome(&alice, bob_dest, 1.0, &w_bytes).expect("fits the cap");
    let m = parse(&w).expect("parse");
    assert_eq!(m.mls_welcome.as_deref(), Some(w_bytes.as_slice()));
}

#[test]
fn no_welcome_key_byte_identical_to_pre_f4() {
    // Regression: все прежние builders без mls_welcome остаются byte-id.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    let kp_req = build_kp_request(&alice, bob_dest, 1.0);
    let kp_resp = build_kp_response(&alice, bob_dest, 1.0, b"opaque-kp");
    for w in [&plain, &with_ttl, &kp_req, &kp_resp] {
        assert!(
            !w.windows(15).any(|s| s == b"min:mls_welcome"),
            "wire НЕ должен содержать min:mls_welcome"
        );
    }
}

#[test]
fn welcome_coexists_with_kp_resp() {
    // Адверсариально: 0xFD с min:kp_resp + min:mls_welcome одновременно
    // (нелогичный, но wire-валидный сценарий). Parser извлекает оба.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    let kp_bytes = b"kp";
    let welcome_bytes = b"welcome-blob";
    rmp::encode::write_str(&mut f, "min:kp_resp").unwrap();
    rmp::encode::write_bin(&mut f, kp_bytes).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    rmp::encode::write_bin(&mut f, welcome_bytes).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert_eq!(m.kp_response.as_deref(), Some(kp_bytes.as_slice()));
    assert_eq!(m.mls_welcome.as_deref(), Some(welcome_bytes.as_slice()));
}

// --- GROUP-FS F6 S1: MLS Commit (min:mls_commit) ---

#[test]
fn build_mls_commit_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    // Proxy для tls_codec Commit bytes; real-MLS golden — в
    // min-node/tests/commit_lxmf_golden.rs.
    let commit: Vec<u8> = (0..768u32).map(|i| (i ^ 0xA5) as u8).collect();
    let w = build_mls_commit(&alice, bob_dest, 5.0, &commit).expect("fits the cap");
    let m = parse(&w).expect("parse commit");
    assert_eq!(m.mls_commit.as_deref(), Some(commit.as_slice()));
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(m.mls_welcome.is_none());
    assert!(m.group_msg.is_none());
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// Зеркало [`welcome_oversize_is_refused_at_build`] для Commit'а; тот же
/// переворот требования (`commit_oversize_dropped_at_encode` до 2026-09-21).
#[test]
fn commit_oversize_is_refused_at_build() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_COMMIT_CARRIED_BYTES as usize) + 1];
    let err = build_mls_commit(&alice, bob_dest, 1.0, &huge).expect_err("must refuse");
    assert_eq!(
        err,
        GroupMetaTooLarge::Commit {
            len: (MAX_COMMIT_CARRIED_BYTES as usize) + 1,
            cap: MAX_COMMIT_CARRIED_BYTES,
        },
    );
    build_mls_commit(&alice, bob_dest, 1.0, &huge[..huge.len() - 1])
        .expect("ровно на потолке сборщик обязан выписывать");
}

#[test]
fn commit_oversize_dropped_at_decode() {
    // Adversarial: sender проигнорировал cap ⇒ receiver всё равно дропает.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_commit").unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_COMMIT_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не должен падать");
    assert!(m.mls_commit.is_none());
}

#[test]
fn no_commit_key_byte_identical_to_pre_f6() {
    // Regression: все прежние builders без mls_commit остаются byte-id —
    // ключ НЕ появляется на wire когда поле не запрошено.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, bob_dest, 1.0, b"hi", Some(60));
    let kp_req = build_kp_request(&alice, bob_dest, 1.0);
    let welcome = build_mls_welcome(&alice, bob_dest, 1.0, b"welcome-blob").expect("fits the cap");
    for w in [&plain, &with_ttl, &kp_req, &welcome] {
        assert!(
            !w.windows(14).any(|s| s == b"min:mls_commit"),
            "wire НЕ должен содержать min:mls_commit"
        );
    }
}

// --- GROUP-FS F6 S4: Welcome-relay (min:mls_welcome_relay) ---

#[test]
fn build_mls_welcome_relay_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [4u8; DESTINATION_LEN]; // relayer (existing member)
    let carol_target = [9u8; DESTINATION_LEN]; // new member
    let welcome: Vec<u8> = (0..512u32).map(|i| (i ^ 0x55) as u8).collect();
    let gid = b"test-gid-32-bytes-padding-zzzzzz".to_vec();
    let w = build_mls_welcome_relay(&alice, bob_dest, 7.0, &carol_target, &welcome, &gid)
        .expect("fits the cap");
    let m = parse(&w).expect("parse relay");
    let relay = m.welcome_relay.clone().expect("welcome_relay parsed");
    assert_eq!(relay.target_dest_hash, carol_target);
    assert_eq!(relay.welcome_bytes, welcome);
    assert_eq!(relay.group_id, gid);
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(
        m.mls_welcome.is_none(),
        "relay не должен populate mls_welcome"
    );
    verify(&m, &alice.public(), &w).expect("verify signature");
}

/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner anchor left the wire in a
/// hard cutover, and nothing reads its key any more. A peer still sending it
/// must not break the message it rides on: the key is skipped like any other
/// unknown `min:` key, and the Welcome next to it still parses.
#[test]
fn legacy_welcome_owner_sig_key_is_ignored_on_decode() {
    let welcome: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    rmp::encode::write_bin(&mut f, &welcome).unwrap();
    rmp::encode::write_str(&mut f, "min:welcome_owner_sig").unwrap();
    rmp::encode::write_array_len(&mut f, 2).unwrap();
    rmp::encode::write_bin(&mut f, &[0xABu8; min_identity::HYBRID_PUBLIC_LEN]).unwrap();
    rmp::encode::write_bin(&mut f, &[0xCDu8; 64]).unwrap();
    let wire = wire_with_fields(b"", &f);

    let m = parse(&wire).expect("a legacy anchor key does not break parsing");
    assert_eq!(
        m.mls_welcome.as_deref(),
        Some(welcome.as_slice()),
        "the Welcome beside the legacy key still arrives"
    );
    assert!(m.welcome_relay.is_none() && m.mls_commit.is_none());
}

/// Прямой Welcome (owner → новичок) — GROUP-BURST-ANCHOR-FROM-RATCHET-TREE:
/// the same plain form every carrier sends, with no owner field.
///
/// Byte-golden, а не только round-trip: сцена детерминирована целиком
/// (`from_seeds` + фиксированный welcome + Ed25519 детерминистичен по
/// RFC 8032), поэтому пинится SHA-256 всего wire'а. Любая правка порядка
/// ключей, кодирования timestamp'а или состава meta-map ломает пин здесь, а
/// не у получателя.
#[test]
fn build_mls_welcome_golden_bytes() {
    use sha2::{Digest, Sha256};

    let owner = || min_identity::PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let welcome: Vec<u8> = (0..300u32).map(|i| (i ^ 0x5A) as u8).collect();

    let wire = build_mls_welcome(&owner(), [0x11u8; DESTINATION_LEN], 42.0, &welcome)
        .expect("fits the cap");

    // Замер 2026-09-13; SHA-256 wire'а — целочисленными литералами.
    const GOLDEN_WIRE_LEN: usize = 449;
    const GOLDEN_WIRE_SHA256: [u8; 32] = [
        0x62, 0x3A, 0x1A, 0xDC, 0xC9, 0xCB, 0x32, 0x1C, 0x4D, 0x12, 0x71, 0x3F, 0xA0, 0xFB, 0x59,
        0x59, 0x52, 0x31, 0x5D, 0x4F, 0x20, 0x4C, 0xED, 0x3B, 0x2F, 0x6B, 0x3E, 0x0D, 0xC5, 0x0B,
        0x87, 0xE7,
    ];
    assert_eq!(wire.len(), GOLDEN_WIRE_LEN, "длина wire'а сменилась");
    assert_eq!(
        Sha256::digest(&wire).as_slice(),
        &GOLDEN_WIRE_SHA256[..],
        "байты welcome'а сменились — это wire-формат, пересчитай пин глазами"
    );

    // Что именно запинено: один welcome и ничего больше.
    let m = parse(&wire).expect("parse welcome");
    assert_eq!(m.mls_welcome.as_deref(), Some(welcome.as_slice()));
    assert!(m.welcome_relay.is_none() && m.mls_commit.is_none());
    assert!(m.title.is_empty() && m.content.is_empty());
    for legacy_key in [&b"min:welcome_owner_sig"[..], &b"min:mls_welcome_owner"[..]] {
        assert!(
            !wire.windows(legacy_key.len()).any(|w| w == legacy_key),
            "owner field {} is back on the wire",
            String::from_utf8_lossy(legacy_key)
        );
    }
    verify(&m, &owner().public(), &wire).expect("verify");
}

/// `GROUP-BURST-SORTS-RECIPIENTS`: единый пакет залпа add-member.
///
/// Новых ключей на проводе он не заводит — новая здесь КОМБИНАЦИЯ двух
/// уже существующих (`min:mls_commit`, `min:mls_welcome_relay`) в одном
/// сообщении; owner-anchor с него снят (GROUP-BURST-ANCHOR-FROM-RATCHET-TREE).
/// Комбинация — тоже wire-формат: порядок ключей в meta-map фиксирован
/// порядком записи, и перестановка сломает byte-exact у получателя. Поэтому
/// пин байтовый.
#[test]
fn build_mls_add_burst_golden_bytes() {
    use sha2::{Digest, Sha256};

    let owner = || min_identity::PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let welcome: Vec<u8> = (0..300u32).map(|i| (i ^ 0x5A) as u8).collect();
    let commit: Vec<u8> = (0..200u32).map(|i| (i ^ 0x3C) as u8).collect();
    let group_id: Vec<u8> = (0..16u8).collect();
    let target = [0x2Au8; DESTINATION_LEN];

    let wire = build_mls_add_burst(
        &owner(),
        [0x11u8; DESTINATION_LEN],
        42.0,
        &target,
        &welcome,
        &group_id,
        &commit,
    )
    .expect("fits the cap");

    // Замер 2026-09-13; SHA-256 wire'а — целочисленными литералами.
    const GOLDEN_WIRE_LEN: usize = 717;
    const GOLDEN_WIRE_SHA256: [u8; 32] = [
        0xA0, 0x54, 0xEF, 0xFD, 0xB5, 0xAE, 0x60, 0xAA, 0xA1, 0xBD, 0x0D, 0x26, 0x88, 0xA9, 0xD3,
        0xFC, 0xDB, 0x14, 0xA4, 0xF2, 0xAF, 0x7B, 0x01, 0x96, 0xB5, 0x48, 0x1E, 0x6C, 0xB8, 0x49,
        0xC8, 0xF8,
    ];
    assert_eq!(wire.len(), GOLDEN_WIRE_LEN, "длина wire'а сменилась");
    assert_eq!(
        Sha256::digest(&wire).as_slice(),
        &GOLDEN_WIRE_SHA256[..],
        "байты пакета залпа сменились — это wire-формат, пересчитай пин глазами"
    );

    // Что именно запинено: два поля в одном сообщении и ничего больше.
    let m = parse(&wire).expect("parse add-burst");
    assert_eq!(m.mls_commit.as_deref(), Some(commit.as_slice()));
    let relay = m.welcome_relay.clone().expect("relay present");
    assert_eq!(relay.target_dest_hash, target);
    assert_eq!(relay.welcome_bytes, welcome);
    assert_eq!(relay.group_id, group_id);
    assert!(
        m.mls_welcome.is_none(),
        "Welcome едет ВНУТРИ relay-тройки — второй копии на проводе быть не должно"
    );
    assert!(m.title.is_empty() && m.content.is_empty());
    verify(&m, &owner().public(), &wire).expect("verify");

    // Порядок ключей в meta-map — red-line: commit, затем relay.
    // Проверяется позициями на проводе, а не глазами по коду.
    let pos = |k: &str| {
        wire.windows(k.len())
            .position(|w| w == k.as_bytes())
            .unwrap_or_else(|| panic!("ключ {k} не найден на проводе"))
    };
    assert!(
        pos(MIN_MLS_COMMIT_KEY) < pos(MIN_MLS_WELCOME_RELAY_KEY),
        "min:mls_commit обязан идти перед min:mls_welcome_relay"
    );
}

/// Независимый читатель msgpack: ровно столько спецификации, сколько нужно,
/// чтобы пройти кадр, и **ни одного вызова наших декодеров**.
///
/// Зачем он есть. Golden-тест выше пинит длину и SHA-256 wire'а, а форму
/// проверяет через `parse` — то есть наш же `extract_min_fields` оказывается
/// одновременно и проверяемым, и проверяющим. Такой тест ловит регрессию
/// («байты не те, что вчера»), но не ловит согласованную ошибку: если бы
/// кодер и декодер разошлись с msgpack одинаково, оба молчали бы. Кросс-теста
/// против python-LXMF тут быть не может — ключей `min:*` в upstream нет по
/// построению, — поэтому круг размыкается вторым, независимым чтением.
struct RawMsgpack<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> RawMsgpack<'a> {
    fn byte(&mut self) -> u8 {
        let v = self.b[self.i];
        self.i += 1;
        v
    }

    fn be(&mut self, n: usize) -> usize {
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | self.byte() as usize;
        }
        v
    }

    fn array_len(&mut self) -> usize {
        match self.byte() {
            t @ 0x90..=0x9f => (t & 0x0f) as usize,
            0xdc => self.be(2),
            0xdd => self.be(4),
            t => panic!("ожидался array, встретился тег {t:#04x}"),
        }
    }

    fn map_len(&mut self) -> usize {
        match self.byte() {
            t @ 0x80..=0x8f => (t & 0x0f) as usize,
            0xde => self.be(2),
            0xdf => self.be(4),
            t => panic!("ожидался map, встретился тег {t:#04x}"),
        }
    }

    fn str(&mut self) -> String {
        let n = match self.byte() {
            t @ 0xa0..=0xbf => (t & 0x1f) as usize,
            0xd9 => self.be(1),
            0xda => self.be(2),
            0xdb => self.be(4),
            t => panic!("ожидался str, встретился тег {t:#04x}"),
        };
        let s = String::from_utf8(self.b[self.i..self.i + n].to_vec()).expect("utf-8");
        self.i += n;
        s
    }

    fn bin(&mut self) -> &'a [u8] {
        let n = match self.byte() {
            0xc4 => self.be(1),
            0xc5 => self.be(2),
            0xc6 => self.be(4),
            t => panic!("ожидался bin, встретился тег {t:#04x}"),
        };
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        s
    }

    fn uint(&mut self) -> u64 {
        match self.byte() {
            t @ 0x00..=0x7f => t as u64,
            0xcc => self.be(1) as u64,
            0xcd => self.be(2) as u64,
            0xce => self.be(4) as u64,
            0xcf => self.be(8) as u64,
            t => panic!("ожидался uint, встретился тег {t:#04x}"),
        }
    }

    fn skip(&mut self) {
        let t = self.byte();
        match t {
            0x00..=0x7f | 0xe0..=0xff | 0xc0 | 0xc2 | 0xc3 => {}
            0xcc | 0xd0 => self.i += 1,
            0xcd | 0xd1 => self.i += 2,
            0xca | 0xce | 0xd2 => self.i += 4,
            0xcb | 0xcf | 0xd3 => self.i += 8,
            0xa0..=0xbf => self.i += (t & 0x1f) as usize,
            0xd9 | 0xc4 => {
                let n = self.be(1);
                self.i += n;
            }
            0xda | 0xc5 => {
                let n = self.be(2);
                self.i += n;
            }
            0xdb | 0xc6 => {
                let n = self.be(4);
                self.i += n;
            }
            0x90..=0x9f => {
                for _ in 0..(t & 0x0f) {
                    self.skip();
                }
            }
            0xdc => {
                let n = self.be(2);
                for _ in 0..n {
                    self.skip();
                }
            }
            0x80..=0x8f => {
                for _ in 0..(t & 0x0f) * 2 {
                    self.skip();
                }
            }
            0xde => {
                let n = self.be(2);
                for _ in 0..n * 2 {
                    self.skip();
                }
            }
            t => panic!("skip: неподдержанный тег {t:#04x}"),
        }
    }
}

/// `GROUP-BURST-SORTS-RECIPIENTS`: форма кадра залпа, прочитанная **не нашим**
/// парсером. Дополняет `build_mls_add_burst_golden_bytes`: тот пинит
/// байты, этот — что байты означают именно то, что мы думаем.
#[test]
fn add_burst_wire_shape_read_independently() {
    let owner = || min_identity::PrivateIdentity::from_seeds([7u8; 32], [9u8; 32]);
    let welcome: Vec<u8> = (0..300u32).map(|i| (i ^ 0x5A) as u8).collect();
    let commit: Vec<u8> = (0..200u32).map(|i| (i ^ 0x3C) as u8).collect();
    let group_id: Vec<u8> = (0..16u8).collect();
    let target = [0x2Au8; DESTINATION_LEN];

    let wire = build_mls_add_burst(
        &owner(),
        [0x11u8; DESTINATION_LEN],
        42.0,
        &target,
        &welcome,
        &group_id,
        &commit,
    )
    .expect("fits the cap");

    // Шапка — фиксированной длины: dest ‖ src ‖ signature. Дальше payload.
    let mut r = RawMsgpack {
        b: &wire,
        i: DESTINATION_LEN * 2 + SIGNATURE_LEN,
    };

    assert_eq!(
        r.array_len(),
        4,
        "payload LXMF = [timestamp, title, content, fields]"
    );
    r.skip(); // timestamp
    r.skip(); // title
    r.skip(); // content

    // fields: единственный ключ 0xFD, значение — meta-map.
    assert_eq!(r.map_len(), 1, "у залпа нет ни вложений, ни картинки");
    assert_eq!(r.uint(), 0xFD, "field-id пользовательской меты");

    // Два ключа и их порядок — тот же red-line, что пинится байтами выше,
    // но прочитанный из структуры, а не поиском подстроки по проводу.
    assert_eq!(r.map_len(), 2, "ровно два поля и ничего больше");

    assert_eq!(r.str(), MIN_MLS_COMMIT_KEY);
    assert_eq!(r.bin(), commit.as_slice(), "commit едет одним bin");

    assert_eq!(r.str(), MIN_MLS_WELCOME_RELAY_KEY);
    assert_eq!(r.array_len(), 3, "relay-тройка: target, welcome, group_id");
    assert_eq!(r.bin(), &target[..]);
    assert_eq!(r.bin(), welcome.as_slice());
    assert_eq!(r.bin(), group_id.as_slice());

    assert_eq!(
        r.i,
        wire.len(),
        "после меты на проводе не осталось ни байта"
    );
}

/// MSGR-DELIVERY: ACK round-trip — хэш доезжает целым и подпись сходится.
#[test]
fn delivery_ack_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [0x7Au8; DESTINATION_LEN];
    let msg_hash = [0x5Cu8; DELIVERY_ACK_LEN];
    let w = build_delivery_ack(&alice, bob_dest, 3.5, &msg_hash);
    let m = parse(&w).expect("parse delivery ack");
    assert_eq!(m.delivery_ack, Some(msg_hash));
    assert!(m.content.is_empty() && m.title.is_empty(), "ACK — meta-msg");
    verify(&m, &alice.public(), &w).expect("verify");
}

/// Обычное сообщение не несёт `min:ack` — иначе получатель принял бы
/// тело за подтверждение и молча выбросил его вместо показа в чате.
#[test]
fn ordinary_message_has_no_delivery_ack() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [1u8; DESTINATION_LEN];
    let w = build(&alice, bob_dest, 1.0, b"hello");
    let m = parse(&w).expect("parse");
    assert!(m.delivery_ack.is_none());
    assert!(!w.windows(7).any(|s| s == b"min:ack"));
}

/// Forward-compat/fuzz: значение не 16 байт ⇒ поле молча игнорируется,
/// parse не падает (общий контракт `min:`-полей).
#[test]
fn delivery_ack_wrong_length_ignored() {
    for bad in [0usize, 8, 15, 17, 32] {
        let mut buf = Vec::new();
        rmp::encode::write_bin(&mut buf, &vec![0xEEu8; bad]).unwrap();
        assert!(
            parse_delivery_ack_slice(&buf).is_none(),
            "длина {bad} должна отвергаться",
        );
    }
    // Ровно 16 — принимается (контроль, что тест не всегда-None).
    let mut ok = Vec::new();
    rmp::encode::write_bin(&mut ok, &[0xEEu8; DELIVERY_ACK_LEN]).unwrap();
    assert_eq!(
        parse_delivery_ack_slice(&ok),
        Some([0xEEu8; DELIVERY_ACK_LEN])
    );
}

/// Тот же переворот на relay-тройке и на залпе: обе несут Welcome, и обе
/// раньше молча теряли его вместе со всем полем.
#[test]
fn relay_and_burst_oversize_are_refused_at_build() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [4u8; DESTINATION_LEN];
    let carol = [9u8; DESTINATION_LEN];
    let huge_w: Vec<u8> = vec![0u8; (MAX_WELCOME_CARRIED_BYTES as usize) + 1];
    let huge_c: Vec<u8> = vec![0u8; (MAX_COMMIT_CARRIED_BYTES as usize) + 1];
    let gid = b"gid".to_vec();
    assert_eq!(
        build_mls_welcome_relay(&alice, bob_dest, 1.0, &carol, &huge_w, &gid)
            .expect_err("relay must refuse"),
        GroupMetaTooLarge::Welcome {
            len: huge_w.len(),
            cap: MAX_WELCOME_CARRIED_BYTES,
        },
    );
    assert_eq!(
        build_mls_add_burst(&alice, bob_dest, 1.0, &carol, &huge_w, &gid, b"c")
            .expect_err("burst must refuse an oversize Welcome"),
        GroupMetaTooLarge::Welcome {
            len: huge_w.len(),
            cap: MAX_WELCOME_CARRIED_BYTES,
        },
    );
    // Вторая половина залпа проверяется отдельно: пакет без Commit'а — это
    // снова два разных пакета, а не один, и терять его молча нельзя тем же
    // порядком.
    assert_eq!(
        build_mls_add_burst(&alice, bob_dest, 1.0, &carol, b"w", &gid, &huge_c)
            .expect_err("burst must refuse an oversize Commit"),
        GroupMetaTooLarge::Commit {
            len: huge_c.len(),
            cap: MAX_COMMIT_CARRIED_BYTES,
        },
    );
}

/// `GROUP-SIZE-CEILING-IS-SILENT` шаг 2: одно и то же поле читается двумя
/// потолками, и выбирает потолок НОСИТЕЛЬ.
///
/// Артефакт берётся между двумя cap'ами: строгий разбор (одиночный пакет)
/// обязан его потерять — ровно вчерашнее поведение и сегодняшний DoS-резист,
/// — а разбор носителя обязан отдать те же байты. Форма провода при этом не
/// меняется ни на байт: ключи, порядок и содержимое те же.
#[test]
fn between_the_two_caps_only_the_carried_parse_sees_the_field() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let carol = [9u8; DESTINATION_LEN];
    let gid = b"gid".to_vec();
    let w: Vec<u8> = vec![0x5A; (MAX_WELCOME_BYTES as usize) + 1];
    let c: Vec<u8> = vec![0x3C; (MAX_COMMIT_BYTES as usize) + 1];

    let welcome_wire = build_mls_welcome(&alice, bob_dest, 1.0, &w).expect("under carried cap");
    assert!(
        parse(&welcome_wire).expect("parse").mls_welcome.is_none(),
        "одиночный пакет обязан остаться при своём потолке"
    );
    assert_eq!(
        parse_carried(&welcome_wire)
            .expect("parse_carried")
            .mls_welcome
            .as_deref(),
        Some(w.as_slice()),
        "носитель обязан отдать Welcome байт-в-байт"
    );

    let commit_wire = build_mls_commit(&alice, bob_dest, 1.0, &c).expect("under carried cap");
    assert!(parse(&commit_wire).expect("parse").mls_commit.is_none());
    assert_eq!(
        parse_carried(&commit_wire)
            .expect("parse_carried")
            .mls_commit
            .as_deref(),
        Some(c.as_slice()),
    );

    // Залп — та же пара в одном сообщении, и тройка relay'я живёт по тому же
    // правилу (её declared-span гейт тоже двигается вместе с потолком).
    let burst =
        build_mls_add_burst(&alice, bob_dest, 1.0, &carol, &w, &gid, &c).expect("burst builds");
    let strict = parse(&burst).expect("parse");
    assert!(strict.welcome_relay.is_none() && strict.mls_commit.is_none());
    let carried = parse_carried(&burst).expect("parse_carried");
    assert_eq!(
        carried
            .welcome_relay
            .as_ref()
            .map(|r| r.welcome_bytes.as_slice()),
        Some(w.as_slice()),
    );
    assert_eq!(carried.mls_commit.as_deref(), Some(c.as_slice()));

    // Adversarial-половина цела: даже носитель не отдаёт то, что за ЕГО
    // потолком. Иначе «относительный потолок» означал бы «потолка нет».
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    let past: Vec<u8> = vec![0u8; (MAX_WELCOME_CARRIED_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &past).unwrap();
    let wire = wire_with_fields(b"", &f);
    assert!(parse_carried(&wire)
        .expect("parse не падает")
        .mls_welcome
        .is_none());
}

#[test]
fn relay_oversize_welcome_dropped_at_decode() {
    // Adversarial: sender проигнорировал cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; DESTINATION_LEN]).unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_WELCOME_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert!(m.welcome_relay.is_none());
}

#[test]
fn relay_bad_target_length_dropped() {
    // target=8 байт вместо 16 ⇒ малформ ⇒ None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; 8]).unwrap(); // bad len!
    rmp::encode::write_bin(&mut f, b"welcome").unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.welcome_relay.is_none(), "bad target len → None");
}

#[test]
fn relay_missing_group_id_dropped() {
    // 2-elem array (без gid) ⇒ малформ ⇒ None (S4 wire post-fix).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_welcome_relay").unwrap();
    rmp::encode::write_array_len(&mut f, 2).unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_bin(&mut f, b"welcome").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.welcome_relay.is_none(), "2-elem array (no gid) → None");
}

#[test]
fn no_relay_key_byte_identical_to_pre_s4() {
    // Regression: 17-й min:-key добавляется ТОЛЬКО когда set; прежние
    // builders без relay → byte-identical (relay-key не появляется).
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
    let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob").expect("fits the cap");
    let commit = build_mls_commit(&alice, dest, 1.0, b"commit-blob").expect("fits the cap");
    for w in [&plain, &with_ttl, &welcome, &commit] {
        assert!(
            !w.windows(20).any(|s| s == b"min:mls_welcome_relay"),
            "wire НЕ должен содержать min:mls_welcome_relay"
        );
    }
}

// ===== GROUP-FS F8 S2 unit tests: min:mls_left =====

#[test]
fn build_mls_left_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let gid = b"sample-mls-group-id-bytes".to_vec();
    let w = build_mls_left(&alice, bob_dest, 7.0, &gid);
    let m = parse(&w).expect("parse");
    assert_eq!(m.mls_left.as_deref(), Some(gid.as_slice()));
    verify(&m, &alice.public(), &w).expect("signature verifies");
}

#[test]
fn build_mls_left_oversize_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let w = build_mls_left(&alice, bob_dest, 1.0, &huge);
    let m = parse(&w).expect("parse");
    assert!(m.mls_left.is_none(), "oversize → encode drop");
    assert!(!w.windows(13).any(|s| s == b"min:mls_left"));
}

#[test]
fn build_mls_left_empty_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let w = build_mls_left(&alice, bob_dest, 1.0, &[]);
    let m = parse(&w).expect("parse");
    assert!(m.mls_left.is_none(), "empty gid → encode drop");
}

#[test]
fn mls_left_oversize_dropped_at_decode() {
    // Adversarial: sender проигнорировал cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_left").unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert!(m.mls_left.is_none());
}

#[test]
fn no_mls_left_key_byte_identical_to_pre_f8() {
    // Regression: 18-й min:-key добавляется ТОЛЬКО когда set; прежние
    // builders без mls_left → wire НЕ содержит min:mls_left ключа.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
    let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob").expect("fits the cap");
    let commit = build_mls_commit(&alice, dest, 1.0, b"commit-blob").expect("fits the cap");
    for w in [&plain, &with_ttl, &welcome, &commit] {
        assert!(
            !w.windows(13).any(|s| s == b"min:mls_left"),
            "wire НЕ должен содержать min:mls_left"
        );
    }
}

// ===== GROUP-FS F9 S3 unit tests: min:mls_kicked =====

#[test]
fn build_mls_kicked_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let gid = b"sample-mls-group-id-bytes".to_vec();
    let w = build_mls_kicked(&alice, bob_dest, 7.0, &gid);
    let m = parse(&w).expect("parse");
    assert_eq!(m.mls_kicked.as_deref(), Some(gid.as_slice()));
    assert!(
        m.mls_left.is_none(),
        "kicked НЕ должен спутаться с left на decode"
    );
    verify(&m, &alice.public(), &w).expect("signature verifies");
}

#[test]
fn build_mls_kicked_oversize_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let w = build_mls_kicked(&alice, bob_dest, 1.0, &huge);
    let m = parse(&w).expect("parse");
    assert!(m.mls_kicked.is_none(), "oversize → encode drop");
    assert!(!w.windows(15).any(|s| s == b"min:mls_kicked"));
}

#[test]
fn build_mls_kicked_empty_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [5u8; DESTINATION_LEN];
    let w = build_mls_kicked(&alice, bob_dest, 1.0, &[]);
    let m = parse(&w).expect("parse");
    assert!(m.mls_kicked.is_none(), "empty gid → encode drop");
}

#[test]
fn mls_kicked_oversize_dropped_at_decode() {
    // Adversarial: sender проигнорировал cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_kicked").unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert!(m.mls_kicked.is_none());
}

#[test]
fn no_mls_kicked_key_byte_identical_to_pre_f9() {
    // Regression: 19-й min:-key добавляется ТОЛЬКО когда set; прежние
    // builders без mls_kicked → wire НЕ содержит min:mls_kicked ключа.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
    let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob").expect("fits the cap");
    let left = build_mls_left(&alice, dest, 1.0, b"gid");
    for w in [&plain, &with_ttl, &welcome, &left] {
        assert!(
            !w.windows(15).any(|s| s == b"min:mls_kicked"),
            "wire НЕ должен содержать min:mls_kicked"
        );
    }
}

// ===== GROUP-ROLES S2 unit tests: min:role_change =====

#[test]
fn build_role_change_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate(); // актор (owner/admin)
    let dest = [5u8; DESTINATION_LEN]; // адресат fan-out'а
    let target = [0x11u8; DESTINATION_LEN]; // чью роль меняют
    let gid = b"sample-mls-group-id-bytes".to_vec();
    let w = build_role_change(&alice, dest, 7.0, &gid, &target, 1 /* Admin */);
    let m = parse(&w).expect("parse");
    let rc = m.role_change.clone().expect("role_change parsed");
    assert_eq!(rc.group_id, gid);
    assert_eq!(rc.target_dest_hash, target);
    assert_eq!(rc.new_role, 1);
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(
        m.mls_kicked.is_none(),
        "role_change не должен спутаться с kicked"
    );
    verify(&m, &alice.public(), &w).expect("signature verifies");
}

#[test]
fn role_change_golden_bytes() {
    // Golden: байт-точная форма meta-фрагмента role_change. Пинит
    // fixstr-ключ, array(3), bin8-framing и — главное — new_role как
    // positive-fixint (0x02 Member), НЕ строку. Ожидаемые байты выписаны
    // независимо (литерал),
    // не через encode_payload ⇒ non-circular.
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let target = [0xABu8; DESTINATION_LEN];
    let w = build_role_change(&alice, dest, 1.0, b"gid8", &target, 2 /* Member */);
    let mut expected = vec![
        0xAF, // fixstr len 15
        b'm',
        b'i',
        b'n',
        b':',
        b'r',
        b'o',
        b'l',
        b'e',
        b'_',
        b'c',
        b'h',
        b'a',
        b'n',
        b'g',
        b'e',
        0x93, // array len 3
        0xC4,
        0x04,
        b'g',
        b'i',
        b'd',
        b'8', // bin8(4) group_id
        0xC4,
        DESTINATION_LEN as u8, // bin8 target_dest_hash
    ];
    expected.extend_from_slice(&target);
    expected.push(0x02); // positive fixint new_role=2 (Member), НЕ str
    assert!(
        w.windows(expected.len()).any(|s| s == expected.as_slice()),
        "golden byte-exact role_change-фрагмент не найден в wire"
    );
}

#[test]
fn build_role_change_oversize_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let w = build_role_change(&alice, dest, 1.0, &huge, &[1u8; DESTINATION_LEN], 1);
    let m = parse(&w).expect("parse");
    assert!(m.role_change.is_none(), "oversize gid → encode drop");
    assert!(!w.windows(15).any(|s| s == b"min:role_change"));
}

#[test]
fn build_role_change_empty_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let w = build_role_change(&alice, dest, 1.0, &[], &[1u8; DESTINATION_LEN], 1);
    let m = parse(&w).expect("parse");
    assert!(m.role_change.is_none(), "empty gid → encode drop");
}

#[test]
fn role_change_reserved_role_byte_passthrough_at_decode() {
    // Forward-compat: reserved/неизвестный role-байт (3=Moderator) ПРОХОДИТ
    // codec как сырой u8 — fail-closed остаётся на S3 (Role::from_u8).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:role_change").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    rmp::encode::write_bin(&mut f, &[7u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_uint(&mut f, 3).unwrap(); // reserved
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert_eq!(m.role_change.expect("present").new_role, 3);
}

#[test]
fn role_change_bad_target_length_dropped_at_decode() {
    // target=8 байт вместо 16 ⇒ малформ ⇒ None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:role_change").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; 8]).unwrap(); // bad len!
    rmp::encode::write_uint(&mut f, 1).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.role_change.is_none(), "bad target len → None");
}

#[test]
fn role_change_oversize_gid_dropped_at_decode() {
    // Adversarial: sender проигнорировал cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:role_change").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_uint(&mut f, 1).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert!(m.role_change.is_none());
}

#[test]
fn role_change_role_too_big_dropped_at_decode() {
    // new_role не влезает в u8 (300) ⇒ None (forward-compat).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:role_change").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_uint(&mut f, 300).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert!(m.role_change.is_none(), "role > 255 → None");
}

#[test]
fn no_role_change_key_byte_identical() {
    // Regression: role_change-ключ добавляется ТОЛЬКО когда set; прежние
    // builders без role_change → wire НЕ содержит min:role_change.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let with_ttl = build_with_ttl(&alice, dest, 1.0, b"hi", Some(60));
    let kicked = build_mls_kicked(&alice, dest, 1.0, b"gid");
    let typing = build_typing(&alice, dest, 1.0);
    for w in [&plain, &with_ttl, &kicked, &typing] {
        assert!(
            !w.windows(15).any(|s| s == b"min:role_change"),
            "wire НЕ должен содержать min:role_change"
        );
    }
}

// ===== GROUP-ROLES S6c unit tests: min:member_block =====

#[test]
fn build_member_block_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate(); // актор (owner/admin)
    let dest = [5u8; DESTINATION_LEN]; // адресат fan-out'а
    let target = [0x11u8; DESTINATION_LEN]; // кого блокируют
    let gid = b"sample-mls-group-id-bytes".to_vec();
    // block=true
    let w = build_member_block(&alice, dest, 7.0, &gid, &target, true);
    let m = parse(&w).expect("parse");
    let mb = m.member_block.clone().expect("member_block parsed");
    assert_eq!(mb.group_id, gid);
    assert_eq!(mb.target_dest_hash, target);
    assert!(mb.blocked);
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(
        m.role_change.is_none(),
        "member_block не путается с role_change"
    );
    verify(&m, &alice.public(), &w).expect("signature verifies");
    // unblock=false тоже round-trip'ит (один ключ выражает оба).
    let w2 = build_member_block(&alice, dest, 8.0, &gid, &target, false);
    let m2 = parse(&w2).expect("parse");
    assert!(
        !m2.member_block.expect("present").blocked,
        "unblock = false"
    );
}

#[test]
fn member_block_golden_bytes() {
    // Golden: байт-точная форма meta-фрагмента member_block. Пинит
    // fixstr-ключ, array(3), bin8-framing и — главное — blocked как
    // msgpack bool 0xC3 (true), НЕ строку/uint. Литерал, non-circular.
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let target = [0xABu8; DESTINATION_LEN];
    let w = build_member_block(&alice, dest, 1.0, b"gid8", &target, true);
    // "min:member_block" = 16 символов ⇒ fixstr 0xB0 (0xA0|16).
    let mut expected = vec![
        0xB0, // fixstr len 16
        b'm',
        b'i',
        b'n',
        b':',
        b'm',
        b'e',
        b'm',
        b'b',
        b'e',
        b'r',
        b'_',
        b'b',
        b'l',
        b'o',
        b'c',
        b'k',
        0x93, // array len 3
        0xC4,
        0x04,
        b'g',
        b'i',
        b'd',
        b'8', // bin8(4) group_id
        0xC4,
        DESTINATION_LEN as u8, // bin8 target_dest_hash
    ];
    expected.extend_from_slice(&target);
    expected.push(0xC3); // msgpack bool true, НЕ str/uint
    assert!(
        w.windows(expected.len()).any(|s| s == expected.as_slice()),
        "golden byte-exact member_block-фрагмент не найден в wire"
    );
}

#[test]
fn build_member_block_oversize_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let w = build_member_block(&alice, dest, 1.0, &huge, &[1u8; DESTINATION_LEN], true);
    let m = parse(&w).expect("parse");
    assert!(m.member_block.is_none(), "oversize gid → encode drop");
    assert!(!w.windows(16).any(|s| s == b"min:member_block"));
}

#[test]
fn build_member_block_empty_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let w = build_member_block(&alice, dest, 1.0, &[], &[1u8; DESTINATION_LEN], true);
    let m = parse(&w).expect("parse");
    assert!(m.member_block.is_none(), "empty gid → encode drop");
}

#[test]
fn member_block_bad_target_length_dropped_at_decode() {
    // target=8 байт вместо 16 ⇒ малформ ⇒ None.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:member_block").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    rmp::encode::write_bin(&mut f, &[0u8; 8]).unwrap(); // bad len!
    rmp::encode::write_bool(&mut f, true).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert!(m.member_block.is_none(), "bad target len → None");
}

#[test]
fn member_block_oversize_gid_dropped_at_decode() {
    // Adversarial: sender проигнорировал cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:member_block").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    rmp::encode::write_bin(&mut f, &huge).unwrap();
    rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_bool(&mut f, true).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert!(m.member_block.is_none());
}

#[test]
fn member_block_non_bool_dropped_at_decode() {
    // blocked-поле не bool (uint) ⇒ малформ ⇒ None (forward-compat).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:member_block").unwrap();
    rmp::encode::write_array_len(&mut f, 3).unwrap();
    rmp::encode::write_bin(&mut f, b"gid").unwrap();
    rmp::encode::write_bin(&mut f, &[1u8; DESTINATION_LEN]).unwrap();
    rmp::encode::write_uint(&mut f, 1).unwrap(); // НЕ bool
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert!(m.member_block.is_none(), "non-bool blocked → None");
}

#[test]
fn no_member_block_key_byte_identical() {
    // Regression: member_block-ключ добавляется ТОЛЬКО когда set; прежние
    // builders без member_block → wire НЕ содержит min:member_block.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let kicked = build_mls_kicked(&alice, dest, 1.0, b"gid");
    let role = build_role_change(&alice, dest, 1.0, b"gid", &[1u8; DESTINATION_LEN], 1);
    for w in [&plain, &kicked, &role] {
        assert!(
            !w.windows(16).any(|s| s == b"min:member_block"),
            "wire НЕ должен содержать min:member_block"
        );
    }
}

// ===== GROUP-FS F10 S4 unit tests: min:qr_invite =====

#[test]
fn build_qr_invite_roundtrip_and_signed() {
    let scanner = PrivateIdentity::generate();
    let inviter_dest = [9u8; DESTINATION_LEN];
    let token: [u8; QR_INVITE_TOKEN_LEN] = [0xABu8; QR_INVITE_TOKEN_LEN];
    let w = build_qr_invite(&scanner, inviter_dest, 4.0, &token);
    let m = parse(&w).expect("parse");
    assert_eq!(m.qr_invite_token.as_deref(), Some(token.as_slice()));
    assert!(m.mls_left.is_none() && m.mls_kicked.is_none() && !m.kp_request);
    verify(&m, &scanner.public(), &w).expect("signature verifies");
}

#[test]
fn build_qr_invite_wrong_length_dropped_at_encode() {
    let scanner = PrivateIdentity::generate();
    let inviter_dest = [9u8; DESTINATION_LEN];
    // Слишком короткий (31B).
    let short: [u8; 31] = [1u8; 31];
    let w = build_qr_invite(&scanner, inviter_dest, 1.0, &short);
    let m = parse(&w).expect("parse");
    assert!(m.qr_invite_token.is_none(), "wrong-len token ⇒ encode drop");
    assert!(!w.windows(13).any(|s| s == b"min:qr_invite"));
}

#[test]
fn qr_invite_wrong_length_dropped_at_decode() {
    // Adversarial: sender проигнорировал length-cap.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:qr_invite").unwrap();
    let too_long: Vec<u8> = vec![0u8; QR_INVITE_TOKEN_LEN + 1];
    rmp::encode::write_bin(&mut f, &too_long).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не падает");
    assert!(m.qr_invite_token.is_none());
}

#[test]
fn no_qr_invite_key_byte_identical_to_pre_f10() {
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let welcome = build_mls_welcome(&alice, dest, 1.0, b"welcome-blob").expect("fits the cap");
    let kicked = build_mls_kicked(&alice, dest, 1.0, b"gid");
    for w in [&plain, &welcome, &kicked] {
        assert!(
            !w.windows(13).any(|s| s == b"min:qr_invite"),
            "wire НЕ должен содержать min:qr_invite"
        );
    }
}

#[test]
fn commit_coexists_with_welcome() {
    // Адверсариально: 0xFD с min:mls_welcome + min:mls_commit одновременно
    // (на practice — разные LXMF-сообщения; но parser должен быть
    // безопасен на смешанном payload'е).
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 2).unwrap();
    let welcome_bytes = b"welcome";
    let commit_bytes = b"commit";
    rmp::encode::write_str(&mut f, "min:mls_welcome").unwrap();
    rmp::encode::write_bin(&mut f, welcome_bytes).unwrap();
    rmp::encode::write_str(&mut f, "min:mls_commit").unwrap();
    rmp::encode::write_bin(&mut f, commit_bytes).unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse");
    assert_eq!(m.mls_welcome.as_deref(), Some(welcome_bytes.as_slice()));
    assert_eq!(m.mls_commit.as_deref(), Some(commit_bytes.as_slice()));
}

// ─────────── гейт симметрии `min:`-расширений ───────────

/// Собрать имена `MIN_*_KEY`, встречающиеся в КОДЕ файла (без комментариев).
fn min_keys_in_code(src: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for line in src.lines() {
        let t = line.trim_start();
        if t.starts_with("//") {
            continue; // doc и обычные комментарии не считаются обработкой
        }
        let code = t.split("//").next().unwrap_or(t);
        let b = code.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i..].starts_with(b"MIN_") {
                let mut j = i;
                while j < b.len()
                    && (b[j].is_ascii_uppercase() || b[j] == b'_' || b[j].is_ascii_digit())
                {
                    j += 1;
                }
                let name = &code[i..j];
                if name.ends_with("_KEY") {
                    out.insert(name.to_string());
                }
                i = j;
            } else {
                i += 1;
            }
        }
    }
    out
}

/// Каждый объявленный `min:`-ключ обязан и писаться, и читаться.
///
/// Добавление расширения требует правок в нескольких местах, и компилятор
/// ловит не все: забытая ветка в `extract_min_fields` даёт **молчаливую**
/// потерю поля на приёме — сообщение разберётся, поля просто не будет, и
/// ни один тип не поссорится. Здесь симметрия проверяется по исходникам.
///
/// Гейт умышленно грубый: он не знает, ПРАВИЛЬНО ли ключ обработан, только
/// что он упомянут в коде обеих сторон. Это ловит пропуск, а не ошибку.
#[test]
fn every_min_key_is_both_written_and_read() {
    let declared = min_keys_in_code(include_str!("consts.rs"));
    let written = min_keys_in_code(include_str!("encode.rs"));
    let read = min_keys_in_code(include_str!("decode.rs"));

    assert!(
        declared.len() >= 32,
        "ключей найдено {} — регекс перестал их видеть, гейт ослеп",
        declared.len()
    );

    let not_written: Vec<_> = declared.difference(&written).collect();
    assert!(
        not_written.is_empty(),
        "ключи объявлены, но не выписываются в encode: {not_written:?}"
    );

    let not_read: Vec<_> = declared.difference(&read).collect();
    assert!(
        not_read.is_empty(),
        "ключи объявлены, но не читаются в decode — молчаливая потеря поля \
         на приёме: {not_read:?}"
    );
}

/// Вложение на байт за приёмным капом **не исчезает молча**. `parse`
/// по-прежнему `Ok` (forward-compat-контракт крейта), но потеря выражена
/// числом: на границе `files=1, dropped=0`, за границей `files=0,
/// dropped=1`. Замер ДО лечения давал `files=1` → `files=0` при
/// `dropped`, которого не существовало, — слой выше не отличал потерю от
/// «вложений не было».
#[test]
fn oversize_attachment_loss_is_expressible_not_silent() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let mut probed = 0usize;
    for (n, expect_files, expect_dropped) in [
        (MAX_BIN_OR_STR_BYTES as usize, 1usize, 0u32),
        (MAX_BIN_OR_STR_BYTES as usize + 1, 0usize, 1u32),
    ] {
        let wire = build_with_attachments(
            &alice,
            bob_dest,
            1700.0,
            b"c",
            None,
            None,
            None,
            &[("f.bin".to_string(), vec![7u8; n])],
        );
        let m = parse(&wire).expect("разбор успешен в обоих случаях");
        assert_eq!(m.files.len(), expect_files, "вложение {n} Б: files");
        assert_eq!(
            m.attachments_dropped, expect_dropped,
            "вложение {n} Б: dropped"
        );
        probed += 1;
    }
    assert_eq!(probed, 2, "справка об исполнении: сняты обе точки");
}

/// Второй сайт того же класса: картинка (`fields[0x06]`) за капом тоже
/// уходила в `None` без следа. Один и тот же счётчик отвечает за оба поля.
#[test]
fn oversize_image_loss_is_expressible_not_silent() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let mut probed = 0usize;
    for (n, expect_some, expect_dropped) in [
        (MAX_BIN_OR_STR_BYTES as usize, true, 0u32),
        (MAX_BIN_OR_STR_BYTES as usize + 1, false, 1u32),
    ] {
        let blob = vec![9u8; n];
        let wire = build_with_attachments(
            &alice,
            bob_dest,
            1700.0,
            b"c",
            None,
            None,
            Some(("image/webp", &blob)),
            &[],
        );
        let m = parse(&wire).expect("разбор успешен в обоих случаях");
        assert_eq!(m.image.is_some(), expect_some, "картинка {n} Б: image");
        assert_eq!(
            m.attachments_dropped, expect_dropped,
            "картинка {n} Б: dropped"
        );
        probed += 1;
    }
    assert_eq!(probed, 2, "справка об исполнении: сняты обе точки");
}

/// Потери нет — счётчик ноль. Без этой руки `attachments_dropped` мог бы
/// быть константой «1» и обе руки выше остались бы зелёными наполовину.
#[test]
fn intact_attachments_report_zero_dropped() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let wire = build_with_attachments(
        &alice,
        bob_dest,
        1700.0,
        b"c",
        None,
        None,
        None,
        &[
            ("a.bin".to_string(), vec![1u8; 16]),
            ("b.bin".to_string(), vec![2u8; 16]),
        ],
    );
    let m = parse(&wire).unwrap();
    assert_eq!(m.files.len(), 2);
    assert_eq!(m.attachments_dropped, 0);

    // Сообщение вовсе без вложений — тоже ноль, а не «поле отсутствует».
    let m = parse(&build(&alice, bob_dest, 1700.0, b"hi")).unwrap();
    assert!(m.files.is_empty());
    assert_eq!(m.attachments_dropped, 0);
}

/// Отправитель приложил три файла, второй за капом: доезжает первый,
/// а два оставшихся объявлены потерянными. Счётчик считает объявленное
/// отправителем, а не «одну потерю на сообщение».
#[test]
fn dropped_counts_announced_but_undelivered_entries() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let wire = build_with_attachments(
        &alice,
        bob_dest,
        1700.0,
        b"c",
        None,
        None,
        None,
        &[
            ("ok.bin".to_string(), vec![1u8; 16]),
            (
                "huge.bin".to_string(),
                vec![2u8; MAX_BIN_OR_STR_BYTES as usize + 1],
            ),
            ("never.bin".to_string(), vec![3u8; 16]),
        ],
    );
    let m = parse(&wire).unwrap();
    assert_eq!(m.files.len(), 1, "доехал только первый");
    assert_eq!(m.attachments_dropped, 2, "объявлено 3, отдан 1");
}

// ───────────────────── META-PADDING-POLICY ─────────────────────

/// Маркер msgpack-`bin`, которым записана набивка в этом wire'е.
/// `None` — ключа `min:pad` в кадре нет вовсе.
fn pad_marker(wire: &[u8]) -> Option<u8> {
    let key = MIN_PAD_KEY.as_bytes();
    wire.windows(key.len())
        .position(|w| w == key)
        .map(|i| wire[i + key.len()])
}

/// Набивка попадает в бакет по **итоговой длине кадра**, а не по длине поля.
///
/// Это названная в `pad_len_for_bucket` ловушка: msgpack
/// пишет длину `bin` префиксом переменного размера, поэтому «добавить N
/// байт» меняет итог не на N. Справка об исполнении — счёт маркеров: сцена
/// обязана пройти И через `bin8`, И через `bin16`, иначе она ловушку не
/// трогала и зеленела бы у любой реализации.
#[test]
fn padding_hits_the_bucket_on_total_wire_length() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let mut probed = 0usize;
    let mut bin8 = 0usize;
    let mut bin16 = 0usize;
    // 375/414 — рабочие бакеты (`ENCRYPTED_MDU`/`LINK_MDU`); 64/128 стоят
    // затем, чтобы набивка попадала и в `bin8`: при рабочих бакетах она
    // всегда за 255 Б, и переход `bin8 → bin16` сцена бы не трогала. Это
    // не догадка — первая редакция сетки дала `bin8=0, bin16=1198`.
    for bucket in [64usize, 128, 375, 414] {
        for n in 0..600usize {
            let content = vec![b'x'; n];
            let wire = build_with_attachments_padded(
                &alice,
                bob_dest,
                1700.0,
                &content,
                None,
                None,
                None,
                &[],
                bucket,
            );
            assert_eq!(
                wire.len() % bucket,
                0,
                "content={n} bucket={bucket}: итоговая длина {} не кратна бакету",
                wire.len()
            );
            match pad_marker(&wire) {
                Some(0xc4) => bin8 += 1,
                Some(0xc5) => bin16 += 1,
                Some(m) => panic!("неожиданный маркер набивки {m:#x} при content={n}"),
                None => {}
            }
            probed += 1;
        }
    }
    assert_eq!(
        probed, 2400,
        "справка об исполнении: сцена прогнана целиком"
    );
    assert!(
        bin8 > 0 && bin16 > 0,
        "сцена не пересекла границу префикса: bin8={bin8} bin16={bin16}"
    );
}

/// `bucket = 0` — выключенная набивка, кадр байт-идентичен небитому.
/// Без этой руки любой golden поехал бы молча.
#[test]
fn padding_disabled_is_byte_identical() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let files = [("a.bin".to_string(), vec![1u8; 32])];
    let bare = build_with_attachments(
        &alice,
        bob_dest,
        1700.0,
        b"hi",
        Some(60),
        Some("q"),
        None,
        &files,
    );
    let padded = build_with_attachments_padded(
        &alice,
        bob_dest,
        1700.0,
        b"hi",
        Some(60),
        Some("q"),
        None,
        &files,
        0,
    );
    assert_eq!(bare, padded);
    assert_eq!(
        pad_marker(&bare),
        None,
        "ключа набивки в небитом кадре быть не должно"
    );
}

/// Набивка невидима приёмнику: она добор длины, а не поле. Кадр
/// разбирается, подпись сходится, все пользовательские поля целы.
#[test]
fn padding_is_invisible_to_the_receiver() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let files = [("a.bin".to_string(), vec![7u8; 40])];
    let wire = build_with_attachments_padded(
        &alice,
        bob_dest,
        1700.0,
        b"privet",
        Some(60),
        Some("quote"),
        Some(("image/webp", &[9u8; 20])),
        &files,
        375,
    );
    assert_eq!(wire.len() % 375, 0);
    let m = parse(&wire).unwrap();
    verify(&m, &alice.public(), &wire).unwrap();
    assert_eq!(m.content, b"privet");
    assert_eq!(m.ttl_secs, Some(60));
    assert_eq!(m.reply_quote.as_deref(), Some("quote"));
    assert_eq!(m.files.len(), 1);
    assert_eq!(
        m.image.as_ref().map(|(t, b)| (t.as_str(), b.len())),
        Some(("image/webp", 20))
    );
    assert_eq!(m.attachments_dropped, 0);
}

/// Крупная набивка (bin32-префикс) — та же кратность. Границы 65536 сетка
/// выше не достигает: там бакеты 375/414.
#[test]
fn padding_crosses_the_bin32_boundary() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = make_dest(&bob.public());
    let bucket = 100_000usize;
    let wire = build_with_attachments_padded(
        &alice,
        bob_dest,
        1700.0,
        b"x",
        None,
        None,
        None,
        &[],
        bucket,
    );
    assert_eq!(wire.len() % bucket, 0);
    assert_eq!(
        pad_marker(&wire),
        Some(0xc6),
        "набивка > 65535 обязана быть bin32"
    );
    parse(&wire).unwrap();
}

// --- `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: min:group_meta_frag ---

#[test]
fn group_meta_frag_roundtrips() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let blob_id = [7u8; GROUP_META_FRAG_ID_LEN];
    let wire = build_group_meta_frag(&alice, bob_dest, 1.0, &blob_id, 1, 3, b"chunk-bytes");
    let m = parse(&wire).expect("parse");
    verify(&m, &alice.public(), &wire).expect("verify");
    let frag = m.group_meta_frag.expect("Some");
    assert_eq!(frag.blob_id, blob_id);
    assert_eq!(frag.index, 1);
    assert_eq!(frag.total, 3);
    assert_eq!(frag.chunk, b"chunk-bytes");
    // Mirror остальных meta-msg: title/content пустые.
    assert!(m.title.is_empty());
    assert!(m.content.is_empty());
}

#[test]
fn group_meta_frag_oversize_chunk_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let blob_id = [0u8; GROUP_META_FRAG_ID_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_META_FRAG_CHUNK_BYTES as usize) + 1];
    let wire = build_group_meta_frag(&alice, bob_dest, 1.0, &blob_id, 0, 2, &huge);
    let m = parse(&wire).expect("parse");
    assert!(
        m.group_meta_frag.is_none(),
        "oversize чанк не должен попасть на wire"
    );
    assert!(!wire.windows(20).any(|s| s == b"min:group_meta_frag"));
}

#[test]
fn group_meta_frag_index_ge_total_dropped_at_decode() {
    // Adversarial: index>=total на проводе — приёмник не может ни собрать
    // нарезку, ни отличить дубликат от последнего чанка, поэтому дропает.
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:group_meta_frag").unwrap();
    rmp::encode::write_array_len(&mut f, 4).unwrap();
    rmp::encode::write_bin(&mut f, &[1u8; GROUP_META_FRAG_ID_LEN]).unwrap();
    rmp::encode::write_uint(&mut f, 2).unwrap(); // index
    rmp::encode::write_uint(&mut f, 2).unwrap(); // total (index >= total)
    rmp::encode::write_bin(&mut f, b"chunk").unwrap();
    let wire = wire_with_fields(b"", &f);
    let m = parse(&wire).expect("parse не должен падать");
    assert!(m.group_meta_frag.is_none());
}

#[test]
fn no_group_meta_frag_key_byte_identical_to_pre_fragmentation() {
    // Regression: builders без group_meta_frag остаются byte-id — ключ НЕ
    // появляется на wire когда поле не запрошено.
    let alice = PrivateIdentity::generate();
    let bob_dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, bob_dest, 1.0, b"hi");
    let welcome = build_mls_welcome(&alice, bob_dest, 1.0, b"welcome-blob").expect("fits the cap");
    let commit = build_mls_commit(&alice, bob_dest, 1.0, b"commit-blob").expect("fits the cap");
    for w in [&plain, &welcome, &commit] {
        assert!(
            !w.windows(20).any(|s| s == b"min:group_meta_frag"),
            "wire НЕ должен содержать min:group_meta_frag"
        );
    }
}

// ===== GROUP-BURST-ANCHOR-FROM-RATCHET-TREE M2: min:role_cert =====

/// A certificate-shaped byte string: the codec treats it as opaque, so any
/// `ROLE_CERT_LEN` bytes stand in for an owner-signed certificate.
fn sample_cert(fill: u8) -> [u8; ROLE_CERT_LEN] {
    [fill; ROLE_CERT_LEN]
}

/// The fields map `{0xFD: {"min:role_cert": [gid, cert]}}` with raw parts,
/// for decode arms that break one part the encoder would never write.
fn role_cert_fields(gid: &[u8], cert: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:role_cert").unwrap();
    rmp::encode::write_array_len(&mut f, 2).unwrap();
    rmp::encode::write_bin(&mut f, gid).unwrap();
    rmp::encode::write_bin(&mut f, cert).unwrap();
    f
}

#[test]
fn build_role_cert_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate(); // the group owner
    let dest = [5u8; DESTINATION_LEN]; // the admin the certificate is for
    let gid = b"sample-mls-group-id-bytes".to_vec();
    let cert = sample_cert(0x4E);
    let w = build_role_cert(&alice, dest, 7.0, &gid, &cert);
    let m = parse(&w).expect("parse");
    let rc = m.role_cert.clone().expect("role_cert parsed");
    assert_eq!(rc.group_id, gid);
    assert_eq!(rc.cert, cert);
    assert!(m.title.is_empty() && m.content.is_empty());
    assert!(
        m.role_change.is_none() && m.member_block.is_none(),
        "role_cert is not mistaken for another group key"
    );
    verify(&m, &alice.public(), &w).expect("signature verifies");
}

#[test]
fn role_cert_golden_bytes() {
    // Golden: the exact meta fragment. Pins the fixstr key, array(2), and the
    // certificate as bin8 of exactly ROLE_CERT_LEN bytes. Literal, non-circular.
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let cert = sample_cert(0xAB);
    let w = build_role_cert(&alice, dest, 1.0, b"gid8", &cert);
    // "min:role_cert" is 13 characters => fixstr 0xAD (0xA0 | 13).
    let mut expected = vec![
        0xAD, b'm', b'i', b'n', b':', b'r', b'o', b'l', b'e', b'_', b'c', b'e', b'r', b't',
        0x92, // array len 2
        0xC4, 0x04, b'g', b'i', b'd', b'8', // bin8(4) group_id
        0xC4, 0x6A, // bin8(106) certificate
    ];
    assert_eq!(
        ROLE_CERT_LEN, 0x6A,
        "the golden pins a 106-byte certificate"
    );
    expected.extend_from_slice(&cert);
    assert!(
        w.windows(expected.len()).any(|s| s == expected.as_slice()),
        "role_cert meta fragment must match the golden bytes"
    );
}

#[test]
fn build_role_cert_wrong_length_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    for len in [ROLE_CERT_LEN - 1, ROLE_CERT_LEN + 1] {
        let w = build_role_cert(&alice, dest, 1.0, b"gid", &vec![1u8; len]);
        let m = parse(&w).expect("parse");
        assert!(
            m.role_cert.is_none(),
            "{len}-byte certificate => not written"
        );
        assert!(
            !w.windows(13).any(|s| s == b"min:role_cert"),
            "{len}-byte certificate => no key on the wire"
        );
    }
}

#[test]
fn build_role_cert_empty_or_oversize_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    for (label, gid) in [("empty", &[][..]), ("oversize", &huge[..])] {
        let w = build_role_cert(&alice, dest, 1.0, gid, &sample_cert(1));
        let m = parse(&w).expect("parse");
        assert!(m.role_cert.is_none(), "{label} group_id => not written");
        assert!(
            !w.windows(13).any(|s| s == b"min:role_cert"),
            "{label} group_id => no key on the wire"
        );
    }
}

#[test]
fn role_cert_wrong_length_dropped_at_decode() {
    // Adversarial: a sender that ignored the exact length.
    for len in [ROLE_CERT_LEN - 1, ROLE_CERT_LEN + 1] {
        let wire = wire_with_fields(b"", &role_cert_fields(b"gid", &vec![1u8; len]));
        let m = parse(&wire).expect("parse does not fail");
        assert!(m.role_cert.is_none(), "{len}-byte certificate => None");
    }
    // Control: the same frame with the exact length decodes.
    let wire = wire_with_fields(b"", &role_cert_fields(b"gid", &sample_cert(1)));
    assert!(parse(&wire).expect("parse").role_cert.is_some());
}

#[test]
fn role_cert_oversize_gid_dropped_at_decode() {
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let wire = wire_with_fields(b"", &role_cert_fields(&huge, &sample_cert(1)));
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.role_cert.is_none());
}

#[test]
fn no_role_cert_key_byte_identical() {
    // Regression: the key is written only when set; other builders stay
    // byte-identical and carry no min:role_cert.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let role = build_role_change(&alice, dest, 1.0, b"gid", &[1u8; DESTINATION_LEN], 1);
    let block = build_member_block(&alice, dest, 1.0, b"gid", &[1u8; DESTINATION_LEN], true);
    for w in [&plain, &role, &block] {
        assert!(
            !w.windows(13).any(|s| s == b"min:role_cert"),
            "the wire must not carry min:role_cert"
        );
    }
}

// ===== GROUP-CONTROL-NO-APPLY-ACK: min:group_ack =====

/// The fields map `{0xFD: {"min:group_ack": [gid, epoch]}}` with raw parts,
/// for decode arms that break one part the encoder would never write.
fn group_ack_fields(gid: &[u8], epoch: u64) -> Vec<u8> {
    let mut f = Vec::new();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_uint(&mut f, 0xFD).unwrap();
    rmp::encode::write_map_len(&mut f, 1).unwrap();
    rmp::encode::write_str(&mut f, "min:group_ack").unwrap();
    rmp::encode::write_array_len(&mut f, 2).unwrap();
    rmp::encode::write_bin(&mut f, gid).unwrap();
    rmp::encode::write_uint(&mut f, epoch).unwrap();
    f
}

#[test]
fn build_group_ack_roundtrip_and_signed() {
    let alice = PrivateIdentity::generate(); // whoever delivered Welcome/Commit
    let dest = [5u8; DESTINATION_LEN]; // that same peer's LXMF delivery dest
    let gid = b"sample-mls-group-id-bytes".to_vec();
    let w = build_group_ack(&alice, dest, 7.0, &gid, 3);
    let m = parse(&w).expect("parse");
    let ack = m.group_ack.clone().expect("group_ack parsed");
    assert_eq!(ack.group_id, gid);
    assert_eq!(ack.epoch, 3);
    assert!(
        m.title.is_empty() && m.content.is_empty(),
        "applied, epoch=N and nothing else"
    );
    assert!(
        m.role_change.is_none() && m.member_block.is_none() && m.role_cert.is_none(),
        "group_ack is not mistaken for another group key"
    );
    verify(&m, &alice.public(), &w).expect("signature verifies");
}

#[test]
fn build_group_ack_empty_or_oversize_gid_dropped_at_encode() {
    let alice = PrivateIdentity::generate();
    let dest = [5u8; DESTINATION_LEN];
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    for (label, gid) in [("empty", &[][..]), ("oversize", &huge[..])] {
        let w = build_group_ack(&alice, dest, 1.0, gid, 1);
        let m = parse(&w).expect("parse");
        assert!(m.group_ack.is_none(), "{label} group_id => not written");
        assert!(
            !w.windows(14).any(|s| s == b"min:group_ack"),
            "{label} group_id => no key on the wire"
        );
    }
}

#[test]
fn group_ack_oversize_gid_dropped_at_decode() {
    let huge: Vec<u8> = vec![0u8; (MAX_GROUP_ID_BYTES as usize) + 1];
    let wire = wire_with_fields(b"", &group_ack_fields(&huge, 1));
    let m = parse(&wire).expect("parse does not fail");
    assert!(m.group_ack.is_none());
}

#[test]
fn no_group_ack_key_byte_identical() {
    // Regression: the key is written only when set; other builders stay
    // byte-identical and carry no min:group_ack.
    let alice = PrivateIdentity::generate();
    let dest = [3u8; DESTINATION_LEN];
    let plain = build(&alice, dest, 1.0, b"hi");
    let cert = build_role_cert(&alice, dest, 1.0, b"gid", &sample_cert(1));
    for w in [&plain, &cert] {
        assert!(
            !w.windows(14).any(|s| s == b"min:group_ack"),
            "the wire must not carry min:group_ack"
        );
    }
}
