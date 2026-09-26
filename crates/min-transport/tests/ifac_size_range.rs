// SPDX-License-Identifier: Apache-2.0
//! `IFAC-SIZE-CONFIG-UNDERFLOW`: размер IFAC-токена приезжает из конфига в
//! БИТАХ и делится на 8 без верхней границы (`min-node/src/config.rs`
//! `InterfaceConfig::ifac_size_bytes`, `Some(bits) if bits >= 8 => bits / 8`).
//! Токен вырезается из Ed25519-подписи как `signature[64 - ifac_size..]`, то
//! есть при `ifac_size > 64` индекс уходит в underflow: в debug — паника
//! переполнения, в release — обёртка `usize` и паника уже на срезе.
//!
//! Величина не с провода, а из конфига — поэтому это не атака, а отсутствующая
//! валидация: `ifac_size = 1000` в `config.toml` роняет узел на ПЕРВОМ же
//! пакете в любую сторону.

use min_transport::ifac::{clamp_ifac_size, IFAC_MAX_SIZE_BYTES, IFAC_MIN_SIZE_BYTES};
use min_transport::{apply_inbound, apply_outbound, derive_ifac_key, unwrap_inbound, IfacContext};

/// Заведомо валидный «пакет»: два байта заголовка + тело.
const RAW: &[u8] = &[0x00, 0x01, 0xde, 0xad, 0xbe, 0xef, 0x42];

/// Границы диапазона названы числами, а не выведены из кода под тестом.
///
/// 64 — длина Ed25519-подписи, из которой вырезается токен; 1 — RNS
/// `IFAC_MIN_SIZE` (`Reticulum.py:148`). Литералы стоят здесь намеренно:
/// привязка по имени к константе следовала бы за её сменой молча.
#[test]
fn the_ifac_size_range_is_pinned_to_the_signature_length() {
    assert_eq!(IFAC_MIN_SIZE_BYTES, 1);
    assert_eq!(IFAC_MAX_SIZE_BYTES, 64);
    assert_eq!(clamp_ifac_size(0), 1, "0 байт токена не бывает");
    assert_eq!(clamp_ifac_size(1), 1);
    assert_eq!(clamp_ifac_size(16), 16, "в диапазоне значение не трогается");
    assert_eq!(clamp_ifac_size(64), 64);
    assert_eq!(clamp_ifac_size(65), 64, "первое значение за границей");
    assert_eq!(
        clamp_ifac_size(125),
        64,
        "ifac_size = 1000 бит из конфига = 125 байт"
    );
}

/// Сцена такая же, как у боевого пути: контекст собирается из конфига
/// (`Config::resolve_ifac` → `IfacContext::new`), а размер приезжает уже в
/// байтах. `ifac_size = 1000` бит ⇒ 125 байт ⇒ `64 - 125`.
///
/// Справка об исполнении: рука утверждает, что ПРОШЛА обе стороны обёртки —
/// поэтому проверяется не «не упало», а что распакованное равно исходному и
/// что кадр действительно был обёрнут (длина выросла, старший бит стоит).
#[test]
fn an_out_of_range_config_size_wraps_and_unwraps_instead_of_panicking() {
    const OVERSIZE_BYTES: usize = 1000 / 8; // 125

    let ctx = IfacContext::new(Some("min-test-net"), None, OVERSIZE_BYTES);
    let wrapped = apply_outbound(Some(&ctx), RAW).into_owned();

    assert_eq!(
        wrapped.len(),
        RAW.len() + IFAC_MAX_SIZE_BYTES,
        "кадр обёрнут токеном зажатой длины, а не запрошенной"
    );
    assert_eq!(wrapped[0] & 0x80, 0x80, "бит обёртки стоит");

    let unwrapped = apply_inbound(Some(&ctx), wrapped).expect("обёртка обязана сниматься");
    assert_eq!(unwrapped, RAW, "round-trip прошёл целиком");
}

/// Свободные функции берут размер параметром, минуя [`IfacContext`], —
/// у них та же граница, иначе она бы держалась только на одном входе.
#[test]
fn the_free_functions_carry_the_same_bound() {
    let key = derive_ifac_key(Some("min-test-net"), None);

    // Зажатый размер даёт байт-в-байт то же, что явные 64.
    let via_oversize = min_transport::wrap_outbound(RAW, &key, 125);
    let via_max = min_transport::wrap_outbound(RAW, &key, IFAC_MAX_SIZE_BYTES);
    assert_eq!(via_oversize, via_max, "зажатие эквивалентно потолку");

    assert_eq!(
        unwrap_inbound(&via_oversize, &key, 125).as_deref(),
        Some(RAW),
        "RX с тем же out-of-range размером снимает обёртку"
    );

    // И нулевой размер тоже не роняет: 0 → 1.
    let via_zero = min_transport::wrap_outbound(RAW, &key, 0);
    let via_one = min_transport::wrap_outbound(RAW, &key, IFAC_MIN_SIZE_BYTES);
    assert_eq!(via_zero, via_one);
}

/// Не-регресс: у размеров ВНУТРИ диапазона обёртка не меняется ни на байт.
/// Без этой руки «зажатие» нельзя отличить от «сломали всем».
#[test]
fn in_range_sizes_are_untouched() {
    let key = derive_ifac_key(None, Some("passphrase"));
    let mut checked = 0usize;
    for size in [1usize, 2, 8, 16, 32, 63, 64] {
        let wrapped = min_transport::wrap_outbound(RAW, &key, size);
        assert_eq!(
            wrapped.len(),
            RAW.len() + size,
            "размер {size} обязан остаться собой"
        );
        assert_eq!(
            unwrap_inbound(&wrapped, &key, size).as_deref(),
            Some(RAW),
            "round-trip на размере {size}"
        );
        checked += 1;
    }
    assert_eq!(checked, 7, "рассмотрено 7 размеров диапазона");
}
