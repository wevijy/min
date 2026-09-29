// SPDX-License-Identifier: Apache-2.0
//! Link payload flags.
//!
//! The flags byte rides in clear in front of a sealed Link payload
//! ([`crate::seal_link`]) and is bound into its AAD, so the receiver can
//! dispatch before opening and a flipped flag fails to open. The HMAC
//! wrapper that once carried these bits around a Token is gone: the Link
//! AEAD authenticates version and flags itself.

/// Битовые маски `flags`-байта. Резерв на будущие опции.
pub mod flags {
    /// Зарезервировано для B-S3: identity-stamp в body wrapper'а (упаковка
    /// stamp на wire делегирована external-wrapper-flag после C1 clean-break).
    pub const F_HAS_IDENTITY_STAMP: u8 = 0b0000_0001;
    /// A-S1 (RATCHET-1): полезная нагрузка — сериализованный MLS
    /// `PrivateMessage` (см. `min-ratchet`). Outer link AEAD шифрует на link-key,
    /// inner MLS шифрует ratchet'ом на per-message ключе.
    pub const F_MLS_APP_MESSAGE: u8 = 0b0000_0010;
    /// A-S3/A-S4: MLS handshake-сообщение (KeyPackage, Welcome, Commit).
    /// Wiring в `min-node` сделан — флаг ставится и разбирается в
    /// `ratchet_session` (см. `wrap_for_ratchet` / разбор входящего).
    pub const F_MLS_HANDSHAKE: u8 = 0b0000_0100;
    /// `RELAY-DOES-NOT-CHECK-MTU` (R): маркер «следующий Resource на этом
    /// Link'е — рукопожатие», отправляется пустым `plain` непосредственно
    /// перед ADV. Нужен ТОЛЬКО для BUNDLE_REQUEST — единственной стадии,
    /// адресованной стороне, у которой ещё нет `dest_for_link` (см.
    /// `ratchet_session::accepts_resource_handshake`); RESPONSE_AND_KP и
    /// WELCOME уже находят её через штатный `dest_for_link`.
    pub const F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE: u8 = 0b0000_1000;
    // Future: F_PADDED, F_FRAGMENTED, F_COMPRESSED, ...
}
