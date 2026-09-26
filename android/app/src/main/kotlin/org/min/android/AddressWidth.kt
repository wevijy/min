// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * WIDTH-DRIFT S2 (FFI-CONST-SYNC): единственная точка на Kotlin-стороне, где
 * живёт ширина протокольного адреса.
 *
 * Адрес — это `identity_hash` / `destination_hash` / `transport_id` / BLE
 * `peer_id`; все они одной ширины (Rust: `min-identity::ADDRESS_LEN`).
 * Значение НЕ литерал: оно приезжает из Rust-исходника через
 * `BuildConfig.RUST_ADDRESS_LEN` (парсится в `app/build.gradle.kts` на этапе
 * конфигурации). Тот же number отдаёт и рантайм-FFI — `uniffi.min_ffi
 * .addressLen()`; сверка прод-константы с живым `.so` — в
 * `AddressWidthFfiInstrumentedTest` (ловит stale-`.so` при sideload'е).
 *
 * **Зачем так.** Расширение адреса 16 → 24 байта (`A1b`, `90c656c`) Rust
 * разнёс по своим сайтам компилятором, а пять Kotlin-сайтов остались на 16 и
 * молча сломали скан контакт-QR, скан QR-инвайта, ручной ввод адреса,
 * добавление узла, разбор `ble://` peer-id и экран верификации. Компилятор за
 * FFI-границу не смотрит — значит числа там быть не должно.
 *
 * **Не путать** с шириной RNS `truncated_hash` (16 байт): под ней живут
 * `msg_hash`, `packet_hash`, `link_id` — они адресами не являются и с ростом
 * адреса не растут.
 */
object AddressWidth {

    /** Ширина адреса в байтах (Rust `min-identity::ADDRESS_LEN`). */
    val BYTES: Int = BuildConfig.RUST_ADDRESS_LEN

    /** Она же в hex-символах — форма, в которой адрес ходит по UI/QR/URI. */
    val HEX_CHARS: Int = BYTES * 2
}
