// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * Нормализатор LXMF destination-hash, введённого пользователем при старте
 * нового чата. Принимает как «сырой» hex, так и формат, который показывает
 * `IdentityScreen` (сгруппированный по 4 с пробелами), и опциональный
 * префикс `0x` — частые артефакты копипаста.
 *
 * Каноника: ширина адреса берётся из [AddressWidth] (произведена от Rust
 * `min-identity::ADDRESS_LEN`), НЕ литералом — WIDTH-DRIFT S1: здесь стояло
 * 32 (16 байт) и после расширения адреса до 24 байт `normalize` возвращал
 * `null` на любом настоящем адресе, роняя скан контакт-QR, скан QR-инвайта и
 * ручной ввод адреса. Любая внутренняя/внешняя whitespace вырезается.
 *
 * @return lowercase-hex ширины [AddressWidth.HEX_CHARS], либо `null` если
 *   вход невалиден.
 */
object ContactHash {

    /** Ширина адреса в hex-символах (= `ADDRESS_LEN` × 2). */
    val HEX_LEN: Int = AddressWidth.HEX_CHARS

    fun normalize(raw: String): String? {
        val stripped = raw
            .filterNot { it.isWhitespace() }
            .lowercase()
            .removePrefix("0x")
        if (stripped.length != HEX_LEN) return null
        if (!stripped.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return stripped
    }
}
