// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * WIDTH-DRIFT S2: адресные hex-строки для тестов **строятся** из
 * [AddressWidth.HEX_CHARS], а не пишутся литералом.
 *
 * Литерал `"0123456789abcdef0123456789abcdef"` (32 символа = 16 байт) — это не
 * тест, а окаменевшее старое значение: после расширения адреса до 24 байт
 * ровно он держал гейт зелёным неделю, пока пять прод-сайтов были сломаны.
 * Тест, построенный из константы, при следующей смене ширины либо поедет
 * вместе с ней, либо упадёт — но врать зелёным не сможет.
 *
 * @param pattern hex-заготовка, которая повторяется и режется до нужной длины.
 *   Регистр сохраняется — для проверок case-insensitivity.
 */
internal fun addrHex(pattern: String = "0123456789abcdef"): String {
    require(pattern.isNotEmpty()) { "pattern пуст" }
    require(pattern.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
        "pattern не hex: $pattern"
    }
    val sb = StringBuilder(AddressWidth.HEX_CHARS + pattern.length)
    while (sb.length < AddressWidth.HEX_CHARS) sb.append(pattern)
    return sb.substring(0, AddressWidth.HEX_CHARS)
}

/** Адрес в формате, который показывает `IdentityScreen`: группы по 4 сквозь пробел. */
internal fun addrHexGrouped(pattern: String = "0123456789abcdef"): String =
    addrHex(pattern).chunked(4).joinToString(" ")
