package org.min.android

/**
 * Нормализатор LXMF destination-hash, введённого пользователем при старте
 * нового чата. Принимает как «сырой» hex, так и формат, который показывает
 * `IdentityScreen` (сгруппированный по 4 с пробелами), и опциональный
 * префикс `0x` — частые артефакты копипаста.
 *
 * Каноника: `TRUNCATED_HASH_LEN` = 16 байт → 32 hex-символа (сверено с
 * `min-identity`). Любая внутренняя/внешняя whitespace вырезается.
 *
 * @return 32-символьный lowercase-hex, либо `null` если вход невалиден.
 */
object ContactHash {

    /** 16 байт × 2 hex-символа. */
    const val HEX_LEN: Int = 32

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
