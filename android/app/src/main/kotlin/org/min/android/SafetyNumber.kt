// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.math.BigInteger
import java.security.MessageDigest

/**
 * MSGR-VERIFY: безопасностный номер (Signal-подобный) для out-of-band
 * сверки идентичностей — анти-MITM при добавлении контакта.
 *
 * **Почему из dest-hash, а НЕ из полных pubkey'ев (и почему это
 * криптографически здорово):** в RNS `dest_hash =
 * SHA-256(name_hash ‖ SHA-256(pubkey)[:16])[:16]`, и `AnnouncePacket::
 * verify()` (`min-packet/announce.rs:248-256`) отвергает любой announce,
 * где это равенство не держится, плюс Ed25519-подпись. Значит подмена
 * identity-ключа при фиксированной dest-hash = поиск 128-битного
 * second-preimage SHA-256 (инфизбл). Сравнение двух dest-hash
 * криптографически эквивалентно сравнению pubkey'ев в этой архитектуре —
 * нового FFI для peer-pubkey не нужно.
 *
 * Остаточный gap, который закрывает сверка номера, — НЕ криптография
 * (она здорова), а: (1) доверенность канала, по которому dest-hash
 * попала юзеру (QR-in-person = trusted; copy-paste/на слух = untrusted);
 * (2) человеческая сравниваемость — десятки hex-символов сверять на слух/
 * глазами ненадёжно, отсюда chunked-decimal как у Signal.
 *
 * **Scope v1 = LXMF-delivery destination.** Если у одной identity
 * появится второй destination-тип (propagation/file/group), номер станет
 * per-(identity, app-name); сейчас НЕ абстрагируем (YAGNI).
 *
 * Деривация (детерминирована с обеих сторон — на вход симметрична):
 *  1. `(lo, hi) = lexicographic_sort(my_dest_hash, peer_dest_hash)` —
 *     сравнение байтов unsigned; симметрия = обе стороны получают одно
 *     число независимо от того, кто «свой».
 *  2. `digest = SHA-256(DOMAIN ‖ lo ‖ hi)` — DOMAIN-сепарация защищает
 *     от случайной коллизии с любым будущим протокол-хешем над теми же
 *     байтами.
 *  3. Первые 16 байт `digest` → big-endian unsigned `BigInteger` →
 *     десятичная строка, zero-pad слева до 40 цифр (~128 бит ≤ 10^40).
 *  4. 8 групп по 5 цифр через пробел (Signal-подобный формат).
 */
object SafetyNumber {

    /**
     * Версионированный домен-сепаратор, заданный как `byteArrayOf`
     * (integer-литералы — исходник без пробел/NUL-символов, не
     * искажается инструментами). Значение = ASCII `min-safety-v1`
     * + терминатор `0x20`. Менять = смена формата → bump `v1`.
     */
    private val DOMAIN = byteArrayOf(0x6d, 0x69, 0x6e, 0x2d, 0x73, 0x61, 0x66, 0x65, 0x74, 0x79, 0x2d, 0x76, 0x31, 0x20)

    /**
     * Ширина dest-hash на входе — производна от [AddressWidth], НЕ литерал.
     * WIDTH-DRIFT S1: здесь стояло 16, и `require` ниже бросал исключение на
     * каждом настоящем адресе — экран верификации не работал вовсе.
     */
    private val DEST_HASH_LEN = AddressWidth.BYTES

    /**
     * Ширина усечения digest'а — 16 байт ≈ 128 бит энтропии номера.
     * Это НЕ адрес: параметр формата самого номера (40 десятичных цифр),
     * с ростом адреса не растёт. Менять = смена формата → bump `v1` DOMAIN.
     */
    private const val TRUNCATE_LEN = 16
    private const val DECIMAL_DIGITS = 40
    private const val GROUP = 5

    /**
     * Безопасностный номер для пары dest-hash (hex, [AddressWidth.HEX_CHARS]
     * символов каждый). Симметричен: `compute(a, b) == compute(b, a)`.
     *
     * @throws IllegalArgumentException если hex невалиден / не [DEST_HASH_LEN]
     *   байт.
     */
    fun compute(myDestHashHex: String, peerDestHashHex: String): String {
        val a = hexToBytes(myDestHashHex)
        val b = hexToBytes(peerDestHashHex)
        require(a.size == DEST_HASH_LEN && b.size == DEST_HASH_LEN) {
            "dest-hash должен быть $DEST_HASH_LEN байт"
        }
        val (lo, hi) = if (unsignedCompare(a, b) <= 0) a to b else b to a

        val md = MessageDigest.getInstance("SHA-256")
        md.update(DOMAIN)
        md.update(lo)
        md.update(hi)
        val digest = md.digest()

        val truncated = digest.copyOfRange(0, TRUNCATE_LEN)
        // signum=1 → беззнаковая big-endian интерпретация (без знакового бита).
        val decimal = BigInteger(1, truncated).toString()
            .padStart(DECIMAL_DIGITS, '0')

        return decimal.chunked(GROUP).joinToString(" ")
    }

    /** Лексикографическое сравнение байтов как unsigned. */
    private fun unsignedCompare(x: ByteArray, y: ByteArray): Int {
        for (i in x.indices) {
            val xi = x[i].toInt() and 0xFF
            val yi = y[i].toInt() and 0xFF
            if (xi != yi) return xi - yi
        }
        return 0
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "hex нечётной длины" }
        return ByteArray(hex.length / 2) { i ->
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "невалидный hex-символ" }
            ((hi shl 4) or lo).toByte()
        }
    }
}
