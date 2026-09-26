// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

/**
 * ONBOARD-1-NFC: сборка визитки из чанков на СЧИТЫВАЮЩЕЙ стороне.
 *
 * Отдельный класс, а не пара строк внутри reader-цикла, по одной причине: это
 * та часть NFC-обмена, которую можно проверить без второго аппарата. Здесь же
 * живут все проверки чужих чисел — длина визитки и размер чанка приходят от
 * другой стороны, а значит не доверенны.
 *
 * Чистый Kotlin, без `android.*` (см. `MinCardAssemblerTest`).
 */
class MinCardAssembler(private val header: MinCardApdu.Header) {

    /** Сколько чанков нужно собрать. */
    val chunkCount: Int = MinCardApdu.chunkCount(header.totalLength, header.chunkSize)

    private val buffer = ByteArray(header.totalLength)
    private val received = BooleanArray(chunkCount)

    /** Сколько чанков уже принято (для прогресса в UI). */
    var receivedCount: Int = 0
        private set

    /** Визитка собрана целиком. */
    val isComplete: Boolean get() = receivedCount == chunkCount

    /**
     * Принять чанк [index].
     *
     * Длина проверяется ТОЧНО, а не «не больше ожидаемой»: короткий чанк в
     * середине оставил бы в буфере нули, а нули — валидные байты, и визитка
     * дошла бы до разбора как «испорченная подпись» вместо «недокачана».
     *
     * @return `false` — чанк отвергнут (чужой индекс или чужая длина); буфер
     *   при этом не тронут.
     */
    fun accept(index: Int, chunk: ByteArray): Boolean {
        if (index !in 0 until chunkCount) return false
        val start = index * header.chunkSize
        val expected = minOf(header.chunkSize, header.totalLength - start)
        if (chunk.size != expected) return false

        chunk.copyInto(buffer, start)
        // Повтор того же чанка — норма (ретрай после обрыва поля), но считать
        // его вторым нельзя, иначе сборка «завершится» с дырой.
        if (!received[index]) {
            received[index] = true
            receivedCount++
        }
        return true
    }

    /** Индексы ещё не принятых чанков — по ним идёт ретрай после обрыва. */
    fun missing(): List<Int> = received.indices.filterNot { received[it] }

    /** Собранная визитка; `null` — ещё не целиком. */
    fun payload(): ByteArray? = if (isComplete) buffer else null

    companion object {
        /**
         * Собиратель по телу ответа на SELECT; `null` — заголовок не наш или
         * числа в нём недопустимы (см. [MinCardApdu.parseHeader]).
         */
        fun fromSelectResponse(body: ByteArray): MinCardAssembler? =
            MinCardApdu.parseHeader(body)?.let { MinCardAssembler(it) }
    }
}
