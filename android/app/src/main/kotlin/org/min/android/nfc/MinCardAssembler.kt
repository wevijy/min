// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

/**
 * ONBOARD-1-NFC: assembly of a card from chunks on the READING side.
 *
 * A separate class, rather than a couple of lines inside the reader loop, for one reason: this is
 * the part of the NFC exchange that can be verified without a second device. All checks of
 * other parties' numbers live here — the card length and the chunk size come from
 * the other side, and therefore are not trusted.
 *
 * Plain Kotlin, no `android.*` (see `MinCardAssemblerTest`).
 */
class MinCardAssembler(private val header: MinCardApdu.Header) {

    /** How many chunks need to be assembled. */
    val chunkCount: Int = MinCardApdu.chunkCount(header.totalLength, header.chunkSize)

    private val buffer = ByteArray(header.totalLength)
    private val received = BooleanArray(chunkCount)

    /** How many chunks have been accepted so far (for progress in the UI). */
    var receivedCount: Int = 0
        private set

    /** The card is fully assembled. */
    val isComplete: Boolean get() = receivedCount == chunkCount

    /**
     * Accept chunk [index].
     *
     * The length is checked EXACTLY, not "no more than expected": a short chunk in the
     * middle would leave zeros in the buffer, and zeros are valid bytes, so the card would
     * reach parsing as a "corrupt signature" instead of "not fully downloaded".
     *
     * @return `false` — the chunk was rejected (foreign index or foreign length); the buffer
     *   is left untouched in that case.
     */
    fun accept(index: Int, chunk: ByteArray): Boolean {
        if (index !in 0 until chunkCount) return false
        val start = index * header.chunkSize
        val expected = minOf(header.chunkSize, header.totalLength - start)
        if (chunk.size != expected) return false

        chunk.copyInto(buffer, start)
        // A repeat of the same chunk is normal (retry after a field drop), but it must not count
        // as a second one, otherwise the assembly would "complete" with a hole in it.
        if (!received[index]) {
            received[index] = true
            receivedCount++
        }
        return true
    }

    /** Indices of chunks not yet accepted — the retry after a field drop goes by them. */
    fun missing(): List<Int> = received.indices.filterNot { received[it] }

    /** The assembled card; `null` — not yet complete. */
    fun payload(): ByteArray? = if (isComplete) buffer else null

    companion object {
        /**
         * Assembler from the response body to SELECT; `null` — the header is not ours or
         * the numbers in it are invalid (see [MinCardApdu.parseHeader]).
         */
        fun fromSelectResponse(body: ByteArray): MinCardAssembler? =
            MinCardApdu.parseHeader(body)?.let { MinCardAssembler(it) }
    }
}
