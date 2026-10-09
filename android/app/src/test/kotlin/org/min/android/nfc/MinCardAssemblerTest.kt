// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ONBOARD-1-NFC: assembling a card from chunks. A second layer, checkable without
 * hardware: here exactly those outcomes are modelled that NFC gives all the time —
 * a field cut off in the middle, a chunk repeated after a retry, arrival out of order.
 */
class MinCardAssemblerTest {

    private companion object {
        const val CARD_FIXED_LEN = 7058
    }

    private fun payload(size: Int): ByteArray =
        ByteArray(size) { ((it * 31 + 7) and 0xFF).toByte() }

    private fun assembler(size: Int): MinCardAssembler =
        MinCardAssembler.fromSelectResponse(MinCardApdu.header(size))!!

    /** A full exchange, as the reader mode runs it. */
    private fun exchange(card: ByteArray, order: List<Int>): MinCardAssembler {
        val asm = assembler(card.size)
        for (i in order) {
            assertTrue("chunk $i rejected", asm.accept(i, MinCardApdu.chunkOf(card, i)!!))
        }
        return asm
    }

    @Test
    fun `a real card reassembles byte for byte`() {
        val card = payload(CARD_FIXED_LEN)
        val asm = exchange(card, (0 until 30).toList())
        assertTrue(asm.isComplete)
        assertArrayEquals(card, asm.payload())
    }

    @Test
    fun `out of order delivery still reassembles`() {
        val card = payload(CARD_FIXED_LEN)
        val asm = exchange(card, (0 until 30).shuffled(java.util.Random(7)))
        assertTrue(asm.isComplete)
        assertArrayEquals(card, asm.payload())
    }

    @Test
    fun `a repeated chunk after a retry is not counted twice`() {
        // The field was cut off, the reader re-read the already accepted chunks. If we counted
        // the repeat as a second one, the assembly would "complete" with a hole — i.e. the card
        // would go
        // into parsing with zeros inside and die as a "bad signature".
        val card = payload(CARD_FIXED_LEN)
        val asm = exchange(card, listOf(0, 1, 2, 0, 1, 2))
        assertEquals(3, asm.receivedCount)
        assertFalse(asm.isComplete)
    }

    @Test
    fun `an incomplete card yields nothing`() {
        val card = payload(CARD_FIXED_LEN)
        val asm = exchange(card, (0 until 29).toList())
        assertFalse(asm.isComplete)
        assertNull("an incompletely downloaded card must be null, not a zero-filled buffer", asm.payload())
        assertEquals(listOf(29), asm.missing())
    }

    @Test
    fun `missing lists exactly what the retry must fetch`() {
        val card = payload(CARD_FIXED_LEN)
        val asm = exchange(card, (0 until 30).toList() - listOf(3, 17))
        assertEquals(listOf(3, 17), asm.missing())

        assertTrue(asm.accept(3, MinCardApdu.chunkOf(card, 3)!!))
        assertTrue(asm.accept(17, MinCardApdu.chunkOf(card, 17)!!))
        assertTrue(asm.isComplete)
        assertArrayEquals(card, asm.payload())
    }

    @Test
    fun `a short chunk in the middle is refused`() {
        // Silently accepting a short chunk = leaving zeros in the buffer. Zeros are
        // valid bytes, and the defect would surface as "the card failed
        // verification", not as "it was under-fetched".
        val card = payload(CARD_FIXED_LEN)
        val asm = assembler(card.size)
        assertFalse(asm.accept(0, MinCardApdu.chunkOf(card, 0)!!.copyOfRange(0, 100)))
        assertEquals(0, asm.receivedCount)
    }

    @Test
    fun `a long chunk is refused`() {
        val card = payload(CARD_FIXED_LEN)
        val asm = assembler(card.size)
        assertFalse(asm.accept(0, ByteArray(MinCardApdu.CHUNK_SIZE + 1)))
        assertEquals(0, asm.receivedCount)
    }

    @Test
    fun `a full sized last chunk is refused when the tail is short`() {
        // The other side of the same check: the last chunk is shorter, and a full
        // one in its place would overflow the buffer.
        val card = payload(CARD_FIXED_LEN)
        val asm = assembler(card.size)
        val last = asm.chunkCount - 1
        assertFalse(asm.accept(last, ByteArray(MinCardApdu.CHUNK_SIZE)))
        assertTrue(asm.accept(last, MinCardApdu.chunkOf(card, last)!!))
    }

    @Test
    fun `an index outside the card is refused`() {
        val asm = assembler(CARD_FIXED_LEN)
        assertFalse(asm.accept(-1, ByteArray(MinCardApdu.CHUNK_SIZE)))
        assertFalse(asm.accept(asm.chunkCount, ByteArray(MinCardApdu.CHUNK_SIZE)))
        assertEquals(0, asm.receivedCount)
    }

    @Test
    fun `a card that is exactly one chunk still works`() {
        val card = payload(MinCardApdu.CHUNK_SIZE)
        val asm = exchange(card, listOf(0))
        assertEquals(1, asm.chunkCount)
        assertTrue(asm.isComplete)
        assertArrayEquals(card, asm.payload())
    }

    @Test
    fun `a foreign select response builds no assembler`() {
        assertNull(MinCardAssembler.fromSelectResponse(ByteArray(0)))
        assertNull(MinCardAssembler.fromSelectResponse(MinCardApdu.header(0)))
        assertNotNull(MinCardAssembler.fromSelectResponse(MinCardApdu.header(CARD_FIXED_LEN)))
    }
}
