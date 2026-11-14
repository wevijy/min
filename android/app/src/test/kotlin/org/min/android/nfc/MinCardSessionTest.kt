// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-398: the card side (HCE) of the exchange in one tap. The reader
 * reads our card as before and then writes its own back in the same
 * session (BEGIN, UPDATE by index, END). Plain Kotlin: the service only
 * forwards APDUs here.
 */
class MinCardSessionTest {

    private fun payload(size: Int, seed: Int = 1): ByteArray =
        ByteArray(size) { ((it * 31 + seed) and 0xFF).toByte() }

    private val mine = payload(7090 + 12, seed = 3)
    private val theirs = payload(7090 + 40, seed = 5)

    private class Recorder {
        val steps = mutableListOf<NfcStep>()
        val received = mutableListOf<ByteArray>()
    }

    private fun session(card: ByteArray? = mine, rec: Recorder = Recorder()) =
        MinCardSession(card = { card }, onStep = { rec.steps += it }, onReceived = { rec.received += it })

    private fun sw(response: ByteArray) = MinCardApdu.statusOf(response)

    private fun readAll(s: MinCardSession, card: ByteArray) {
        assertEquals(MinCardApdu.SW_OK, sw(s.process(MinCardApdu.selectApdu())))
        for (i in 0 until MinCardApdu.chunkCount(card.size)) {
            assertEquals(MinCardApdu.SW_OK, sw(s.process(MinCardApdu.readApdu(i))))
        }
    }

    private fun writeChunks(s: MinCardSession, card: ByteArray, indices: Iterable<Int>) {
        for (i in indices) {
            val r = s.process(MinCardApdu.updateApdu(i, MinCardApdu.chunkOf(card, i)!!))
            assertEquals("UPDATE $i", MinCardApdu.SW_OK, sw(r))
        }
    }

    @Test
    fun a_reader_on_the_old_protocol_reads_the_card_and_leaves_one_way() {
        val rec = Recorder()
        val s = session(rec = rec)
        val header = s.process(MinCardApdu.selectApdu())
        assertEquals("the header stays the v1 one old readers parse", MinCardApdu.header(mine.size).toList(), MinCardApdu.bodyOf(header)!!.toList())
        val total = MinCardApdu.chunkCount(mine.size)
        val got = (0 until total).flatMap { MinCardApdu.bodyOf(s.process(MinCardApdu.readApdu(it)))!!.toList() }
        assertArrayEquals(mine, got.toByteArray())

        val end = s.deactivated()
        assertEquals(SessionEnd(sentAll = true, writeStarted = false, received = false), end)
        assertEquals(NfcStep.Found, rec.steps.first())
        assertEquals(NfcStep.Sending(total, total), rec.steps.last())
        assertTrue(rec.received.isEmpty())
    }

    @Test
    fun the_reader_writes_its_card_back_in_the_same_session() {
        val rec = Recorder()
        val s = session(rec = rec)
        readAll(s, mine)
        val total = MinCardApdu.chunkCount(theirs.size)

        assertEquals(MinCardApdu.SW_OK, sw(s.process(MinCardApdu.writeBeginApdu(theirs.size))))
        writeChunks(s, theirs, (0 until total).reversed())
        assertEquals(MinCardApdu.SW_OK, sw(s.process(MinCardApdu.writeEndApdu())))

        assertEquals(1, rec.received.size)
        assertArrayEquals(theirs, rec.received.single())
        assertEquals(NfcStep.Receiving(total, total), rec.steps.last())
        assertEquals(SessionEnd(sentAll = true, writeStarted = true, received = true), s.deactivated())
    }

    @Test
    fun a_partial_write_back_delivers_nothing() {
        val rec = Recorder()
        val s = session(rec = rec)
        readAll(s, mine)
        val total = MinCardApdu.chunkCount(theirs.size)
        assertEquals(MinCardApdu.SW_OK, sw(s.process(MinCardApdu.writeBeginApdu(theirs.size))))
        writeChunks(s, theirs, 0 until total - 1)

        assertEquals(MinCardApdu.SW_WRITE_INCOMPLETE, sw(s.process(MinCardApdu.writeEndApdu())))
        assertTrue("an incomplete card is not handed on", rec.received.isEmpty())
        // The field drops before the missing chunk arrives.
        assertEquals(SessionEnd(sentAll = true, writeStarted = true, received = false), s.deactivated())
        assertTrue(rec.received.isEmpty())
    }

    @Test
    fun a_new_select_starts_a_clean_session() {
        val rec = Recorder()
        val s = session(rec = rec)
        readAll(s, mine)
        s.process(MinCardApdu.writeBeginApdu(theirs.size))
        writeChunks(s, theirs, 0 until 3)
        s.deactivated()

        // The next touch: the old half-write is gone, UPDATE needs a BEGIN again.
        assertEquals(MinCardApdu.SW_OK, sw(s.process(MinCardApdu.selectApdu())))
        val r = s.process(MinCardApdu.updateApdu(3, MinCardApdu.chunkOf(theirs, 3)!!))
        assertEquals(MinCardApdu.SW_NO_WRITE, sw(r))
    }

    @Test
    fun write_commands_are_refused_out_of_turn_or_out_of_bounds() {
        val s = session()
        assertEquals(MinCardApdu.SW_OK, sw(s.process(MinCardApdu.selectApdu())))
        assertEquals(MinCardApdu.SW_NO_WRITE, sw(s.process(MinCardApdu.writeEndApdu())))
        assertEquals(MinCardApdu.SW_NO_WRITE, sw(s.process(MinCardApdu.updateApdu(0, ByteArray(10)))))
        assertEquals(
            "a foreign length must not size our buffer",
            MinCardApdu.SW_WRONG_DATA,
            sw(s.process(MinCardApdu.writeBeginApdu(MinCardApdu.MAX_CARD_BYTES + 1))),
        )
        assertEquals(MinCardApdu.SW_OK, sw(s.process(MinCardApdu.writeBeginApdu(theirs.size))))
        assertEquals(
            "a chunk of the wrong length",
            MinCardApdu.SW_BAD_INDEX,
            sw(s.process(MinCardApdu.updateApdu(0, ByteArray(10)))),
        )
        assertEquals(
            "an index past the card",
            MinCardApdu.SW_BAD_INDEX,
            sw(s.process(MinCardApdu.updateApdu(999, ByteArray(MinCardApdu.CHUNK_SIZE)))),
        )
    }

    @Test
    fun a_disarmed_phone_refuses_reads_and_writes() {
        val rec = Recorder()
        val s = session(card = null, rec = rec)
        assertEquals(MinCardApdu.SW_NOT_ARMED, sw(s.process(MinCardApdu.selectApdu())))
        assertEquals(MinCardApdu.SW_NOT_ARMED, sw(s.process(MinCardApdu.writeBeginApdu(theirs.size))))
        assertTrue(rec.steps.isEmpty())
        assertNull("no session to report", s.deactivated())
    }

    @Test
    fun unknown_commands_keep_their_status_words() {
        val s = session()
        assertEquals(MinCardApdu.SW_INS_NOT_SUPPORTED, sw(s.process(byteArrayOf(0x80.toByte(), 0x01, 0, 0, 0))))
        assertEquals(MinCardApdu.SW_CLA_NOT_SUPPORTED, sw(s.process(byteArrayOf(0x42, 0x01, 0, 0, 0))))
    }

    @Test
    fun write_apdus_roundtrip() {
        val chunk = payload(MinCardApdu.CHUNK_SIZE)
        assertEquals(7100, MinCardApdu.writeBeginLength(MinCardApdu.writeBeginApdu(7100)))
        val (index, body) = MinCardApdu.update(MinCardApdu.updateApdu(513, chunk))!!
        assertEquals(513, index)
        assertArrayEquals(chunk, body)
        assertTrue(MinCardApdu.isWriteEnd(MinCardApdu.writeEndApdu()))
        assertNull("a READ is not an UPDATE", MinCardApdu.update(MinCardApdu.readApdu(1)))
        assertTrue("an UPDATE fits a short APDU", MinCardApdu.updateApdu(0, chunk).size <= 261)
    }
}
