// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random
import org.min.android.nfc.NfcStep
import org.min.android.nfc.SessionEnd
import org.min.android.nfc.WriteBack
import org.min.android.ui.nfc.ExchangeRole.CARD
import org.min.android.ui.nfc.ExchangeRole.READER
import org.min.android.ui.nfc.ExchangeStage.CHECKING
import org.min.android.ui.nfc.ExchangeStage.DONE
import org.min.android.ui.nfc.ExchangeStage.FOUND
import org.min.android.ui.nfc.ExchangeStage.RECEIVING
import org.min.android.ui.nfc.ExchangeStage.SENDING

/**
 * TASK-398 (artboard `Exchange`): the ring shows the percent and "stage N
 * of 5". Stage weights 5/45/45/5; the stages run in the order they happen
 * on this phone — the reader receives first, the card side sends first.
 */
class ExchangeProgressTest {

    @Test
    fun the_stages_run_in_the_order_they_happen_on_each_side() {
        assertEquals(listOf(FOUND, RECEIVING, SENDING, CHECKING, DONE), ExchangeProgress(READER, FOUND).stages)
        assertEquals(listOf(FOUND, SENDING, RECEIVING, CHECKING, DONE), ExchangeProgress(CARD, FOUND).stages)
    }

    @Test
    fun the_percent_follows_the_weights() {
        assertEquals(0, ExchangeProgress(READER, FOUND).percent)
        assertEquals(1, ExchangeProgress(READER, FOUND).number)
        assertEquals(5, ExchangeProgress(READER, RECEIVING, 0, 30).percent)
        // The artboard's numbers: 6 of 9 parts received ⇒ 5 + 30.
        assertEquals(35, ExchangeProgress(READER, RECEIVING, 6, 9).percent)
        assertEquals(2, ExchangeProgress(READER, RECEIVING, 6, 9).number)
        assertEquals(50, ExchangeProgress(READER, SENDING, 0, 30).percent)
        assertEquals(70, ExchangeProgress(READER, SENDING, 4, 9).percent)
        assertEquals(3, ExchangeProgress(READER, SENDING, 4, 9).number)
        assertEquals(95, ExchangeProgress(READER, CHECKING).percent)
        assertEquals(4, ExchangeProgress(READER, CHECKING).number)
        assertEquals(100, ExchangeProgress(READER, DONE).percent)
        assertEquals(5, ExchangeProgress(READER, DONE).number)
    }

    @Test
    fun the_card_side_counts_sending_first() {
        assertEquals(2, ExchangeProgress(CARD, SENDING, 3, 30).number)
        assertEquals(5 + 45 * 3 / 30, ExchangeProgress(CARD, SENDING, 3, 30).percent)
        assertEquals(3, ExchangeProgress(CARD, RECEIVING, 30, 30).number)
        assertEquals(95, ExchangeProgress(CARD, RECEIVING, 30, 30).percent)
    }

    @Test
    fun a_count_past_its_total_does_not_overshoot_the_stage() {
        assertEquals(50, ExchangeProgress(READER, RECEIVING, 40, 30).percent)
    }

    @Test
    fun the_log_line_names_the_stage_and_the_percent() {
        assertEquals(
            "nfc exchange: stage 2/5 RECEIVING 35% (6/9, reader)",
            ExchangeProgress(READER, RECEIVING, 6, 9).logLine(),
        )
    }

    @Test
    fun the_reader_names_what_became_of_its_card() {
        assertEquals(ExchangeResult.MUTUAL, readerResult(WriteBack.SENT))
        assertEquals(ExchangeResult.THEIRS_ONLY_OLD_PEER, readerResult(WriteBack.PEER_ONE_WAY))
        assertEquals(ExchangeResult.THEIRS_ONLY_RETRY, readerResult(WriteBack.INTERRUPTED))
        assertEquals(ExchangeResult.THEIRS_ONLY_RETRY, readerResult(WriteBack.NOT_OFFERED))
    }

    @Test
    fun the_card_side_reads_the_end_of_its_session() {
        assertEquals(ExchangeResult.MUTUAL, cardSideResult(SessionEnd(sentAll = true, writeStarted = true, received = true)))
        assertEquals(
            "a reader of an older build reads and leaves",
            ExchangeResult.OURS_ONLY_OLD_PEER,
            cardSideResult(SessionEnd(sentAll = true, writeStarted = false, received = false)),
        )
        assertEquals(
            "the field went during the write-back",
            ExchangeResult.OURS_ONLY_RETRY,
            cardSideResult(SessionEnd(sentAll = true, writeStarted = true, received = false)),
        )
        assertNull(
            "the field went before our card was read: nothing finished",
            cardSideResult(SessionEnd(sentAll = false, writeStarted = false, received = false)),
        )
    }

    @Test
    fun the_steps_of_a_tap_map_to_the_stages_of_its_side() {
        assertEquals(ExchangeProgress(READER, FOUND), NfcStep.Found.progress(READER))
        assertEquals(ExchangeProgress(READER, RECEIVING, 6, 9), NfcStep.Receiving(6, 9).progress(READER))
        assertEquals(ExchangeProgress(CARD, SENDING, 3, 30), NfcStep.Sending(3, 30).progress(CARD))
        assertEquals(ExchangeProgress(CARD, RECEIVING, 1, 30), NfcStep.Receiving(1, 30).progress(CARD))
    }

    @Test
    fun the_role_flips_only_between_taps() {
        assertTrue("idle card side turns reader", nextReading(reading = false, busy = false))
        assertFalse("idle reader turns card side", nextReading(reading = true, busy = false))
        assertTrue("a read in progress is not cut off", nextReading(reading = true, busy = true))
        assertFalse(
            "reader mode would end card emulation mid-session",
            nextReading(reading = false, busy = true),
        )
    }

    @Test
    fun the_role_window_stays_in_its_bounds() {
        val windows = (0 until 500).map { roleWindowMs(Random(it)) }
        assertTrue(windows.all { it in 300L..800L })
        assertTrue("drawn anew, not a constant", windows.toSet().size > 50)
    }

    @Test
    fun only_a_mutual_exchange_stops_the_tapping() {
        assertTrue(ExchangeResult.MUTUAL.final)
        val open = ExchangeResult.entries - ExchangeResult.MUTUAL
        assertEquals(4, open.size)
        assertTrue("a one-way end waits for another touch", open.none { it.final })
    }
}
