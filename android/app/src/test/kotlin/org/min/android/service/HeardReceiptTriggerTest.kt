// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-426: a voice start asks the core to mark the voice heard, with a
 * receipt only when "Read receipts" is on (AC#3). The once-in-its-life rule
 * lives in the store (`heard_state_tests` in min-ffi); here a replay in the
 * same process does not even ask.
 */
class HeardReceiptTriggerTest {

    private companion object {
        const val ANYA = "a0a0a0a0"
        const val MISHA = "b0b0b0b0"
        const val V1 = 1_761_000_000.25
        const val V2 = 1_761_000_007.5
    }

    private var enabled = true
    private val marked = mutableListOf<Pair<String, Double>>()
    private val receipts = mutableListOf<Pair<String, Double>>()
    private val trigger = HeardReceiptTrigger(enabled = { enabled }) { peer, ts, receipt ->
        marked += peer to ts
        if (receipt) receipts += peer to ts
    }

    @Test
    fun starting_a_voice_reports_it() {
        trigger.onVoiceStarted(ANYA, V1)
        assertEquals(listOf(ANYA to V1), receipts)
    }

    @Test
    fun a_voice_is_asked_for_once_however_often_it_starts() {
        trigger.onVoiceStarted(ANYA, V1)
        trigger.onVoiceStarted(ANYA, V1)
        trigger.onVoiceStarted(ANYA, V2)
        trigger.onVoiceStarted(MISHA, V1)
        trigger.onVoiceStarted(ANYA, V2)
        assertEquals(listOf(ANYA to V1, ANYA to V2, MISHA to V1), receipts)
    }

    @Test
    fun with_receipts_off_nothing_goes_but_the_voice_is_marked() {
        enabled = false
        trigger.onVoiceStarted(ANYA, V1)
        trigger.onVoiceStarted(ANYA, V2)
        assertEquals("receipts sent with the setting off", 0, receipts.size)
        assertEquals("marked with the setting off", listOf(ANYA to V1, ANYA to V2), marked)
    }

    /**
     * TASK-415: a voice heard with the setting off, heard again in the same
     * process with it on, is asked for with a receipt; the store decides
     * whether it goes.
     */
    @Test
    fun a_voice_heard_with_receipts_off_is_asked_again_with_them_on() {
        enabled = false
        trigger.onVoiceStarted(ANYA, V1)
        enabled = true
        trigger.onVoiceStarted(ANYA, V1)
        trigger.onVoiceStarted(ANYA, V1)
        assertEquals(listOf(ANYA to V1), receipts)
    }
}
