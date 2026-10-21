// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-426: the "heard" receipt goes when the user starts the peer's voice
 * note, once per voice note, and never with "Read receipts" off (AC#3).
 */
class HeardReceiptTriggerTest {

    private companion object {
        const val ANYA = "a0a0a0a0"
        const val MISHA = "b0b0b0b0"
        const val V1 = 1_761_000_000.25
        const val V2 = 1_761_000_007.5
    }

    private var enabled = true
    private val sent = mutableListOf<Pair<String, Double>>()
    private val trigger = HeardReceiptTrigger(enabled = { enabled }) { peer, ts -> sent += peer to ts }

    @Test
    fun starting_a_voice_reports_it() {
        trigger.onVoiceStarted(ANYA, V1)
        assertEquals(listOf(ANYA to V1), sent)
    }

    @Test
    fun a_voice_is_reported_once_however_often_it_starts() {
        trigger.onVoiceStarted(ANYA, V1)
        trigger.onVoiceStarted(ANYA, V1)
        trigger.onVoiceStarted(ANYA, V2)
        trigger.onVoiceStarted(MISHA, V1)
        trigger.onVoiceStarted(ANYA, V2)
        assertEquals(listOf(ANYA to V1, ANYA to V2, MISHA to V1), sent)
    }

    @Test
    fun with_receipts_off_nothing_goes() {
        enabled = false
        trigger.onVoiceStarted(ANYA, V1)
        trigger.onVoiceStarted(ANYA, V2)
        assertEquals("receipts sent with the setting off", 0, sent.size)
        // Control: the same voice started with the setting back on is reported.
        enabled = true
        trigger.onVoiceStarted(ANYA, V1)
        assertEquals(listOf(ANYA to V1), sent)
    }
}
