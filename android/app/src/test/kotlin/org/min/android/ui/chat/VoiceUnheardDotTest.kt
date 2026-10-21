// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.service.NodeStateReducer

/**
 * TASK-426: the "not heard" dot sits on our voice note the peer has not
 * started, and with "Read receipts" off on none of ours (AC#3). TASK-446:
 * the peer's voice note the user has not started carries it too, whatever
 * the setting — that state is ours and never leaves the device.
 */
class VoiceUnheardDotTest {

    private val ours = ChatMsg(id = "m", mine = true, text = "", timeMs = 1L, voice = true, lxmfTimestampF64 = 1.0)
    private val theirs = ours.copy(id = "t", mine = false)

    @Test
    fun our_unheard_voice_has_the_dot_with_receipts_on() {
        assertTrue(showsUnheardDot(ours, receiptsOn = true))
    }

    @Test
    fun with_receipts_off_no_voice_of_ours_has_the_dot() {
        assertFalse(showsUnheardDot(ours, receiptsOn = false))
    }

    @Test
    fun their_voice_not_started_has_the_dot_with_receipts_on_or_off() {
        assertTrue("receipts on", showsUnheardDot(theirs, receiptsOn = true))
        assertTrue("receipts off", showsUnheardDot(theirs, receiptsOn = false))
    }

    @Test
    fun their_voice_loses_the_dot_on_its_start() {
        val started = NodeStateReducer.markVoiceHeardHere(listOf(theirs), voiceTsF64 = 1.0, nowMs = 5L)
        assertFalse(showsUnheardDot(started.single(), receiptsOn = false))
    }

    @Test
    fun a_heard_voice_or_a_plain_file_has_no_dot() {
        assertFalse("heard", showsUnheardDot(ours.copy(heardAtMs = 5L), receiptsOn = true))
        assertFalse("theirs heard", showsUnheardDot(theirs.copy(heardAtMs = 5L), receiptsOn = true))
        assertFalse("not a voice", showsUnheardDot(ours.copy(voice = false), receiptsOn = true))
        assertFalse("theirs, not a voice", showsUnheardDot(theirs.copy(voice = false), receiptsOn = true))
    }
}
