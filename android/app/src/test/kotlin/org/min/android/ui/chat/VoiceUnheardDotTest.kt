// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-426: the "not heard" dot sits on our voice note the peer has not
 * started, and with "Read receipts" off on none at all (AC#3).
 */
class VoiceUnheardDotTest {

    private val ours = ChatMsg(id = "m", mine = true, text = "", timeMs = 1L, voice = true, lxmfTimestampF64 = 1.0)

    @Test
    fun our_unheard_voice_has_the_dot_with_receipts_on() {
        assertTrue(showsUnheardDot(ours, receiptsOn = true))
    }

    @Test
    fun with_receipts_off_no_voice_has_the_dot() {
        assertFalse(showsUnheardDot(ours, receiptsOn = false))
    }

    @Test
    fun a_heard_voice_theirs_or_a_plain_file_has_no_dot() {
        assertFalse("heard", showsUnheardDot(ours.copy(heardAtMs = 5L), receiptsOn = true))
        assertFalse("theirs", showsUnheardDot(ours.copy(mine = false), receiptsOn = true))
        assertFalse("not a voice", showsUnheardDot(ours.copy(voice = false), receiptsOn = true))
    }
}
