// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-662: the speed cycle of voice notes and how a speed is printed. */
class PlaybackSpeedsTest {

    @Test
    fun the_voice_cycle_is_one_one_and_a_half_two_and_round() {
        val seen = generateSequence(PlaybackSpeeds.NORMAL) { PlaybackSpeeds.nextVoice(it) }.take(4).toList()
        assertEquals(listOf(1f, 1.5f, 2f, 1f), seen)
        assertEquals("a speed off the cycle starts it over", 1f, PlaybackSpeeds.nextVoice(1.25f))
    }

    @Test
    fun a_speed_is_printed_in_the_reader_s_locale() {
        assertEquals("1,5", PlaybackSpeeds.number(1.5f, Locale.forLanguageTag("ru")))
        assertEquals("1.25", PlaybackSpeeds.number(1.25f, Locale.ENGLISH))
        assertEquals("2", PlaybackSpeeds.number(2f, Locale.ENGLISH))
        assertEquals("0,5", PlaybackSpeeds.number(0.5f, Locale.forLanguageTag("ru")))
    }
}
