// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-415: the line under the wave — "1:34, 324.8 KB" at rest, "0:41 / 1:34" in play. */
class VoiceMetaTextTest {

    @Test
    fun at_rest_duration_then_size() {
        assertEquals("1:34, 324.8 KB", voiceRestText(94_000, "324.8 KB"))
        assertEquals("0:00, 1 KB", voiceRestText(400, "1 KB"))
    }

    @Test
    fun an_unknown_duration_leaves_the_size_alone() {
        assertEquals("324.8 KB", voiceRestText(0, "324.8 KB"))
    }

    @Test
    fun in_play_position_of_duration() {
        assertEquals("0:41 / 1:34", voicePositionText(41_200, 94_000))
        assertEquals("0:41", voicePositionText(41_200, 0))
    }
}
