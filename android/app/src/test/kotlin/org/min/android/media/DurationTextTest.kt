// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-335: a video's length as the bubble and the player show it. */
class DurationTextTest {

    @Test
    fun minutes_and_hours() {
        assertEquals("0:00", durationText(0))
        assertEquals("0:00", durationText(-5))
        assertEquals("0:07", durationText(7_999))
        assertEquals("12:34", durationText((12 * 60 + 34) * 1000L))
        assertEquals("59:59", durationText(3_599_000))
        assertEquals("1:00:00", durationText(3_600_000))
        assertEquals("1:02:03", durationText((3600 + 2 * 60 + 3) * 1000L))
    }
}
