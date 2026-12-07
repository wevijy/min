// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-656: where a released chat row comes to rest. */
class RowSwipeTest {

    @Test
    fun a_row_released_past_half_its_actions_stays_open() {
        val reveal = 160f
        assertTrue("half shown stays open", rowSwipeOpens(80f, reveal))
        assertTrue("all shown stays open", rowSwipeOpens(160f, reveal))
        assertFalse("less than half snaps shut", rowSwipeOpens(79f, reveal))
        assertFalse("untouched stays shut", rowSwipeOpens(0f, reveal))
        assertFalse("a row without actions never opens", rowSwipeOpens(0f, 0f))
    }

    /** TASK-658: the haptic tick comes once, when the drag crosses the point where release opens. */
    @Test
    fun crossing_half_the_actions_arms_the_row_once() {
        val swipe = RowSwipe(CoroutineScope(Dispatchers.Unconfined), revealPx = 160f)
        var armed = 0
        swipe.onArmed = { armed++ }
        var offset = swipe.next(0f, 70f)
        assertEquals("short of half", 0, armed)
        offset = swipe.next(offset, 20f)
        assertEquals("crossed half", 1, armed)
        offset = swipe.next(offset, 40f)
        assertEquals("further on, no second tick", 1, armed)
        swipe.next(offset, -100f)
        assertEquals("back under half, no tick", 1, armed)
    }
}
