// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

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
}
