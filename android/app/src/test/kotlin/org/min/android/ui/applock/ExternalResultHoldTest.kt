// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-567: under the app lock a backup saved through the system picker came
 * out 0 bytes and Min said nothing — the picker is another app, the process
 * went to the background, the lock replaced the screen that waited for the
 * result, and the result was lost (emulator, API 35). A picker Min opened
 * defers the PIN screen of that one backgrounding; the next one locks as before.
 */
class ExternalResultHoldTest {

    @Test
    fun the_backgrounding_a_picker_causes_is_held_once() {
        val hold = ExternalResultHold()
        hold.launched(nowMs = 1_000)
        assertTrue(hold.takeAtStop(nowMs = 1_700))
        assertFalse(hold.takeAtStop(nowMs = 1_800))
    }

    @Test
    fun without_a_picker_the_backgrounding_locks() {
        assertFalse(ExternalResultHold().takeAtStop(nowMs = 1_000))
    }

    @Test
    fun a_picker_already_back_holds_nothing() {
        val hold = ExternalResultHold()
        hold.launched(nowMs = 1_000)
        hold.returned()
        assertFalse(hold.takeAtStop(nowMs = 1_700))
    }

    @Test
    fun a_launch_no_backgrounding_followed_soon_holds_nothing() {
        val hold = ExternalResultHold()
        hold.launched(nowMs = 1_000)
        assertFalse(hold.takeAtStop(nowMs = 1_000 + ExternalResultHold.LAUNCH_TO_STOP_MAX_MS + 1))
    }
}
