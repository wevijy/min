// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.async
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FfiException

/**
 * TASK-548: logout and restore pass `MinApp.resetNode`. A model read still
 * waiting for the old key must give up there, not wake on the next
 * identity's unlock and read its store into the old model.
 */
@RunWith(RobolectricTestRunner::class)
class DekUnlocksResetTest {

    @Test
    fun reset_node_drops_a_read_waiting_for_the_key() = runTest {
        val app = RuntimeEnvironment.getApplication() as MinApp
        var reads = 0
        val result = async {
            loadOnceUnlocked<List<String>>(app.dekUnlocks) {
                reads++
                throw FfiException.DekLocked("device DEK is locked")
            }
        }
        advanceUntilIdle()
        app.resetNode()
        app.dekUnlocks.unlocked()
        assertNull("the waiter gave up", result.await())
        assertEquals("no read after the reset", 1, reads)
    }
}
