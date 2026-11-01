// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import uniffi.min_ffi.FfiException

/**
 * TASK-503 (2): a recreated Activity builds its VM while the unlock
 * (`MainActivity.onStart` → `unlockNodeDekAsync`) is still in flight. The
 * history read in that window failed `DekLocked`, nothing read it again, and
 * the chat list stayed empty.
 */
class HistoryUnlockTest {

    @Test
    fun history_load_waits_for_the_unlock() = runTest {
        var keyUnlocked = false
        var reads = 0
        val unlock = CompletableDeferred<Unit>()
        launch {
            keyUnlocked = true
            unlock.complete(Unit)
        }
        val rows = loadOnceUnlocked(awaitUnlock = { unlock.await() }) {
            reads++
            if (!keyUnlocked) throw FfiException.DekLocked("device DEK is locked")
            listOf("row")
        }
        assertEquals("the read after the unlock brings the rows", listOf("row"), rows)
        assertEquals("one read in the window, one after the unlock", 2, reads)
    }

    @Test
    fun a_failure_that_is_not_the_lock_is_not_retried() = runTest {
        var reads = 0
        val rows = loadOnceUnlocked<List<String>>(awaitUnlock = {}) {
            reads++
            throw FfiException.NotRunning("node is not running")
        }
        assertNull(rows)
        assertEquals(1, reads)
    }

    @Test
    fun a_key_that_stays_locked_gives_up_after_the_attempts() = runTest {
        var reads = 0
        val rows = loadOnceUnlocked<List<String>>(awaitUnlock = {}, attempts = 3, retryDelayMs = 10) {
            reads++
            throw FfiException.DekLocked("device DEK is locked")
        }
        assertNull(rows)
        assertEquals(3, reads)
    }
}
