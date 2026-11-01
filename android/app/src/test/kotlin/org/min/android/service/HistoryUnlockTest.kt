// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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
        val unlocks = DekUnlocks()
        var keyUnlocked = false
        var reads = 0
        launch {
            keyUnlocked = true
            unlocks.unlocked()
        }
        val rows = loadOnceUnlocked(unlocks) {
            reads++
            if (!keyUnlocked) throw FfiException.DekLocked("device DEK is locked")
            listOf("row")
        }
        assertEquals("the read after the unlock brings the rows", listOf("row"), rows)
        assertEquals("one read in the window, one after the unlock", 2, reads)
    }

    /**
     * TASK-548: a model built behind the app lock (`MainActivity.onResume`
     * reaches it before the PIN) reads while the gate still waits. No unlock
     * had been launched, so joining the last one returned at once; a PIN
     * typed slower than the ~3 s retry budget left the chat list empty, and
     * nothing read it again after the unlock.
     */
    @Test
    fun a_history_read_waits_behind_the_app_lock_longer_than_the_retry_budget() = runTest {
        val unlocks = DekUnlocks()
        var keyUnlocked = false
        var reads = 0
        launch {
            delay(PIN_TYPED_AFTER_MS)
            keyUnlocked = true
            unlocks.unlocked()
        }
        val rows = loadOnceUnlocked(unlocks) {
            reads++
            if (!keyUnlocked) throw FfiException.DekLocked("device DEK is locked")
            listOf("row")
        }
        assertEquals("the read after the PIN brings the rows", listOf("row"), rows)
        assertTrue("the read ran after the unlock (virtual $currentTime ms)", currentTime >= PIN_TYPED_AFTER_MS)
        assertEquals("one read before the PIN, one after: no reads on a timer", 2, reads)
    }

    /** TASK-548 control: a key unlocked from the start reads once, at once. */
    @Test
    fun a_history_read_with_the_key_unlocked_from_the_start_reads_once() = runTest {
        var reads = 0
        val rows = loadOnceUnlocked(DekUnlocks()) {
            reads++
            listOf("row")
        }
        assertEquals(listOf("row"), rows)
        assertEquals(1, reads)
        assertEquals("no wait", 0L, currentTime)
    }

    /**
     * TASK-548: an unlock that lands while the read is still running is not
     * missed — the look at the unlocks is taken before the read.
     */
    @Test
    fun an_unlock_during_the_failing_read_is_not_missed() = runTest {
        val unlocks = DekUnlocks()
        var reads = 0
        val rows = loadOnceUnlocked(unlocks) {
            reads++
            if (reads == 1) {
                unlocks.unlocked()
                throw FfiException.DekLocked("device DEK is locked")
            }
            listOf("row")
        }
        assertEquals(listOf("row"), rows)
        assertEquals(2, reads)
    }

    /**
     * TASK-548: logout or restore while a read waits. The waiter gives up
     * instead of reading the next identity's store into the old model.
     */
    @Test
    fun a_reset_while_waiting_drops_the_read() = runTest {
        val unlocks = DekUnlocks()
        var reads = 0
        val result = async { loadOnceUnlocked<List<String>>(unlocks) { reads++; throw FfiException.DekLocked("locked") } }
        advanceUntilIdle()
        unlocks.reset()
        unlocks.unlocked()
        advanceUntilIdle()
        assertTrue("the waiter returned", result.isCompleted)
        assertNull(result.await())
        assertEquals("no read after the reset", 1, reads)
    }

    /** TASK-548: a model cleared while its read waits leaves no waiter behind. */
    @Test
    fun a_cancelled_wait_ends_and_reads_no_more() = runTest {
        val unlocks = DekUnlocks()
        var reads = 0
        val job = launch { loadOnceUnlocked<List<String>>(unlocks) { reads++; throw FfiException.DekLocked("locked") } }
        advanceUntilIdle()
        assertTrue("control: the read waits", job.isActive)
        job.cancel()
        unlocks.unlocked()
        advanceUntilIdle()
        assertFalse(job.isActive)
        assertEquals(1, reads)
    }

    /** TASK-548: a key that stays locked costs one read per unlock, not a loop on a timer. */
    @Test
    fun a_key_that_stays_locked_reads_once_per_unlock() = runTest {
        val unlocks = DekUnlocks()
        var reads = 0
        val job = launch { loadOnceUnlocked<List<String>>(unlocks) { reads++; throw FfiException.DekLocked("locked") } }
        advanceUntilIdle()
        delay(60_000)
        assertEquals("no reads while no unlock lands", 1, reads)
        unlocks.unlocked()
        advanceUntilIdle()
        assertEquals(2, reads)
        job.cancel()
    }

    /**
     * TASK-528: the group history had the same window: every group read
     * `DekLocked`, was skipped, and the groups stayed empty until restart.
     */
    @Test
    fun group_history_load_waits_for_the_unlock() = runTest {
        val unlocks = DekUnlocks()
        var keyUnlocked = false
        val reads = mutableListOf<String>()
        launch {
            delay(PIN_TYPED_AFTER_MS)
            keyUnlocked = true
            unlocks.unlocked()
        }
        val loaded = loadGroupsOnceUnlocked(listOf("g1", "g2", "g3"), unlocks) { gid ->
            reads += gid
            if (!keyUnlocked) throw FfiException.DekLocked("device DEK is locked")
            when (gid) {
                "g2" -> throw FfiException.Store("disk")
                "g3" -> emptyList()
                else -> listOf("$gid-row")
            }
        }
        assertEquals("the reads after the unlock bring the rows", mapOf("g1" to listOf("g1-row")), loaded)
        assertEquals(
            "one read in the window; after the unlock one per group, the failed one not again",
            listOf("g1", "g1", "g2", "g3"),
            reads,
        )
    }

    /**
     * TASK-548: the address read meets a locked key as `Identity` ("identity
     * sealed, but DEK not provided"); with the predicate it waits too.
     */
    @Test
    fun a_sealed_identity_read_waits_for_the_unlock_when_told_so() = runTest {
        val unlocks = DekUnlocks()
        var keyUnlocked = false
        launch {
            delay(PIN_TYPED_AFTER_MS)
            keyUnlocked = true
            unlocks.unlocked()
        }
        val hex = loadOnceUnlocked(unlocks, isLocked = { isDekLocked(it) || it is FfiException.Identity }) {
            if (!keyUnlocked) throw FfiException.Identity("identity error: identity sealed, but DEK not provided")
            "abcd"
        }
        assertEquals("abcd", hex)
    }

    @Test
    fun a_failure_that_is_not_the_lock_is_not_retried() = runTest {
        var reads = 0
        val rows = loadOnceUnlocked<List<String>>(DekUnlocks()) {
            reads++
            throw FfiException.NotRunning("node is not running")
        }
        assertNull(rows)
        assertEquals(1, reads)
    }

    private companion object {
        /** TASK-548: the field PIN came 4.4 s after the failed read; the old budget was about 3 s. */
        const val PIN_TYPED_AFTER_MS = 5_000L
    }
}
