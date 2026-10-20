// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-420 (b): a lease puts off the backgrounding lock of the device DEK
 * while an install session is written, and never longer than its limit.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DekHoldTest {

    private var locks = 0

    @Test
    fun without_a_lease_the_lock_is_immediate() = runTest {
        val hold = DekHold(backgroundScope) { locks++ }
        hold.lockOrDefer()
        assertEquals("control: no lease, nothing to put off", 1, locks)
    }

    @Test
    fun a_lease_puts_the_lock_off_until_it_ends() = runTest {
        val hold = DekHold(backgroundScope) { locks++ }
        val lease = hold.acquire(LIMIT_MS)
        hold.lockOrDefer()
        assertEquals("the key stays open while the session is written", 0, locks)
        lease.release()
        assertEquals("the lock put off is done when the lease ends", 1, locks)
    }

    @Test
    fun a_lease_ended_in_the_foreground_does_not_lock() = runTest {
        val hold = DekHold(backgroundScope) { locks++ }
        val lease = hold.acquire(LIMIT_MS)
        lease.release()
        assertEquals(0, locks)
    }

    @Test
    fun an_unlock_after_the_deferral_cancels_it() = runTest {
        val hold = DekHold(backgroundScope) { locks++ }
        val lease = hold.acquire(LIMIT_MS)
        hold.lockOrDefer()
        // The user came back and the UI unlocked the key itself.
        hold.onUnlocked()
        lease.release()
        assertEquals("a lock owed to the background is not done in the foreground", 0, locks)
    }

    @Test
    fun the_lease_expires_at_its_limit() = runTest {
        val hold = DekHold(backgroundScope) { locks++ }
        val lease = hold.acquire(LIMIT_MS)
        hold.lockOrDefer()
        advanceTimeBy(LIMIT_MS - 1)
        runCurrent()
        assertEquals("still inside the limit", 0, locks)
        advanceTimeBy(2)
        runCurrent()
        assertEquals("the limit locks the key though the writer still runs", 1, locks)
        lease.release()
        assertEquals("a late release does not lock twice", 1, locks)
    }

    @Test
    fun a_second_release_is_a_no_op() = runTest {
        val hold = DekHold(backgroundScope) { locks++ }
        val lease = hold.acquire(LIMIT_MS)
        hold.lockOrDefer()
        lease.release()
        lease.release()
        hold.lockOrDefer()
        assertEquals("one lock for the deferral, one for the later backgrounding", 2, locks)
    }

    @Test
    fun the_lock_waits_for_the_last_lease() = runTest {
        val hold = DekHold(backgroundScope) { locks++ }
        val first = hold.acquire(LIMIT_MS)
        val second = hold.acquire(LIMIT_MS)
        hold.lockOrDefer()
        first.release()
        assertEquals(0, locks)
        second.release()
        assertEquals(1, locks)
    }

    private companion object {
        const val LIMIT_MS = 60_000L
    }
}
