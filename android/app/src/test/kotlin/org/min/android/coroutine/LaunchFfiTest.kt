// SPDX-License-Identifier: Apache-2.0
package org.min.android.coroutine

import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import timber.log.Timber

/**
 * TASK-641 14e: a cancelled FFI call is not a failed one. Cancelling the
 * scope (screen gone, service stopping) must not write "FFI call failed",
 * while a real failure still does.
 */
class LaunchFfiTest {

    private val warnings = mutableListOf<String>()
    private val tree = object : Timber.Tree() {
        override fun log(priority: Int, tag: String?, message: String, t: Throwable?) {
            warnings += "$tag: ${message.lineSequence().first()}"
        }
    }

    @Before
    fun plant() = Timber.plant(tree)

    @After
    fun uproot() = Timber.uproot(tree)

    @Test
    fun a_cancelled_call_is_not_logged_as_failed() = runBlocking {
        val job = launchFfi("cancelled") { awaitCancellation() }
        yield()
        job.cancelAndJoin()
        assertEquals(emptyList<String>(), warnings)
    }

    @Test
    fun a_failed_call_is_logged_once() = runBlocking {
        launchFfi("failing") { error("boom") }.join()
        assertEquals(listOf("failing: FFI call failed"), warnings)
    }
}
