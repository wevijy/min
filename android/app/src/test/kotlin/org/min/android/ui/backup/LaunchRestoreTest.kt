// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-190: a restore that tore the node down always brings it back. */
class LaunchRestoreTest {

    @Test
    fun a_scope_cancelled_mid_restore_still_finishes_it() = runTest {
        val screenScope = CoroutineScope(Job() + StandardTestDispatcher(testScheduler))
        val applying = CompletableDeferred<Unit>()
        val events = mutableListOf<String>()

        screenScope.launchRestore(
            teardown = { events += "teardown" },
            apply = {
                applying.await()
                events += "apply"
                true
            },
            finish = { events += "finish:$it" },
        )
        runCurrent()
        assertEquals(listOf("teardown"), events)

        screenScope.cancel()
        applying.complete(Unit)
        advanceUntilIdle()

        assertEquals(listOf("teardown", "apply", "finish:true"), events)
    }

    /**
     * TASK-306 B F4: the teardown waits for the node to stop, so no late
     * write of the old node lands after `apply` moved its files to staging.
     */
    @Test
    fun apply_waits_for_the_node_to_stop() = runTest {
        val screenScope = CoroutineScope(Job() + StandardTestDispatcher(testScheduler))
        val stopped = CompletableDeferred<Unit>()
        val events = mutableListOf<String>()

        screenScope.launchRestore(
            teardown = {
                stopped.await()
                events += "node stopped"
            },
            apply = {
                events += "apply"
                true
            },
            finish = { events += "finish:$it" },
        )
        runCurrent()
        assertEquals("apply ran before the node stopped", emptyList<String>(), events)

        stopped.complete(Unit)
        advanceUntilIdle()
        assertEquals(listOf("node stopped", "apply", "finish:true"), events)
    }
}
