// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-428: "Stop" until Min is opened again, on one service instance. */
class StopGateTest {

    @Test
    fun a_stop_without_a_later_start_removes_the_service() {
        val gate = StopGate()
        gate.stop()
        assertTrue(gate.finishStop())
    }

    /** Min on screen: the binding kept the instance, its node is stopped. */
    @Test
    fun opening_min_after_the_stop_finished_revives_the_instance() {
        val gate = StopGate()
        gate.stop()
        assertTrue(gate.finishStop())
        assertTrue(gate.start())
    }

    /** Stop, then Min opened before the node finished stopping. */
    @Test
    fun a_start_before_the_stop_finished_revives_and_cancels_the_tail() {
        val gate = StopGate()
        gate.stop()
        assertTrue(gate.start())
        assertFalse("the tail would remove the revived notification", gate.finishStop())
    }

    @Test
    fun a_start_on_a_running_instance_changes_nothing() {
        val gate = StopGate()
        assertFalse(gate.start())
        assertFalse(gate.finishStop())
    }
}
