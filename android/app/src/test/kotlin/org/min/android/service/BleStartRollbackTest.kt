// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-306: a start step that throws rolls the radio back. */
class BleStartRollbackTest {

    @Test
    fun a_throwing_step_rolls_back() {
        var rolledBack = 0
        val ok = runCatching {
            startOrRollBack(
                steps = { throw SecurityException("BLUETOOTH_CONNECT revoked") },
                rollBack = { rolledBack++ },
            )
        }
        assertEquals("the exception escaped", false, ok.isFailure)
        assertFalse(ok.getOrThrow())
        assertEquals(1, rolledBack)
    }

    @Test
    fun a_clean_start_does_not_roll_back() {
        var rolledBack = 0
        assertTrue(startOrRollBack(steps = {}, rollBack = { rolledBack++ }))
        assertEquals(0, rolledBack)
    }
}
