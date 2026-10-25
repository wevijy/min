// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-464 bug 2: the metrics loop kept its last line across a journal
 * rotation, so the new journal had no metrics line until a counter moved.
 * The control is the same line in the same journal, which stays out.
 */
class DiagLineGateTest {

    @Test
    fun a_new_journal_takes_the_unchanged_line_again() {
        val gate = DiagLineGate()
        val passed = listOf(
            gate.pass("metrics rx=1", 1),
            gate.pass("metrics rx=1", 1),
            gate.pass("metrics rx=1", 2),
            gate.pass("metrics rx=1", 2),
            gate.pass("metrics rx=2", 2),
        )
        assertEquals(listOf(true, false, true, false, true), passed)
    }
}
