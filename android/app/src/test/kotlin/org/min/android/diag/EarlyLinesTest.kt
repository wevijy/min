// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-464 bug 3: lines logged before the journal opens reach it when it
 * does, first and in order; past the cap they are counted, not lost
 * silently. The control is a line after the opening, written at once.
 */
class EarlyLinesTest {

    private val written = mutableListOf<String>()
    private val early = EarlyLines(2) { level, tag, text -> written += "$level $tag $text" }

    @Test
    fun lines_before_the_opening_wait_and_keep_their_order() {
        early.note('I', "app", "MinService created")
        early.note('I', "app", "MinService start")
        assertEquals(emptyList<String>(), written)
        early.open()
        early.note('I', "app", "transport apply")
        assertEquals(listOf("I app MinService created", "I app MinService start", "I app transport apply"), written)
    }

    @Test
    fun past_the_cap_the_lines_are_counted() {
        repeat(5) { early.note('I', "app", "line $it") }
        early.open()
        early.open()
        assertEquals(listOf("I app line 0", "I app line 1", "W min_diag early lines dropped: 3"), written)
    }
}
