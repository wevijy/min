// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-658: which messages arrive in motion. */
class MessageArrivalTest {

    @Test
    fun new_messages_at_the_end_arrive() {
        assertEquals(listOf("c"), arrivalsIn(listOf("a", "b", "c"), setOf("a", "b")))
        assertEquals(listOf("c", "d"), arrivalsIn(listOf("a", "b", "c", "d"), setOf("a", "b")))
    }

    @Test
    fun a_load_of_history_stays_still() {
        val loaded = (1..20).map { "m$it" }
        assertEquals("a page of history is not an arrival", emptyList<String>(), arrivalsIn(loaded, emptySet()))
    }

    @Test
    fun nothing_new_or_new_only_above_the_newest_stays_still() {
        assertEquals(emptyList<String>(), arrivalsIn(listOf("a", "b"), setOf("a", "b")))
        assertEquals("an older message loaded above", emptyList<String>(), arrivalsIn(listOf("x", "a", "b"), setOf("a", "b")))
        assertEquals(emptyList<String>(), arrivalsIn(emptyList(), emptySet()))
    }
}
