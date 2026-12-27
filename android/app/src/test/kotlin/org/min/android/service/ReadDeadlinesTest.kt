// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-894: a peer that never answers the first read is given up by Min, not by Android. */
@OptIn(ExperimentalCoroutinesApi::class)
class ReadDeadlinesTest {
    private val late = mutableListOf<String>()

    @Test
    fun a_read_nobody_answers_is_given_up_once() = runTest {
        val reads = ReadDeadlines(backgroundScope, WAIT_MS)
        reads.asked("a") { late += "a" }
        advanceTimeBy(WAIT_MS)
        assertEquals("not before its time", emptyList<String>(), late)
        runCurrent()
        assertEquals(listOf("a"), late)
        advanceTimeBy(10 * WAIT_MS)
        assertEquals("once", listOf("a"), late)
    }

    @Test
    fun an_answered_read_is_left_alone_and_another_link_is_not() = runTest {
        val reads = ReadDeadlines(backgroundScope, WAIT_MS)
        reads.asked("a") { late += "a" }
        reads.asked("b") { late += "b" }
        reads.ended("a")
        advanceTimeBy(2 * WAIT_MS)
        assertEquals(listOf("b"), late)
    }

    @Test
    fun a_new_read_starts_the_wait_over_and_a_stopped_radio_ends_it() = runTest {
        val reads = ReadDeadlines(backgroundScope, WAIT_MS)
        reads.asked("a") { late += "first" }
        advanceTimeBy(WAIT_MS / 2)
        reads.asked("a") { late += "second" }
        advanceTimeBy(WAIT_MS / 2 + 1)
        assertEquals("the first wait is over", emptyList<String>(), late)
        reads.clear()
        advanceTimeBy(2 * WAIT_MS)
        assertEquals(emptyList<String>(), late)
    }

    private companion object {
        const val WAIT_MS = 4_000L
    }
}
