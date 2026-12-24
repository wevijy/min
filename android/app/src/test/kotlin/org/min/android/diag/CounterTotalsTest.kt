// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-875: the counters of "About" go on from where the last process left them. */
class CounterTotalsTest {
    private var disk: String? = null
    private var writes = 0

    /** One process of Min: a fresh object over the same disk. */
    private fun process() = CounterTotals({ disk }, { disk = it; writes++ })

    @Test
    fun counters_survive_a_restart_of_the_process() {
        val first = process()
        first.take(Counters(rx = 5, tx = 3))
        first.take(Counters(rx = 25, tx = 39, spooled = 2))

        val second = process()
        assertEquals(Counters(rx = 25, tx = 39, spooled = 2), second.take(Counters()))
        assertEquals(Counters(rx = 26, tx = 43, spooled = 2), second.take(Counters(rx = 1, tx = 4)))
    }

    @Test
    fun a_node_started_anew_in_the_same_process_adds_up() {
        val totals = process()
        totals.take(Counters(rx = 10, tx = 10))
        assertEquals(Counters(rx = 11, tx = 12), totals.take(Counters(rx = 1, tx = 2)))
    }

    @Test
    fun the_disk_is_written_only_when_a_counter_moved() {
        val totals = process()
        repeat(3) { totals.take(Counters(rx = 1)) }
        assertEquals(1, writes)
    }

    @Test
    fun counts_of_an_account_that_is_gone_are_cleared() {
        val totals = process()
        totals.take(Counters(rx = 7))
        totals.clear()
        assertEquals(null, disk)
        assertEquals(Counters(rx = 1), totals.take(Counters(rx = 1)))
    }

    @Test
    fun a_damaged_record_counts_from_zero() {
        disk = "1 2 x"
        assertEquals(Counters(tx = 1), process().take(Counters(tx = 1)))
    }
}
