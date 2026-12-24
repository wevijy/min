// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.NodeEventMore

/** TASK-871: whose clocks differ, and that this phone's own was set. */
@RunWith(RobolectricTestRunner::class)
class PeerClocksTest {

    private val anya = "ab".repeat(24)

    private fun clock(peer: String, off: Long) = NodeEvent.More(NodeEventMore.ContactClock(peer, off))

    @Test
    fun a_contacts_clock_is_kept_while_it_differs() {
        val clocks = PeerClocks()
        clocks.onEvent(clock(anya.uppercase(), -5 * 3600L))
        assertEquals(mapOf(anya to -5 * 3600L), clocks.off.value)
        clocks.onEvent(clock(anya, 10))
        assertTrue("put right", clocks.off.value.isEmpty())
        clocks.onEvent(clock(anya, 7200))
        clocks.reset()
        assertTrue("another account", clocks.off.value.isEmpty())
    }

    @Test
    fun a_difference_is_said_in_one_unit() {
        assertEquals(RoughTime(RoughUnit.MINUTES, 45), roughTime(-45 * 60L))
        assertEquals(RoughTime(RoughUnit.HOURS, 1), roughTime(59 * 60L + 40))
        assertEquals(RoughTime(RoughUnit.HOURS, 5), roughTime(5 * 3600L - 20))
        assertEquals(RoughTime(RoughUnit.DAYS, 2), roughTime(48 * 3600L))
        assertEquals(RoughTime(RoughUnit.DAYS, 400), roughTime(-400 * 86_400L))
    }

    /** What the node is told over a clock's life: a new watch each time, as after a restart. */
    @Test
    fun a_clock_set_is_told_once_even_if_min_was_not_running() = runBlocking {
        val prefs = RuntimeEnvironment.getApplication().getSharedPreferences("clock-test", Context.MODE_PRIVATE)
        var wall = 1_750_000_000_000L
        var up = 100_000L
        var boot = 3
        val told = mutableListOf<Long>()
        suspend fun look(taken: Boolean = true) = runCatching {
            OwnClockWatch(prefs, { boot }, { wall }, { up }).check {
                check(taken)
                told += it
            }
        }
        look()
        wall += 3_600_000
        up += 3_600_000
        look()
        assertEquals("time passed, nobody set it", emptyList<Long>(), told)

        wall += 3 * 3_600_000 + 30_000
        look(taken = false)
        look()
        look()
        assertEquals("told when the node takes it, once", listOf(3 * 3600L + 30), told)

        boot += 1
        up = 5_000
        wall += 60_000
        look()
        assertEquals("a reboot is no clock set", 1, told.size)
    }
}
