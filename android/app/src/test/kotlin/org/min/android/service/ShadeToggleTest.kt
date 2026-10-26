// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-471: a notification button tapped while the device key is locked
 * (Min in the background) took the transport down and could not bring it
 * back — the node start needs the key. The tap must never stop what cannot
 * start again, and the buttons must read what runs.
 *
 * TASK-477: a running node switches Wi-Fi and BLE without a stop and a
 * start, so without the key; the refusal is left for a tap that needs a
 * start.
 */
class ShadeToggleTest {

    /**
     * Transport of one node, as [MinService] applies it: a running node
     * takes a non-empty set by a switch, which needs no key; otherwise an
     * apply stops what runs, then starts — which needs the key.
     */
    private class FakeNode(var running: Pair<Boolean, Boolean>?, var keyLocked: Boolean) {
        var persisted: Pair<Boolean, Boolean> = running ?: (false to false)
        var applies = 0
        var keyProbes = 0

        fun switchesHot(wifi: Boolean, ble: Boolean) = running != null && (wifi || ble)

        fun toggle(wifiInterface: String? = "wlan0") = ShadeToggle(
            persisted = { persisted },
            wifiInterface = { wifiInterface },
            keyLocked = {
                keyProbes++
                keyLocked
            },
            hot = ::switchesHot,
            persist = { wifi, ble -> persisted = wifi to ble },
            apply = { wifi, ble, _ ->
                applies++
                if (switchesHot(wifi, ble)) {
                    running = wifi to ble
                } else {
                    running = null
                    if (keyLocked) error("DekLocked")
                    running = if (wifi || ble) wifi to ble else null
                }
            },
        )
    }

    /** TASK-477: the running node switches with the key locked, and the key is not asked. */
    @Test
    fun locked_key_switches_the_running_node() = runTest {
        var taps = 0
        for (wifiTap in listOf(true, false)) {
            val node = FakeNode(running = true to true, keyLocked = true)
            val outcome = node.toggle().tap(wifiTap)
            val want = if (wifiTap) false to true else true to false
            assertEquals(ShadeOutcome.APPLIED, outcome)
            assertEquals("the node runs the new set", want, node.running)
            assertEquals("buttons read what runs", want, node.persisted)
            assertEquals(1, node.applies)
            assertEquals("a switch does not probe the key", 0, node.keyProbes)
            taps++
        }
        assertEquals(2, taps)
    }

    /** The last transport off would stop the node, which the shade could not start again. */
    @Test
    fun locked_key_refuses_a_tap_that_would_stop_the_node() = runTest {
        val node = FakeNode(running = true to false, keyLocked = true)
        val outcome = runCatching { node.toggle().tap(wifiTap = true) }.getOrNull()
        assertEquals(ShadeOutcome.KEY_LOCKED, outcome)
        assertEquals("still running as before", true to false, node.running)
        assertEquals("buttons read what runs", true to false, node.persisted)
        assertEquals(0, node.applies)
    }

    /** No node running: every tap needs a start, which needs the key. */
    @Test
    fun locked_key_refuses_every_button_when_the_node_is_not_running() = runTest {
        for (wifiTap in listOf(true, false)) {
            val node = FakeNode(running = null, keyLocked = true)
            val outcome = runCatching { node.toggle().tap(wifiTap) }.getOrNull()
            assertEquals(ShadeOutcome.KEY_LOCKED, outcome)
            assertEquals(null, node.running)
            assertEquals(false to false, node.persisted)
            assertEquals(0, node.applies)
        }
    }

    @Test
    fun unlocked_key_applies_and_persists_the_new_set() = runTest {
        val node = FakeNode(running = null, keyLocked = false)
        assertEquals(ShadeOutcome.APPLIED, node.toggle().tap(wifiTap = false))
        assertEquals(false to true, node.running)
        assertEquals(false to true, node.persisted)
        assertEquals(1, node.applies)
    }

    @Test
    fun wifi_without_an_interface_changes_nothing() = runTest {
        val node = FakeNode(running = false to true, keyLocked = false)
        assertEquals(ShadeOutcome.NO_WIFI_INTERFACE, node.toggle(wifiInterface = null).tap(wifiTap = true))
        assertEquals(false to true, node.running)
        assertEquals(false to true, node.persisted)
        assertEquals(0, node.applies)
    }
}
