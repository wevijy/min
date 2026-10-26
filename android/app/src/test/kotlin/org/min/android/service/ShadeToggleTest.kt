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
 */
class ShadeToggleTest {

    /** Transport of one node: an apply stops what runs, then starts — which needs the key. */
    private class FakeNode(var running: Pair<Boolean, Boolean>?, var keyLocked: Boolean) {
        var persisted: Pair<Boolean, Boolean> = running ?: (false to false)
        var applies = 0

        fun toggle(wifiInterface: String? = "wlan0") = ShadeToggle(
            persisted = { persisted },
            wifiInterface = { wifiInterface },
            keyLocked = { keyLocked },
            persist = { wifi, ble -> persisted = wifi to ble },
            apply = { wifi, ble, _ ->
                applies++
                running = null
                if (keyLocked) error("DekLocked")
                running = if (wifi || ble) wifi to ble else null
            },
        )
    }

    @Test
    fun locked_key_keeps_the_running_transport_and_its_buttons() = runTest {
        val node = FakeNode(running = true to true, keyLocked = true)
        val outcome = runCatching { node.toggle().tap(wifiTap = false) }.getOrNull()
        assertEquals("still running as before", true to true, node.running)
        assertEquals("buttons read what runs", true to true, node.persisted)
        assertEquals(0, node.applies)
        assertEquals(ShadeOutcome.KEY_LOCKED, outcome)
    }

    /** All off while locked is refused too: an off node could not be brought back by the shade. */
    @Test
    fun locked_key_refuses_every_button() = runTest {
        for (wifiTap in listOf(true, false)) {
            val node = FakeNode(running = true to false, keyLocked = true)
            val outcome = runCatching { node.toggle().tap(wifiTap) }.getOrNull()
            assertEquals(ShadeOutcome.KEY_LOCKED, outcome)
            assertEquals(true to false, node.running)
            assertEquals(true to false, node.persisted)
        }
    }

    @Test
    fun unlocked_key_applies_and_persists_the_new_set() = runTest {
        val node = FakeNode(running = true to true, keyLocked = false)
        assertEquals(ShadeOutcome.APPLIED, node.toggle().tap(wifiTap = false))
        assertEquals(true to false, node.running)
        assertEquals(true to false, node.persisted)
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
