// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.R
import uniffi.min_ffi.FfiException

/**
 * TASK-471: a notification button tapped while the device key is locked
 * (Min in the background) took the transport down and could not bring it
 * back — the node start needs the key. The tap must never stop what cannot
 * start again, and the buttons must read what runs.
 *
 * TASK-477: a running node switches Wi-Fi and BLE without a stop and a
 * start, so without the key; the refusal is left for a tap that needs a
 * start.
 *
 * TASK-480: an apply that fails leaves the buttons at what runs, and the
 * notification says why.
 */
class ShadeToggleTest {

    /**
     * Transport of one node, as [MinService] applies it: a running node
     * takes a non-empty set by a switch, which needs no key; otherwise an
     * apply stops what runs, then starts — which needs the key.
     */
    private class FakeNode(
        var running: Pair<Boolean, Boolean>?,
        var keyLocked: Boolean,
        /** TASK-480: what a switch of the running node throws; it changes nothing. */
        val switchFails: Exception? = null,
        /** TASK-480: what a start throws once the old node is stopped. */
        val startFails: Exception? = null,
    ) {
        var persisted: Pair<Boolean, Boolean> = running ?: (false to false)
        var applies = 0
        var starts = 0
        var keyProbes = 0

        /** The test [MinService] makes; [running] `(false, false)` is a node up with no interface. */
        fun switchesHot(wifi: Boolean, ble: Boolean) = switchesHot(
            running?.let { (w, b) -> AppliedTransport(IDENTITY, TransportSet(w, b, emptyList())) },
            IDENTITY,
            TransportSet(wifi, ble, emptyList()),
        )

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
                    switchFails?.let { throw it }
                    running = wifi to ble
                } else {
                    running = null
                    starts++
                    if (keyLocked) throw FfiException.DekLocked("device DEK is locked")
                    startFails?.let { throw it }
                    running = if (wifi || ble) wifi to ble else null
                }
            },
            running = { running ?: (false to false) },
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

    /**
     * TASK-479 AC#1: the last transport goes off and comes back from the
     * notification with the key locked: the node keeps running with no
     * interface in between, so neither tap needs a start or the key.
     */
    @Test
    fun locked_key_takes_the_last_transport_off_and_on_again() = runTest {
        for (wifiTap in listOf(true, false)) {
            val only = if (wifiTap) true to false else false to true
            val node = FakeNode(running = only, keyLocked = true)
            assertEquals("off: $only", ShadeOutcome.APPLIED, node.toggle().tap(wifiTap))
            assertEquals("the node runs with no interface", false to false, node.running)
            assertEquals("buttons read what runs", false to false, node.persisted)
            assertEquals("on: $only", ShadeOutcome.APPLIED, node.toggle().tap(wifiTap))
            assertEquals(only, node.running)
            assertEquals(only, node.persisted)
            assertEquals(2, node.applies)
            assertEquals("no start", 0, node.starts)
            assertEquals("no key probe", 0, node.keyProbes)
        }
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

    /**
     * TASK-480 AC#1: a Wi-Fi tap the running node cannot take (no interface
     * name, no link-local address) leaves the node on its old set; the
     * buttons go back to it and the notification says why.
     */
    @Test
    fun a_failed_hot_wifi_start_rolls_the_buttons_back_and_says_why() = runTest {
        var checked = 0
        for (error in listOf(FfiException.InvalidArgument("wifi=true requires device"), FfiException.Transport("link-local on wlan0"))) {
            val node = FakeNode(running = false to true, keyLocked = true, switchFails = error)
            val outcome = node.toggle().tap(wifiTap = true)
            assertEquals("$error", ShadeOutcome.WIFI_FAILED, outcome)
            assertEquals("the node runs the old set", false to true, node.running)
            assertEquals("buttons read what runs", false to true, node.persisted)
            assertEquals(R.string.svc_shade_wifi_failed, shadeRefusalText(outcome))
            assertEquals("a switch does not probe the key", 0, node.keyProbes)
            checked++
        }
        assertEquals(2, checked)
    }

    /**
     * TASK-480 AC#2: a tap that needs a start, whose start is refused, leaves
     * nothing running, and the buttons say so.
     */
    @Test
    fun a_refused_start_rolls_the_buttons_back_to_nothing() = runTest {
        val cases = listOf(
            // (tap Wi-Fi, what the start throws, the outcome, its line)
            Triple(false, FfiException.Transport("node not confirmed"), ShadeOutcome.START_FAILED),
            Triple(true, FfiException.Transport("link-local on wlan0"), ShadeOutcome.WIFI_FAILED),
        )
        for ((wifiTap, error, want) in cases) {
            val node = FakeNode(running = null, keyLocked = false, startFails = error)
            node.persisted = false to true
            val outcome = node.toggle().tap(wifiTap)
            assertEquals("$error", want, outcome)
            assertEquals(null, node.running)
            assertEquals("buttons read what runs: nothing", false to false, node.persisted)
            assertEquals(1, node.applies)
        }
        assertEquals(R.string.svc_shade_start_failed, shadeRefusalText(ShadeOutcome.START_FAILED))
    }

    /** TASK-480: the key locked between the probe and the start reads as the TASK-471 refusal. */
    @Test
    fun a_start_that_finds_the_key_gone_rolls_back_and_says_to_open_min() = runTest {
        val node = FakeNode(running = null, keyLocked = false)
        val toggle = ShadeToggle(
            persisted = { node.persisted },
            wifiInterface = { "wlan0" },
            keyLocked = { false },
            hot = { _, _ -> false },
            persist = { wifi, ble -> node.persisted = wifi to ble },
            apply = { _, _, _ -> throw FfiException.DekLocked("device DEK is locked") },
            running = { false to false },
        )
        assertEquals(ShadeOutcome.KEY_LOCKED, toggle.tap(wifiTap = false))
        assertEquals(false to false, node.persisted)
        assertEquals(R.string.svc_shade_locked, shadeRefusalText(ShadeOutcome.KEY_LOCKED))
    }

    private companion object {
        const val IDENTITY = "alice"
    }
}
