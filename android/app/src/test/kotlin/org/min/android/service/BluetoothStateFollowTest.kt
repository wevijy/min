// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.content.Intent
import android.content.IntentFilter
import android.os.Looper
import androidx.core.content.ContextCompat
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-395, phone round 2026-10-21: Bluetooth switched on after the node
 * started never brought the BLE radio up. The adapter's state broadcast now
 * starts and stops the radio of a running node with the BLE transport on.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [30], application = Application::class)
class BluetoothStateFollowTest {

    private class CountingRadio : BleRadioSwitch {
        val calls = mutableListOf<String>()
        override fun start() {
            calls += "start"
        }
        override fun stop() {
            calls += "stop"
        }
    }

    private val ctx = ApplicationProvider.getApplicationContext<Application>()

    /** The node's side: the radio it holds and the radios it spawned. */
    private class Node(var radio: CountingRadio?, val bleOn: Boolean = true) {
        val spawned = mutableListOf<CountingRadio>()
        val moves = mutableListOf<BleRadioMove>()

        fun follow(state: Int) {
            val next = followBluetoothState(state, radio, bleOn) {
                CountingRadio().also { it.start(); spawned += it }
            }
            moves += next.move
            radio = next.radio
        }
    }

    /** Registers the receiver as the service does and broadcasts [states]. */
    private fun broadcast(node: Node, vararg states: Int) {
        val receiver = BluetoothStateReceiver(node::follow)
        ContextCompat.registerReceiver(
            ctx,
            receiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_EXPORTED,
        )
        for (state in states) {
            ctx.sendBroadcast(
                Intent(BluetoothAdapter.ACTION_STATE_CHANGED).putExtra(BluetoothAdapter.EXTRA_STATE, state),
            )
            shadowOf(Looper.getMainLooper()).idle()
        }
        ctx.unregisterReceiver(receiver)
    }

    @Test
    fun bluetooth_switched_on_after_the_start_starts_a_radio() {
        // The node started with Bluetooth off: its radio gave up in start().
        val dead = CountingRadio()
        val node = Node(dead)
        broadcast(node, BluetoothAdapter.STATE_ON)
        assertEquals(listOf(BleRadioMove.START), node.moves)
        assertEquals("one radio spawned", 1, node.spawned.size)
        assertSame(node.spawned.single(), node.radio)
        assertEquals(listOf("start"), node.spawned.single().calls)
    }

    @Test
    fun bluetooth_switched_off_stops_and_drops_the_radio() {
        val running = CountingRadio()
        val node = Node(running)
        broadcast(node, BluetoothAdapter.STATE_TURNING_OFF, BluetoothAdapter.STATE_OFF)
        assertEquals(listOf(BleRadioMove.STOP, BleRadioMove.STOP), node.moves)
        assertEquals(listOf("stop"), running.calls)
        assertNull(node.radio)
    }

    /**
     * Security review of `43aea393`: [BleRadioManager.stop] does not clear
     * its challenge FSM, so a stopped radio started again let an address
     * authenticated before the Bluetooth cycle into ingest without a new
     * challenge. One instance lives one start/stop: OFF then ON spawns a
     * fresh radio, and the stopped one is never started again.
     */
    @Test
    fun off_then_on_spawns_a_fresh_radio_and_never_restarts_the_stopped_one() {
        val first = CountingRadio()
        val node = Node(first)
        broadcast(node, BluetoothAdapter.STATE_OFF, BluetoothAdapter.STATE_ON)
        assertEquals(listOf("stop"), first.calls)
        assertEquals("one radio spawned", 1, node.spawned.size)
        assertNotSame(first, node.radio)
    }

    /** Control: the broadcast arrives, but the user has the BLE transport off. */
    @Test
    fun with_the_ble_transport_off_bluetooth_on_starts_nothing() {
        val node = Node(null, bleOn = false)
        broadcast(node, BluetoothAdapter.STATE_ON)
        assertEquals(listOf(BleRadioMove.NONE), node.moves)
        assertEquals(0, node.spawned.size)
        assertNull(node.radio)
    }

    /** Transitional states move nothing: the radio waits for ON. */
    @Test
    fun turning_on_moves_nothing_yet() {
        val radio = CountingRadio()
        val node = Node(radio)
        broadcast(node, BluetoothAdapter.STATE_TURNING_ON)
        assertEquals(listOf(BleRadioMove.NONE), node.moves)
        assertEquals(emptyList<String>(), radio.calls)
        assertSame(radio, node.radio)
    }
}
