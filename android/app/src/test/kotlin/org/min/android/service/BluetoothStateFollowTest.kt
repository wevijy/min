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

    /** Registers the receiver as the service does and broadcasts [state]. */
    private fun broadcast(state: Int, radio: BleRadioSwitch?): List<BleRadioMove> {
        val moves = mutableListOf<BleRadioMove>()
        val receiver = BluetoothStateReceiver { moves += followBluetoothState(it, radio) }
        ContextCompat.registerReceiver(
            ctx,
            receiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_EXPORTED,
        )
        ctx.sendBroadcast(
            Intent(BluetoothAdapter.ACTION_STATE_CHANGED).putExtra(BluetoothAdapter.EXTRA_STATE, state),
        )
        shadowOf(Looper.getMainLooper()).idle()
        ctx.unregisterReceiver(receiver)
        return moves
    }

    @Test
    fun bluetooth_switched_on_after_the_start_starts_the_radio() {
        val radio = CountingRadio()
        assertEquals(listOf(BleRadioMove.START), broadcast(BluetoothAdapter.STATE_ON, radio))
        assertEquals(listOf("start"), radio.calls)
    }

    @Test
    fun bluetooth_switched_off_stops_the_radio() {
        val radio = CountingRadio()
        assertEquals(listOf(BleRadioMove.STOP), broadcast(BluetoothAdapter.STATE_TURNING_OFF, radio))
        assertEquals(listOf(BleRadioMove.STOP), broadcast(BluetoothAdapter.STATE_OFF, radio))
        assertEquals(listOf("stop", "stop"), radio.calls)
    }

    /** Control: the broadcast arrives, but the user has the BLE transport off. */
    @Test
    fun with_the_ble_transport_off_bluetooth_on_starts_nothing() {
        assertEquals(listOf(BleRadioMove.NONE), broadcast(BluetoothAdapter.STATE_ON, null))
    }

    /** Transitional states move nothing: the radio waits for ON. */
    @Test
    fun turning_on_moves_nothing_yet() {
        val radio = CountingRadio()
        assertEquals(listOf(BleRadioMove.NONE), broadcast(BluetoothAdapter.STATE_TURNING_ON, radio))
        assertEquals(emptyList<String>(), radio.calls)
    }
}
