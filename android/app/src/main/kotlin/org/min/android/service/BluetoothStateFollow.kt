// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.bluetooth.BluetoothAdapter
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** The two calls the Bluetooth adapter's state drives on the BLE radio. */
internal interface BleRadioSwitch {
    fun start()
    fun stop()
}

/** What the BLE radio does when the Bluetooth adapter changes state. */
internal enum class BleRadioMove { START, STOP, NONE }

/**
 * TASK-395: [BleRadioManager.start] gives up while Bluetooth is off, and
 * nothing called it again, so Bluetooth switched on after the node started
 * left BLE dead until the next transport restart (Redmi, phone round
 * 2026-10-21). [radio] is the radio of the running node, `null` when the
 * user has the BLE transport off — then the adapter's state moves nothing.
 */
internal fun followBluetoothState(adapterState: Int, radio: BleRadioSwitch?): BleRadioMove {
    if (radio == null) return BleRadioMove.NONE
    return when (adapterState) {
        BluetoothAdapter.STATE_ON -> BleRadioMove.START.also { radio.start() }
        // Stop on TURNING_OFF too: scan and advertising are stopped while the
        // adapter still answers; the repeat on OFF is a no-op.
        BluetoothAdapter.STATE_TURNING_OFF, BluetoothAdapter.STATE_OFF -> BleRadioMove.STOP.also { radio.stop() }
        else -> BleRadioMove.NONE
    }
}

/** Hands [BluetoothAdapter.ACTION_STATE_CHANGED]'s new state to [onState]. */
internal class BluetoothStateReceiver(private val onState: (Int) -> Unit) : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
        onState(intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR))
    }
}
