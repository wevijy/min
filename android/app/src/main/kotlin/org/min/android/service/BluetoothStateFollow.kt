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

/** The [move] taken and the radio the node holds after it. */
internal data class BleRadioFollow<R : BleRadioSwitch>(val move: BleRadioMove, val radio: R?)

/**
 * TASK-395: [BleRadioManager.start] gives up while Bluetooth is off, and
 * nothing called it again, so Bluetooth switched on after the node started
 * left BLE dead until the next transport restart (Redmi, phone round
 * 2026-10-21). [radio] is the radio the node holds; [bleTransportOn] is
 * `false` when the user has the BLE transport off — then the adapter's
 * state moves nothing.
 *
 * One instance lives one start/stop, as on a transport switch: OFF stops
 * and drops the radio, ON stops whatever is held and takes a fresh one from
 * [spawn]. [BleRadioManager.stop] keeps its challenge FSM, so a stopped
 * radio started again would let an address authenticated before the cycle
 * into ingest without a new challenge (security review of `43aea393`).
 */
internal fun <R : BleRadioSwitch> followBluetoothState(
    adapterState: Int,
    radio: R?,
    bleTransportOn: Boolean,
    spawn: () -> R?,
): BleRadioFollow<R> {
    if (!bleTransportOn) return BleRadioFollow(BleRadioMove.NONE, radio)
    return when (adapterState) {
        BluetoothAdapter.STATE_ON -> {
            radio?.stop()
            BleRadioFollow(BleRadioMove.START, spawn())
        }
        // Stop on TURNING_OFF too: scan and advertising are stopped while the
        // adapter still answers; OFF then finds no radio.
        BluetoothAdapter.STATE_TURNING_OFF, BluetoothAdapter.STATE_OFF -> {
            radio?.stop()
            BleRadioFollow(BleRadioMove.STOP, null)
        }
        else -> BleRadioFollow(BleRadioMove.NONE, radio)
    }
}

/** Hands [BluetoothAdapter.ACTION_STATE_CHANGED]'s new state to [onState]. */
internal class BluetoothStateReceiver(private val onState: (Int) -> Unit) : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
        onState(intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR))
    }
}
