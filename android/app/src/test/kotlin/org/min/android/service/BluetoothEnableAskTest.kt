// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-450: Min never offered to switch Bluetooth on; a row hint was all
 * there was, and it opened the system settings. The start now asks the
 * system question when the BLE transport is on, the grant is in place and
 * the adapter is off — and a "No" at the start is not asked again.
 */
class BluetoothEnableAskTest {

    @Test
    fun ble_on_with_the_grant_and_bluetooth_off_asks() {
        assertTrue(shouldAskBluetoothEnableAtStart(true, BleBlocker.ADAPTER_OFF, declinedAtStart = false))
    }

    @Test
    fun ble_transport_off_does_not_ask() {
        assertFalse(shouldAskBluetoothEnableAtStart(false, BleBlocker.ADAPTER_OFF, declinedAtStart = false))
    }

    @Test
    fun a_missing_grant_does_not_ask() {
        assertFalse(shouldAskBluetoothEnableAtStart(true, BleBlocker.NO_PERMISSION, declinedAtStart = false))
    }

    @Test
    fun bluetooth_already_on_does_not_ask() {
        assertFalse("nothing blocks", shouldAskBluetoothEnableAtStart(true, null, declinedAtStart = false))
        assertFalse(
            "location off is not Bluetooth off",
            shouldAskBluetoothEnableAtStart(true, BleBlocker.LOCATION_OFF, declinedAtStart = false),
        )
    }

    @Test
    fun no_adapter_does_not_ask() {
        assertFalse(shouldAskBluetoothEnableAtStart(true, BleBlocker.NO_ADAPTER, declinedAtStart = false))
    }

    @Test
    fun a_no_at_the_start_is_not_asked_again() {
        assertFalse(shouldAskBluetoothEnableAtStart(true, BleBlocker.ADAPTER_OFF, declinedAtStart = true))
    }
}
