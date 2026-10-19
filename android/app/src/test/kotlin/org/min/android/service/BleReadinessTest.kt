// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothManager
import android.content.Context
import android.location.LocationManager
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-395, hypotheses 2 and 3: what stops the BLE radio, named, so the
 * toggle stops showing "on" over a radio that never came up.
 */
@RunWith(RobolectricTestRunner::class)
class BleReadinessTest {

    private val app: Application get() = RuntimeEnvironment.getApplication()

    private fun adapterOn(on: Boolean) {
        val manager = app.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        shadowOf(manager.adapter).setEnabled(on)
    }

    @Test
    fun before_android_12_ble_needs_fine_location() {
        assertArrayEquals(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION), blePermissions(30))
    }

    @Test
    fun from_android_12_ble_needs_scan_advertise_connect() {
        assertArrayEquals(
            arrayOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_CONNECT,
            ),
            blePermissions(35),
        )
    }

    @Test
    @Config(sdk = [30])
    fun api30_without_location_the_blocker_is_the_permission() {
        adapterOn(true)
        assertEquals(BleBlocker.NO_PERMISSION, bleBlocker(app))
        shadowOf(app).grantPermissions(Manifest.permission.ACCESS_FINE_LOCATION)
        assertNull(bleBlocker(app))
    }

    @Test
    @Config(sdk = [35])
    fun api35_a_missing_grant_comes_before_bluetooth_off() {
        adapterOn(false)
        assertEquals(BleBlocker.NO_PERMISSION, bleBlocker(app))
        shadowOf(app).grantPermissions(*blePermissions(35))
        assertEquals(BleBlocker.ADAPTER_OFF, bleBlocker(app))
        adapterOn(true)
        assertNull(bleBlocker(app))
    }

    private fun locationOn(on: Boolean) {
        shadowOf(app.getSystemService(LocationManager::class.java)).setLocationEnabled(on)
    }

    /**
     * TASK-395 item b: up to Android 11 a BLE scan returns nothing while the
     * system location switch is off, with every grant in place (field:
     * Redmi Note 8 Pro, Android 11).
     */
    @Test
    @Config(sdk = [30])
    fun api30_location_off_is_named_after_the_grant_and_bluetooth() {
        adapterOn(true)
        shadowOf(app).grantPermissions(Manifest.permission.ACCESS_FINE_LOCATION)
        locationOn(false)
        assertEquals(BleBlocker.LOCATION_OFF, bleBlocker(app))
        adapterOn(false)
        assertEquals("Bluetooth off is named first", BleBlocker.ADAPTER_OFF, bleBlocker(app))
        adapterOn(true)
        locationOn(true)
        assertNull(bleBlocker(app))
    }

    @Test
    @Config(sdk = [35])
    fun api35_location_off_does_not_stop_ble() {
        adapterOn(true)
        shadowOf(app).grantPermissions(*blePermissions(35))
        locationOn(false)
        assertNull(bleBlocker(app))
    }

    @Test
    @Config(sdk = [35])
    fun api35_a_partial_grant_names_what_is_missing() {
        shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_SCAN)
        assertEquals(
            listOf(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT),
            missingBlePermissions(app, 35),
        )
    }
}
