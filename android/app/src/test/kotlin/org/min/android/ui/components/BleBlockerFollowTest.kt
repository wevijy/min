// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.content.Context
import android.content.Intent
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.service.BleRadioHealth
import org.min.android.service.blePermissions
import org.min.android.ui.nearby.HeroHint
import org.min.android.ui.nearby.PillState
import org.min.android.ui.nearby.searchHero
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-462 item 2: Bluetooth switched off from the system shade while the
 * screen stayed open kept the Nearby pill "on" — the blocker was re-read
 * only on resume, and pulling the shade does not pause the activity.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BleBlockerFollowTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication()

    private fun adapterOn(on: Boolean) {
        val manager = app.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
        shadowOf(manager.adapter).setEnabled(on)
    }

    /** What the system does when the shade switches Bluetooth: the adapter moves, then the broadcast. */
    private fun shade(on: Boolean) {
        adapterOn(on)
        val state = if (on) BluetoothAdapter.STATE_ON else BluetoothAdapter.STATE_OFF
        app.sendBroadcast(Intent(BluetoothAdapter.ACTION_STATE_CHANGED).putExtra(BluetoothAdapter.EXTRA_STATE, state))
        compose.waitForIdle()
    }

    @Before
    fun bluetoothReady() {
        shadowOf(app).grantPermissions(*blePermissions(35))
        adapterOn(true)
    }

    @Test
    fun bluetooth_off_and_on_from_the_shade_reaches_the_open_screen() {
        var blocker: BleBlocker? = null
        compose.setContent { MinTheme { blocker = rememberBleBlocker(bleOn = true) } }
        compose.waitForIdle()
        assertNull(blocker)
        shade(on = false)
        assertEquals(BleBlocker.ADAPTER_OFF, blocker)
        shade(on = true)
        assertNull(blocker)
    }

    /**
     * TASK-521: the system refused the scan (or advertising, or the GATT
     * server) while every grant was in place and Bluetooth on; the open
     * Network row and the Nearby pill name it instead of "on, searching".
     */
    @Test
    fun a_failed_ble_scan_is_shown() {
        var blocker: BleBlocker? = BleBlocker.NO_ADAPTER
        compose.setContent {
            MinTheme {
                blocker = rememberBleBlocker(bleOn = true)
                blocker?.let { BleBlockerRow(blocker = it, onFix = {}) }
            }
        }
        compose.waitForIdle()
        assertNull("execution proof: the scene starts unblocked", blocker)
        BleRadioHealth.scanFailed(ScanCallback.SCAN_FAILED_ALREADY_STARTED)
        compose.waitForIdle()
        assertNull("control: a scan already running is no failure", blocker)
        BleRadioHealth.scanFailed(ScanCallback.SCAN_FAILED_INTERNAL_ERROR)
        compose.waitForIdle()
        assertEquals(BleBlocker.RADIO_FAILED, blocker)
        compose.onNodeWithText(app.getString(R.string.ble_blocker_radio_failed)).assertHasClickAction()
        val hero = searchHero(wifiOn = false, bleOn = true, bleBlocker = blocker)
        assertEquals("the Nearby pill is down, not on", PillState.DOWN, hero.ble)
        assertEquals(HeroHint.BleDown(BleBlocker.RADIO_FAILED, viaWifi = false), hero.hint)
        BleRadioHealth.started()
        compose.waitForIdle()
        assertNull("a fresh start clears it", blocker)
    }

    @After
    fun radioHealthy() = BleRadioHealth.started()

    @Test
    fun with_bluetooth_off_in_min_the_adapter_names_no_blocker() {
        var blocker: BleBlocker? = BleBlocker.NO_ADAPTER
        compose.setContent { MinTheme { blocker = rememberBleBlocker(bleOn = false) } }
        compose.waitForIdle()
        shade(on = false)
        assertNull(blocker)
    }
}
