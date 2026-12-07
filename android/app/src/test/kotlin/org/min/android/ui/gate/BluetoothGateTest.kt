// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.gate

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.compose.material3.Text
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.navigation.GatedApp
import org.min.android.service.BleBlocker
import org.min.android.service.BlePermissionAnswer
import org.min.android.service.blePermissions
import org.min.android.service.refusedForGood
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-579 (decided 2026-12-07, "as in Bitchat"): without the Bluetooth
 * permission or with Bluetooth off Min shows a screen in place of the app,
 * says why, offers the one fix for the cause, and goes away by itself once
 * the cause is gone.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BluetoothGateTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication()

    private fun str(id: Int) = app.getString(id)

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

    /** The app behind the gate, wired as `MainActivity` wires it. */
    private fun showGatedApp() {
        compose.setContent {
            MinTheme {
                val blocker = rememberBluetoothGateBlocker()
                GatedApp(blocker?.let { b -> { BluetoothGateScreen(b) } }) { Text(APP) }
            }
        }
        compose.waitForIdle()
    }

    @Before
    fun bluetoothReady() {
        shadowOf(app).grantPermissions(*blePermissions(35))
        adapterOn(true)
        BlePermissionAnswer.clear()
    }

    @After
    fun forget() = BlePermissionAnswer.clear()

    @Test
    fun bluetooth_off_puts_the_gate_up_and_switching_it_on_takes_it_down() {
        showGatedApp()
        compose.onNodeWithText(APP).assertIsDisplayed()
        shade(on = false)
        compose.onNodeWithText(APP).assertDoesNotExist()
        compose.onNodeWithText(str(R.string.ble_gate_title)).assertIsDisplayed()
        compose.onNodeWithText(str(R.string.ble_gate_adapter_off)).assertIsDisplayed()
        compose.onNodeWithText(str(R.string.ble_gate_btn_enable)).assertIsDisplayed()
        shade(on = true)
        compose.onNodeWithText(str(R.string.ble_gate_title)).assertDoesNotExist()
        compose.onNodeWithText(APP).assertIsDisplayed()
    }

    @Test
    fun a_missing_permission_asks_for_it() {
        shadowOf(app).denyPermissions(*blePermissions(35))
        showGatedApp()
        compose.onNodeWithText(APP).assertDoesNotExist()
        compose.onNodeWithText(str(R.string.ble_gate_ask_nearby)).assertIsDisplayed()
        compose.onNodeWithText(str(R.string.ble_gate_btn_allow)).assertIsDisplayed()
    }

    /** After a refusal for good the system shows no dialog, so the button leads to the settings. */
    @Test
    fun a_refusal_for_good_leads_to_the_settings() {
        shadowOf(app).denyPermissions(*blePermissions(35))
        BlePermissionAnswer.record(mapOf(Manifest.permission.BLUETOOTH_SCAN to false)) { false }
        showGatedApp()
        compose.onNodeWithText(str(R.string.ble_gate_denied_nearby)).assertIsDisplayed()
        compose.onNodeWithText(str(R.string.ble_gate_btn_settings)).assertIsDisplayed()
    }

    @Test
    fun the_button_runs_the_fix() {
        var taps = 0
        compose.setContent { MinTheme { BluetoothGateContent(GateAction.ENABLE_BLUETOOTH, onAction = { taps++ }) } }
        compose.onNodeWithText(str(R.string.ble_gate_btn_enable)).performClick()
        assertEquals(1, taps)
    }

    /** Only the causes a person fixes put the gate up; a radio the phone refused or no adapter do not lock Min. */
    @Test
    fun only_fixable_causes_put_the_gate_up() {
        assertEquals(BleBlocker.NO_PERMISSION, bluetoothGateBlocker(BleBlocker.NO_PERMISSION))
        assertEquals(BleBlocker.ADAPTER_OFF, bluetoothGateBlocker(BleBlocker.ADAPTER_OFF))
        assertEquals(BleBlocker.LOCATION_OFF, bluetoothGateBlocker(BleBlocker.LOCATION_OFF))
        assertNull(bluetoothGateBlocker(BleBlocker.NO_ADAPTER))
        assertNull(bluetoothGateBlocker(BleBlocker.RADIO_FAILED))
        assertNull(bluetoothGateBlocker(null))
    }

    @Test
    fun each_cause_has_its_own_fix() {
        assertEquals(GateAction.ASK_PERMISSION, gateAction(BleBlocker.NO_PERMISSION, refusedForGood = false))
        assertEquals(GateAction.APP_SETTINGS, gateAction(BleBlocker.NO_PERMISSION, refusedForGood = true))
        assertEquals(GateAction.ENABLE_BLUETOOTH, gateAction(BleBlocker.ADAPTER_OFF, refusedForGood = true))
        assertEquals(GateAction.LOCATION_SETTINGS, gateAction(BleBlocker.LOCATION_OFF, refusedForGood = false))
    }

    /** Up to Android 11 the permission is location, and the text says so. */
    @Test
    fun old_android_names_location_as_the_permission() {
        assertEquals(R.string.ble_gate_ask_location, gateCauseText(GateAction.ASK_PERMISSION, Build.VERSION_CODES.R))
        assertEquals(R.string.ble_gate_ask_nearby, gateCauseText(GateAction.ASK_PERMISSION, Build.VERSION_CODES.S))
        assertEquals(R.string.ble_gate_denied_location, gateCauseText(GateAction.APP_SETTINGS, Build.VERSION_CODES.Q))
    }

    @Test
    fun a_refusal_with_a_rationale_can_still_be_asked() {
        val scan = Manifest.permission.BLUETOOTH_SCAN
        assertFalse(refusedForGood(mapOf(scan to false)) { true })
        assertTrue(refusedForGood(mapOf(scan to false)) { false })
        assertFalse("granted", refusedForGood(mapOf(scan to true)) { false })
        assertFalse("cancelled", refusedForGood(emptyMap()) { false })
    }

    private companion object {
        const val APP = "the app"
    }
}
