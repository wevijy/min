// SPDX-License-Identifier: Apache-2.0
package org.min.android.debug

import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.service.MinService
import org.min.android.service.NearbyRoster
import org.min.android.service.NodeUiState
import org.min.android.service.ShadeTransport
import org.min.android.service.TransportActions
import org.min.android.service.linksUp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import uniffi.min_ffi.PeerLink

/**
 * TASK-821 K2: the stand's Bluetooth switch in the debug build. Debug unit
 * tests only (`src/testDebug`): the release build has no such class.
 */
@RunWith(RobolectricTestRunner::class)
class StandReceiverTest {

    private val app get() = RuntimeEnvironment.getApplication() as MinApp
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    @After
    fun stop() = scope.cancel()

    private fun sent(): List<Intent> {
        val shadow = shadowOf(app)
        return generateSequence { shadow.nextStartedService }
            .filter { it.action == MinService.ACTION_SET_TRANSPORT }
            .toList()
    }

    /**
     * `ble off` asks the service for Bluetooth off with Wi-Fi as it is, and
     * a live view model, told through [ShadeTransport], drops BLE from the
     * links Nearby lists (`linksUp`, `NearbyRoster.kt`).
     */
    @Test
    fun ble_off_reaches_the_service_and_the_links_nearby_lists() = runTest {
        app.wifiOn = true
        val state = MutableStateFlow(NodeUiState(wifiOn = true, bleOn = true, nodeRunning = true))
        assertTrue("control: BLE is listed before", PeerLink.BLE in linksUp(state.value))
        val actions = TransportActions(app, scope, state, NearbyRoster(), ready = { true }, wifiInterface = { "wlan0" })
        val told = async(start = CoroutineStart.UNDISPATCHED) { ShadeTransport.applied.first() }

        assertTrue(StandReceiver.setBle(app, on = false, wifiInterface = { "wlan0" }))

        val intent = sent().single()
        assertFalse(intent.getBooleanExtra(MinService.EXTRA_BLE, true))
        assertTrue("Wi-Fi as it was", intent.getBooleanExtra(MinService.EXTRA_WIFI, false))
        assertEquals("wlan0", intent.getStringExtra(MinService.EXTRA_DEVICE))
        actions.onShadeApplied(told.await())
        assertEquals(setOf(PeerLink.WIFI), linksUp(state.value))
    }

    /** Wi-Fi on with no interface to name: nothing goes, as the view model refuses it. */
    @Test
    fun wifi_without_an_interface_sends_nothing() {
        app.wifiOn = true
        assertFalse(StandReceiver.setBle(app, on = false, wifiInterface = { null }))
        assertEquals(0, sent().size)
        app.wifiOn = false
        assertTrue("control: without Wi-Fi it goes", StandReceiver.setBle(app, on = false, wifiInterface = { null }))
        assertEquals(1, sent().size)
    }

    /** The debug manifest declares the receiver behind the shell's permission. */
    @Test
    fun the_debug_manifest_has_the_receiver_behind_dump() {
        val found = app.packageManager.queryBroadcastReceivers(
            Intent(StandReceiver.ACTION).setPackage(app.packageName),
            0,
        )
        assertEquals(1, found.size)
        assertEquals(StandReceiver::class.java.name, found.single().activityInfo.name)
        assertEquals(android.Manifest.permission.DUMP, found.single().activityInfo.permission)
    }
}
