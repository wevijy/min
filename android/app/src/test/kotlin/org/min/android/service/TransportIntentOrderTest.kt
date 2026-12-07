// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Intent
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowLooper

/**
 * TASK-641 14c: two quick taps on the Wi-Fi switch. "On" waits for the Wi-Fi
 * interface lookup, "off" does not, so the later "off" reached the service
 * first and the stale "on" landed after it: the last tap was lost. The last
 * tap must win.
 */
@RunWith(RobolectricTestRunner::class)
class TransportIntentOrderTest {

    private val app get() = RuntimeEnvironment.getApplication() as MinApp
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    @After
    fun stop() = scope.cancel()

    private fun sentIntents(): List<Intent> {
        val shadow = shadowOf(app)
        return generateSequence { shadow.nextStartedService }.toList()
    }

    @Test
    fun the_last_wifi_tap_wins() {
        val lookup = CompletableDeferred<String?>()
        val state = MutableStateFlow(NodeUiState())
        val actions = TransportActions(
            app, scope, state, NearbyRoster(),
            ready = { true },
            wifiInterface = { lookup.await() },
        )
        actions.setTransport(wifi = true, ble = true)
        ShadowLooper.idleMainLooper()
        actions.setTransport(wifi = false, ble = true)
        ShadowLooper.idleMainLooper()
        lookup.complete("wlan0")
        ShadowLooper.idleMainLooper()

        val wifiFlags = sentIntents()
            .filter { it.action == MinService.ACTION_SET_TRANSPORT }
            .map { it.getBooleanExtra(MinService.EXTRA_WIFI, false) }
        assertEquals("the service hears the last tap last", false, wifiFlags.lastOrNull())
        assertFalse("the switch shows the last tap", state.value.wifiOn)
    }
}
