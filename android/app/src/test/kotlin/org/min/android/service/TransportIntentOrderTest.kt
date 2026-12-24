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
import org.min.android.R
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

    /** TASK-878: a saved node given a new address keeps its place, and one in use is dialled there. */
    @Test
    fun a_moved_node_is_dialled_at_its_new_address() {
        var saved = listOf("a.example:1", "b.example:2", "c.example:3")
        val state = MutableStateFlow(NodeUiState(activeNodes = listOf("b.example:2", "c.example:3")))
        val actions = TransportActions(
            app, scope, state, NearbyRoster(),
            ready = { true },
            wifiInterface = { null },
            loadNodes = { saved },
            saveNodes = { saved = it },
        )

        assertEquals(true, actions.replace("b.example:2", "b.example:22"))
        ShadowLooper.idleMainLooper()
        assertEquals(listOf("a.example:1", "b.example:22", "c.example:3"), saved)
        val sent = sentIntents().single { it.action == MinService.ACTION_SET_TRANSPORT }
        assertEquals(listOf("b.example:22", "c.example:3"), sent.getStringArrayExtra(MinService.EXTRA_TCP_NODES)?.toList())

        // One that is not in use is saved without touching the connections.
        assertEquals(true, actions.replace("a.example:1", "a.example:11"))
        assertEquals(false, actions.replace("gone.example:9", "gone.example:8"))
        ShadowLooper.idleMainLooper()
        assertEquals(listOf("a.example:11", "b.example:22", "c.example:3"), saved)
        assertEquals(emptyList<Intent>(), sentIntents())
    }

    /**
     * TASK-878: a node added by its link during onboarding, before the service
     * runs, stayed saved but off. The wish is kept, and dialled once it is up.
     */
    @Test
    fun a_node_added_before_the_service_is_up_is_dialled_once_it_is() {
        var up = false
        val bound = CompletableDeferred<Unit>()
        var wanted = emptyList<String>()
        val state = MutableStateFlow(NodeUiState())
        val actions = TransportActions(
            app, scope, state, NearbyRoster(),
            ready = { up },
            wifiInterface = { null },
            saveActive = { wanted = it },
            whenReady = { bound.await() },
        )

        actions.connect("a.example:1")
        actions.connect("b.example:2")
        actions.disconnect("a.example:1")
        ShadowLooper.idleMainLooper()
        assertEquals("kept for a process that dies first", listOf("b.example:2"), wanted)
        assertEquals("the switch shows the wish", listOf("b.example:2"), state.value.activeNodes)
        assertEquals(null, state.value.error)
        assertEquals(emptyList<Intent>(), sentIntents())

        up = true
        bound.complete(Unit)
        ShadowLooper.idleMainLooper()
        val sent = sentIntents().single { it.action == MinService.ACTION_SET_TRANSPORT }
        assertEquals(listOf("b.example:2"), sent.getStringArrayExtra(MinService.EXTRA_TCP_NODES)?.toList())
    }

    /**
     * TASK-878: on mobile data, with Min's Wi-Fi switch on (its default) and no
     * Wi-Fi network, a node could not be switched on: "Wi-Fi is off". Only
     * switching Wi-Fi itself on needs the interface.
     */
    @Test
    fun a_node_is_dialled_without_a_wifi_network() {
        val state = MutableStateFlow(NodeUiState(wifiOn = true, bleOn = true))
        val actions = TransportActions(
            app, scope, state, NearbyRoster(),
            ready = { true },
            wifiInterface = { null },
        )
        actions.connect("a.example:1")
        ShadowLooper.idleMainLooper()
        val sent = sentIntents().single { it.action == MinService.ACTION_SET_TRANSPORT }
        assertEquals(listOf("a.example:1"), sent.getStringArrayExtra(MinService.EXTRA_TCP_NODES)?.toList())
        assertEquals("the switch is not turned off behind the user", true, sent.getBooleanExtra(MinService.EXTRA_WIFI, false))
        assertEquals(null, state.value.error)

        state.value = NodeUiState(bleOn = true)
        actions.setTransport(wifi = true, ble = true)
        ShadowLooper.idleMainLooper()
        assertEquals(R.string.err_wifi_iface_missing, state.value.error)
        assertEquals(emptyList<Intent>(), sentIntents())
    }
}
