// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertFalse
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-690: screen 2, "Min links phones directly", took TASK-435's "You help the network".
 * The statement stays (decided 2026-12-07: relay has no opt-out, only limits
 * in Settings → Network), one button goes on, and the system questions it
 * announces follow `MainActivity`'s start chain in its order.
 *
 * Not covered here: the system dialogs themselves (no activity chain on the
 * JVM) — the emulator pass covers them.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OnboardingRelayTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    @Test
    fun the_step_says_relay_and_has_one_button_and_no_opt_out() {
        var taps = 0
        val asks = listOf(ConnectAsk.NOTIFICATIONS, ConnectAsk.NEARBY_DEVICES)
        compose.setContent {
            MinTheme {
                androidx.compose.foundation.layout.Column {
                    OnboardingConnectStep(asks)
                    OnboardingConnectButtons(asks = asks, onContinue = { taps++ })
                }
            }
        }
        compose.onNodeWithText(app.getString(R.string.onb_connect_title)).assertExists()
        // "You help the network" and "it cannot read them" are said in the body.
        compose.onNodeWithText(app.getString(R.string.onb_connect_body)).assertExists()
        compose.onNodeWithText(app.getString(R.string.onb_connect_limits)).assertExists()
        // Control for the absence below: the old opt-out text, by its words.
        compose.onAllNodesWithText("Not now").assertCountEquals(0)
        compose.onNodeWithText(app.getString(R.string.onb_connect_go)).performClick()
        assertEquals(1, taps)
        assertTrue("relay stays on", app.relayForwarding)
    }

    /** TASK-659: no node is built in; the first launch says where the internet comes from. */
    @Test
    fun a_newcomer_is_told_that_the_internet_needs_a_node() {
        compose.setContent { MinTheme { OnboardingConnectStep(emptyList()) } }
        compose.onNodeWithText(app.getString(R.string.onb_connect_internet)).assertExists()
    }

    @Test
    fun the_asks_follow_the_start_chain_order() {
        assertEquals(
            "Android 13+: notifications, the nearby-devices grant, then Bluetooth on",
            listOf(ConnectAsk.NOTIFICATIONS, ConnectAsk.NEARBY_DEVICES, ConnectAsk.BLUETOOTH),
            connectAsks(Build.VERSION_CODES.TIRAMISU, notificationsGranted = false, blePermissionMissing = true, blocker = BleBlocker.NO_PERMISSION, adapterOff = true),
        )
        assertEquals(
            "Android 11: no notification grant; the BLE grant is the location",
            listOf(ConnectAsk.LOCATION),
            connectAsks(Build.VERSION_CODES.R, notificationsGranted = false, blePermissionMissing = true, blocker = BleBlocker.NO_PERMISSION, adapterOff = false),
        )
        assertEquals(
            "with the grants in place only a switched-off Bluetooth is left",
            listOf(ConnectAsk.BLUETOOTH),
            connectAsks(Build.VERSION_CODES.TIRAMISU, notificationsGranted = true, blePermissionMissing = false, blocker = BleBlocker.ADAPTER_OFF, adapterOff = true),
        )
        assertEquals(
            "control: nothing left to ask",
            emptyList<ConnectAsk>(),
            connectAsks(Build.VERSION_CODES.TIRAMISU, notificationsGranted = true, blePermissionMissing = false, blocker = null, adapterOff = false),
        )
    }

    @Test
    fun with_nothing_to_ask_the_button_only_goes_on() {
        compose.setContent { MinTheme { OnboardingConnectButtons(asks = emptyList(), onContinue = {}) } }
        compose.onNodeWithText(app.getString(R.string.onb_connect_next)).assertExists()
        compose.onAllNodesWithText(app.getString(R.string.onb_connect_go)).assertCountEquals(0)
    }
}
