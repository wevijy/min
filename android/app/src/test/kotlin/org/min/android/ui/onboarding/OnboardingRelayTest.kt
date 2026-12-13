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
 * TASK-690: screen 2 «Связь рядом» took TASK-435's "You help the network".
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

    /**
     * TASK-690 (decided 2026-12-13, form «Б»): "Nearby only" / "Nearby and over
     * the internet" — neither chosen beforehand, no way on without one, and
     * each answer writes the internet switch.
     */
    @Test
    fun onboarding_internet_choice_has_no_default() {
        // A fresh install: no answer and the internet switch off.
        assertEquals(null, app.internetChosen)
        assertFalse(app.tcpOn)

        var connects = 0
        compose.setContent {
            MinTheme {
                var internet by remember { mutableStateOf<Boolean?>(null) }
                OnboardingContent(
                    step = OnboardingStep.CONNECT, name = "Ann",
                    ui = OnboardingState(done = true, mnemonic = "w1 w2"),
                    onName = {}, onStart = {}, onSaved = {}, onConnect = { connects++ },
                    internet = internet, onInternet = { internet = it },
                )
            }
        }
        val nearby = app.getString(R.string.onb_internet_nearby)
        val both = app.getString(R.string.onb_internet_both)
        compose.onNodeWithText(nearby).assertIsNotSelected()
        compose.onNodeWithText(both).assertIsNotSelected()
        compose.onNodeWithText(app.getString(R.string.onb_internet_note)).assertExists()

        val go = compose.onNode(hasText(app.getString(R.string.onb_connect_next)) and hasClickAction())
        go.performClick()
        compose.waitForIdle()
        assertEquals("no answer, no way on", 0, connects)
        compose.onNodeWithText(app.getString(R.string.onb_internet_required)).assertExists()

        // The choice sits in the scrolled area above the buttons; a small screen hides it below.
        compose.onNodeWithText(both).performScrollTo().performClick()
        compose.waitForIdle()
        compose.onNodeWithText(both).assertIsSelected()
        compose.onNodeWithText(nearby).assertIsNotSelected()
        go.performClick()
        compose.waitForIdle()
        assertEquals("with an answer it goes on", 1, connects)

        // Each answer writes the switch; the second answer overwrites the first.
        val vm = OnboardingViewModel(app)
        vm.chooseInternet(true)
        assertEquals(true, app.internetChosen)
        assertTrue(app.tcpOn)
        vm.chooseInternet(false)
        assertEquals(false, app.internetChosen)
        assertFalse(app.tcpOn)
    }
}
