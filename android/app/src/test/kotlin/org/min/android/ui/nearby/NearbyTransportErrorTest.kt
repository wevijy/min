// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.NodeUiState
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-462 item 1: a pill tap whose `setTransport` fails said nothing — the
 * network screen showed `NodeUiState.error`, Nearby did not.
 */
@RunWith(RobolectricTestRunner::class)
class NearbyTransportErrorTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private val noone = NearbySplit(contacts = emptyList(), strangers = emptyList())

    private val isSwitch = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch)

    private fun showPane(ui: () -> NodeUiState, setTransport: (Boolean, Boolean) -> Unit) {
        compose.setContent {
            MinTheme {
                NearbyTransportPane(
                    ui = ui(),
                    split = noone,
                    bleBlocker = null,
                    setTransport = setTransport,
                    onOpenChat = { _, _ -> },
                    onAdd = {},
                    onOpenNet = {},
                    onFixBle = {},
                )
            }
        }
    }

    /** [setTransport] fails the way `TransportActions` does: it sets the error only. */
    private fun failingTap(initial: NodeUiState, pill: Int, error: Int): List<Pair<Boolean, Boolean>> {
        var ui by mutableStateOf(initial)
        val calls = mutableListOf<Pair<Boolean, Boolean>>()
        showPane({ ui }) { wifi, ble ->
            calls += wifi to ble
            ui = ui.copy(error = error)
        }
        compose.onNodeWithText(str(error)).assertDoesNotExist()
        compose.onNode(hasContentDescription(str(pill)) and isSwitch).performClick()
        compose.onNodeWithText(str(error)).assertIsDisplayed()
        return calls
    }

    @Test
    fun a_failed_wifi_tap_shows_why() {
        val calls = failingTap(
            NodeUiState(wifiOn = false, bleOn = true),
            R.string.nearby_link_wifi,
            R.string.err_wifi_iface_missing,
        )
        assertEquals(listOf(true to true), calls)
    }

    @Test
    fun a_failed_bluetooth_tap_shows_why() {
        val calls = failingTap(
            NodeUiState(wifiOn = true, bleOn = false),
            R.string.nearby_link_ble,
            R.string.err_service_connecting,
        )
        assertEquals(listOf(true to true), calls)
    }

    /** The error slot is shared: a failed send is not the search card's business. */
    @Test
    fun an_error_of_another_action_is_not_shown_here() {
        showPane({ NodeUiState(wifiOn = true, bleOn = true, error = R.string.err_send_failed) }) { _, _ -> }
        compose.onNodeWithText(str(R.string.err_send_failed)).assertDoesNotExist()
    }
}
