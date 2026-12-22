// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.NodeUiState
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-462 item 1: a transport start that failed said nothing on Nearby —
 * the network screen showed `NodeUiState.error`, Nearby did not. TASK-579:
 * the pills no longer switch, so the error comes from the network screen's
 * Wi-Fi switch or a restart; Nearby still says why.
 */
@RunWith(RobolectricTestRunner::class)
class NearbyTransportErrorTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private val noone = NearbySplit(contacts = emptyList(), strangers = false)

    private fun showPane(ui: NodeUiState) {
        compose.setContent {
            MinTheme {
                ContactsListPane(
                    ui = ui,
                    split = noone,
                    bleBlocker = null,
                    wifiCarrier = true,
                    onOpenChat = { _, _ -> },
                    onOpenNet = {},
                    onFixBle = {},
                )
            }
        }
    }

    @Test
    fun a_failed_transport_start_shows_why() {
        showPane(NodeUiState(wifiOn = true, bleOn = true, error = R.string.err_wifi_iface_missing))
        compose.onNodeWithText(str(R.string.err_wifi_iface_missing)).assertIsDisplayed()
    }

    /** The error slot is shared: a failed send is not the search card's business. */
    @Test
    fun an_error_of_another_action_is_not_shown_here() {
        showPane(NodeUiState(wifiOn = true, bleOn = true, error = R.string.err_send_failed))
        compose.onNodeWithText(str(R.string.err_send_failed)).assertDoesNotExist()
    }
}
