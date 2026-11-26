// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.NearbyPeer
import org.min.android.service.NodeUiState
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import uniffi.min_ffi.PeerLink

/**
 * TASK-580 AC#1, as TASK-593 carried it out: a stranger next to the phone
 * is a number on "Nearby", with no row, no name and nothing to tap — a
 * contact comes only from a card (QR, NFC, link).
 */
@RunWith(RobolectricTestRunner::class)
class NearbyStrangersTest {

    @get:Rule
    val compose = createComposeRule()

    private val res get() = RuntimeEnvironment.getApplication().resources

    private fun show(split: NearbySplit) {
        compose.setContent {
            MinTheme {
                NearbyTransportPane(
                    ui = NodeUiState(wifiOn = true, bleOn = true),
                    split = split,
                    bleBlocker = null,
                    setTransport = { _, _ -> },
                    onOpenChat = { _, _ -> },
                    onOpenNet = {},
                    onFixBle = {},
                )
            }
        }
    }

    private fun checkPane() {
        val anna = NearbyPeer("a0a0".repeat(12), "Anna", listOf(PeerLink.WIFI))
        show(NearbySplit(contacts = listOf(anna), strangers = 2))

        compose.onNodeWithText("Anna").assertIsDisplayed()
        compose.onNodeWithText(res.getQuantityString(R.plurals.nearby_strangers, 2, 2)).assertIsDisplayed()
        compose.onNodeWithText(res.getString(R.string.btn_add)).assertDoesNotExist()
    }

    @Test
    fun nearby_stranger_row_has_no_add_action() = checkPane()

    @Test
    @Config(qualifiers = "ru")
    fun nearby_stranger_row_has_no_add_action_ru() = checkPane()
}
