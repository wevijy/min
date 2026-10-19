// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.ui.nearby.NearbyPane
import org.min.android.ui.nearby.NearbySplit
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-395 AC#3: with the Bluetooth toggle on and the radio down, the screen
 * says why and a tap leads to the fix, instead of a silent "on".
 */
@RunWith(RobolectricTestRunner::class)
class BleBlockerRowTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun a_missing_permission_is_named_and_a_tap_asks_for_it() {
        val fixed = mutableListOf<BleBlocker>()
        compose.setContent {
            MinTheme { BleBlockerRow(blocker = BleBlocker.NO_PERMISSION, onFix = { fixed += it }) }
        }
        compose.onNodeWithText(str(R.string.ble_blocker_no_permission))
            .assertHasClickAction()
            .assertHeightIsAtLeast(MinDimens.touchTarget)
            .performClick()
        assertEquals(listOf(BleBlocker.NO_PERMISSION), fixed)
    }

    @Test
    fun bluetooth_off_is_named_and_a_tap_opens_its_settings() {
        val fixed = mutableListOf<BleBlocker>()
        compose.setContent {
            MinTheme { BleBlockerRow(blocker = BleBlocker.ADAPTER_OFF, onFix = { fixed += it }) }
        }
        compose.onNodeWithText(str(R.string.ble_blocker_off)).performClick()
        assertEquals(listOf(BleBlocker.ADAPTER_OFF), fixed)
    }

    @Test
    fun no_adapter_has_nothing_to_tap() {
        compose.setContent {
            MinTheme { BleBlockerRow(blocker = BleBlocker.NO_ADAPTER, onFix = {}) }
        }
        compose.onNodeWithText(str(R.string.ble_blocker_no_adapter)).assertHasNoClickAction()
    }

    @Test
    fun the_nearby_hero_says_bluetooth_is_down_and_leads_to_the_network_screen() {
        var opened = 0
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = NearbySplit(contacts = emptyList(), strangers = emptyList()),
                    wifiOn = true,
                    bleOn = true,
                    onOpenChat = { _, _ -> },
                    onAdd = {},
                    onOpenNet = { opened++ },
                    bleDown = true,
                )
            }
        }
        compose.onNodeWithText(str(R.string.nearby_hero_ble_down))
            .assertHasClickAction()
            .performClick()
        assertEquals(1, opened)
    }
}
