// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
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
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-454, TASK-579, TASK-676 (decision 4): what searches nearby is one
 * quiet line on Contacts — no radar, no pills that look like switches. The
 * line leads to the network settings, where the Wi-Fi switch is; a Bluetooth
 * that cannot run gets a line with the reason and "Fix", which removes the
 * blocker; a missing adapter has nothing to fix.
 */
@RunWith(RobolectricTestRunner::class)
class SearchHeroTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun show(wifiOn: Boolean, blocker: BleBlocker?, onOpenNet: () -> Unit = {}, onFixBle: () -> Unit = {}) {
        compose.setContent {
            MinTheme { RadioLines(hero = searchHero(wifiOn, blocker), onOpenNet = onOpenNet, onFixBle = onFixBle) }
        }
    }

    /** The words follow what actually listens, for all four states of the radios. */
    @Test
    fun the_line_names_what_searches() {
        val cases = listOf(
            Triple(true, null, R.string.contacts_radio_both),
            Triple(false, null, R.string.contacts_radio_ble),
            Triple(true, BleBlocker.NO_PERMISSION, R.string.contacts_radio_wifi),
            Triple(false, BleBlocker.ADAPTER_OFF, R.string.contacts_radio_none),
        )
        for ((wifi, blocker, words) in cases) {
            assertEquals("$wifi $blocker", words, radioLineText(searchHero(wifi, blocker)))
        }
    }

    /** Nothing here is a switch; the line is a 48 dp button to the network screen. */
    @Test
    fun the_line_leads_to_the_network_screen_and_is_no_switch() {
        var opened = 0
        show(wifiOn = true, blocker = null, onOpenNet = { opened++ })
        compose.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.ToggleableState)).assertCountEquals(0)
        compose.onNodeWithText(str(R.string.contacts_radio_both))
            .assertHeightIsAtLeast(MinDimens.touchTarget)
            .performClick()
        assertEquals(1, opened)
        // Bluetooth works: no second line, nothing to fix.
        compose.onNodeWithText(str(R.string.contacts_radio_fix)).assertDoesNotExist()
    }

    /** A tap on "Fix" removes what stops the radio, and does not open the network screen. */
    @Test
    fun bluetooth_down_names_the_reason_and_fixes_on_tap() {
        var fixes = 0
        var opened = 0
        show(wifiOn = true, blocker = BleBlocker.NO_PERMISSION, onOpenNet = { opened++ }, onFixBle = { fixes++ })
        val reason = str(R.string.nearby_ble_reason_no_permission)
        compose.onNodeWithText(RuntimeEnvironment.getApplication().getString(R.string.contacts_radio_ble_down, reason))
            .assertExists()
        compose.onNodeWithText(str(R.string.contacts_radio_fix)).performClick()
        assertEquals(1 to 0, fixes to opened)
    }

    /** A phone without the adapter is told so, with nothing to press. */
    @Test
    fun a_missing_adapter_has_no_fix() {
        show(wifiOn = false, blocker = BleBlocker.NO_ADAPTER)
        val reason = str(R.string.nearby_ble_reason_no_adapter)
        compose.onNodeWithText(RuntimeEnvironment.getApplication().getString(R.string.contacts_radio_ble_down, reason))
            .assertExists()
        compose.onNodeWithText(str(R.string.contacts_radio_fix)).assertDoesNotExist()
    }
}
