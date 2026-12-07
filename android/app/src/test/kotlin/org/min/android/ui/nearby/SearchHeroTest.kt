// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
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
import org.min.android.service.BleBlocker
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-454: the Nearby card and its transport pills. TASK-579: the pills are
 * indicators, not switches — Bluetooth has no switch, and Wi-Fi's is in the
 * network settings, where a tap on a pill or on the card leads. A blocked
 * Bluetooth pill removes its blocker on a tap.
 */
@RunWith(RobolectricTestRunner::class)
class SearchHeroTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private val noone = NearbySplit(contacts = emptyList(), strangers = 0)

    private val isButton = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button)
    private val isSwitch = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch)

    private fun pill(name: Int): SemanticsNodeInteraction =
        compose.onNode(hasContentDescription(str(name)) and isButton)

    /**
     * TASK-576 (decided 2026-11-26): on and off are told by the pill's fill, not
     * written; "not working" is written. The state is spoken either way.
     */
    @Test
    fun a_pill_writes_its_state_only_when_it_is_not_working() {
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = false, bleBlocker = BleBlocker.ADAPTER_OFF),
                    onOpenChat = { _, _ -> },
                    onOpenNet = {},
                )
            }
        }
        val sep = str(R.string.nearby_pill_separator)
        val wifi = str(R.string.nearby_link_wifi)
        val ble = str(R.string.nearby_link_ble)
        val down = str(R.string.nearby_pill_down).replace(' ', ' ')
        compose.onNodeWithText(wifi, useUnmergedTree = true).assertIsDisplayed()
        compose.onNodeWithText(wifi + sep + str(R.string.nearby_pill_off), useUnmergedTree = true)
            .assertDoesNotExist()
        compose.onNodeWithText(ble + sep + down, useUnmergedTree = true).assertIsDisplayed()
        pill(R.string.nearby_link_wifi)
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, str(R.string.nearby_pill_off)))
    }

    /** No pill is a switch; each tap opens the network screen, where the Wi-Fi switch is. */
    @Test
    fun the_pills_are_indicators_and_lead_to_the_network_screen() {
        var opened = 0
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = true, bleBlocker = null),
                    onOpenChat = { _, _ -> },
                    onOpenNet = { opened++ },
                )
            }
        }
        compose.onAllNodes(isSwitch).assertCountEquals(0)
        compose.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.ToggleableState)).assertCountEquals(0)
        val wifiPill = pill(R.string.nearby_link_wifi)
        wifiPill.assertHeightIsAtLeast(MinDimens.touchTarget)
        wifiPill.performClick()
        pill(R.string.nearby_link_ble).performClick()
        assertEquals(2, opened)
    }

    @Test
    fun the_card_outside_the_pills_opens_the_network_screen() {
        var opened = 0
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = true, bleBlocker = null),
                    onOpenChat = { _, _ -> },
                    onOpenNet = { opened++ },
                )
            }
        }
        compose.onNodeWithText(str(R.string.nearby_hero_title)).performClick()
        compose.onNodeWithText(str(R.string.nearby_hero_hint_on)).performClick()
        assertEquals(2, opened)
    }

    /** A tap fixes what stops the radio; there is no long tap that turns Bluetooth off any more. */
    @Test
    fun the_bluetooth_pill_when_down_fixes_on_tap_and_has_no_off() {
        var fixes = 0
        var opened = 0
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = true, bleBlocker = BleBlocker.ADAPTER_OFF),
                    onOpenChat = { _, _ -> },
                    onOpenNet = { opened++ },
                    onFixBle = { fixes++ },
                )
            }
        }
        val blePill = pill(R.string.nearby_link_ble)
        blePill.assert(
            SemanticsMatcher.expectValue(
                SemanticsProperties.StateDescription,
                RuntimeEnvironment.getApplication()
                    .getString(R.string.nearby_pill_down_state, str(R.string.nearby_ble_reason_off)),
            ),
        )
        blePill.assert(SemanticsMatcher.keyNotDefined(SemanticsActions.OnLongClick))
        blePill.performClick()
        assertEquals(1 to 0, fixes to opened)
    }

    @Test
    fun the_hint_names_why_bluetooth_is_down() {
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = true, bleBlocker = BleBlocker.NO_PERMISSION),
                    onOpenChat = { _, _ -> },
                    onOpenNet = {},
                )
            }
        }
        val reason = str(R.string.nearby_ble_reason_no_permission)
        compose.onNodeWithText(
            RuntimeEnvironment.getApplication().getString(R.string.nearby_hero_hint_ble_down_wifi, reason),
        ).assertExists()
    }
}
