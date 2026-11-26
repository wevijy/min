// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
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
 * TASK-454: the transports switch from the Nearby card as often as wanted,
 * and the rest of the card always leads to the network screen. Before, the
 * card took a tap only with both transports off or Bluetooth down.
 */
@RunWith(RobolectricTestRunner::class)
class SearchHeroTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private val noone = NearbySplit(contacts = emptyList(), strangers = 0)

    private val isSwitch = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch)

    private fun pill(name: Int): SemanticsNodeInteraction =
        compose.onNode(hasContentDescription(str(name)) and isSwitch)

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
                    hero = searchHero(wifiOn = false, bleOn = true, bleBlocker = BleBlocker.ADAPTER_OFF),
                    onOpenChat = { _, _ -> },
                    onOpenNet = {},
                    onToggleWifi = {},
                )
            }
        }
        val sep = str(R.string.nearby_pill_separator)
        val wifi = str(R.string.nearby_link_wifi)
        val ble = str(R.string.nearby_link_ble)
        val down = str(R.string.nearby_pill_down).replace(' ', '\u00A0')
        compose.onNodeWithText(wifi, useUnmergedTree = true).assertIsDisplayed()
        compose.onNodeWithText(wifi + sep + str(R.string.nearby_pill_off), useUnmergedTree = true)
            .assertDoesNotExist()
        compose.onNodeWithText(ble + sep + down, useUnmergedTree = true).assertIsDisplayed()
        pill(R.string.nearby_link_wifi).assertIsOff()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, str(R.string.nearby_pill_off)))
    }

    @Test
    fun the_wifi_pill_turns_wifi_off_and_back_on() {
        var wifi by mutableStateOf(true)
        var toggles = 0
        var opened = 0
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = wifi, bleOn = true, bleBlocker = null),
                    onOpenChat = { _, _ -> },
                    onOpenNet = { opened++ },
                    onToggleWifi = {
                        toggles++
                        wifi = !wifi
                    },
                )
            }
        }
        val wifiPill = pill(R.string.nearby_link_wifi)
        wifiPill.assertIsOn().assertHeightIsAtLeast(MinDimens.touchTarget)
        wifiPill.performClick()
        wifiPill.assertIsOff()
        wifiPill.performClick()
        wifiPill.assertIsOn()
        assertEquals(2, toggles)
        assertEquals("a pill tap is not a tap on the card", 0, opened)
    }

    @Test
    fun the_card_outside_the_pills_opens_the_network_screen_with_both_on() {
        var opened = 0
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = true, bleOn = true, bleBlocker = null),
                    onOpenChat = { _, _ -> },
                    onOpenNet = { opened++ },
                )
            }
        }
        compose.onNodeWithText(str(R.string.nearby_hero_title)).performClick()
        compose.onNodeWithText(str(R.string.nearby_hero_hint_on)).performClick()
        assertEquals(2, opened)
    }

    /** A tap fixes what stops the radio; a long tap turns Bluetooth off in Min. */
    @Test
    fun the_bluetooth_pill_when_down_fixes_on_tap_and_turns_off_on_long_tap() {
        var fixes = 0
        var toggles = 0
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = true, bleOn = true, bleBlocker = BleBlocker.ADAPTER_OFF),
                    onOpenChat = { _, _ -> },
                    onOpenNet = {},
                    onToggleBle = { toggles++ },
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
        blePill.performClick()
        assertEquals(1 to 0, fixes to toggles)
        blePill.performTouchInput { longClick() }
        assertEquals(1 to 1, fixes to toggles)
    }

    @Test
    fun the_hint_names_why_bluetooth_is_down() {
        compose.setContent {
            MinTheme {
                NearbyPane(
                    split = noone,
                    hero = searchHero(wifiOn = true, bleOn = true, bleBlocker = BleBlocker.NO_PERMISSION),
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
