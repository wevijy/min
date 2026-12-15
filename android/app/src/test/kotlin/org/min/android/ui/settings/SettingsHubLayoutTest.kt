// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-764 (decided 2026-12-15: "the previous layout was better"): the first
 * screen of Settings is the one before TASK-720 — the title "Settings", the
 * profile card that says what is behind it, ONE card of five sections, each
 * with its line under the name, and "About" in a card of its own. Nothing
 * else: no backup, lock, nodes or language rows, no "Delete all data".
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h1200dp")
class SettingsHubLayoutTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication()

    private fun s(id: Int) = app.getString(id)

    /** The five sections of the one card, in order, each with its line. */
    private val five = listOf(
        Setting.PRIVACY_ENTRY to R.string.s_privacy_sub,
        Setting.NOTIFICATIONS_ENTRY to R.string.s_notifications_sub,
        Setting.NETWORK_ENTRY to R.string.s_net_sub,
        Setting.DATA_ENTRY to R.string.s_data_sub,
        Setting.APPEARANCE_ENTRY to R.string.s_interface_sub,
    )

    private val tagged = SemanticsMatcher("has a setting tag") {
        it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith("setting:") == true
    }

    @Test
    fun settings_hub_is_one_card_of_five_rows() {
        compose.setContent {
            MinTheme {
                SettingsScreen(
                    onOpenIdentity = {}, onOpenNet = {},
                    onOpenPrivacy = {}, onOpenInterface = {}, onOpenData = {},
                    onCheckPhrase = {}, onOpenAbout = {},
                )
            }
        }
        compose.waitForIdle()

        assertTrue("the title «Settings» is on top", compose.onAllNodesWithText(s(R.string.settings_title)).fetchSemanticsNodes().isNotEmpty())
        compose.onNode(hasText(s(R.string.s_account_sub)) and hasClickAction()).assertExists()

        // Every place the hub draws, top to bottom; the attention cards come and go with state.
        val rows = compose.onAllNodes(tagged, useUnmergedTree = true).fetchSemanticsNodes()
            .map { it.config[SemanticsProperties.TestTag].removePrefix("setting:") to it.boundsInRoot }
            .filterNot { (name, _) -> name.endsWith("_CARD") }
            .sortedBy { (_, b) -> b.top }
        assertEquals(
            "the hub's rows, in order",
            listOf("ACCOUNT_ENTRY") + five.map { it.first.name } + "ABOUT_ENTRY",
            rows.map { it.first },
        )

        // One card: the five touch each other; the profile above and "About"
        // below stand apart, cards of their own.
        val density = compose.density.density
        val byName = rows.toMap()
        val card = five.map { byName.getValue(it.first.name) }
        card.zipWithNext().forEach { (a, b) ->
            assertTrue("a gap inside the card: $a → $b", kotlin.math.abs(b.top - a.bottom) < 1.dp.value * density)
        }
        val gapAbove = card.first().top - byName.getValue("ACCOUNT_ENTRY").bottom
        val gapBelow = byName.getValue("ABOUT_ENTRY").top - card.last().bottom
        assertTrue("the profile card is apart: $gapAbove px", gapAbove >= 8.dp.value * density)
        assertTrue("«About» is apart: $gapBelow px", gapBelow >= 8.dp.value * density)

        // Each section says under its name what is inside.
        five.forEach { (setting, sub) ->
            compose.onNode(
                hasTestTag("setting:${setting.name}") and (hasText(s(sub)) or hasAnyDescendant(hasText(s(sub)))),
                useUnmergedTree = true,
            ).assertExists()
        }
    }
}
