// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.MINUTE_MS
import org.min.android.service.VisibleNeighbour
import org.min.android.service.VisibleWindowUi
import org.min.android.service.withVisible
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-657: "Be visible" on Nearby — the button opens the window, the
 * open window shows its code and turns off early, a visible neighbour shows
 * as "Someone nearby · code" until its window is over.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class VisibleSectionTest {

    @get:Rule
    val rule = createComposeRule()

    private val ctx get() = RuntimeEnvironment.getApplication()
    private val now = 1_700_000_000_000L

    @Test
    fun the_button_opens_a_window() {
        var started = 0
        rule.setContent {
            MinTheme { VisibleSectionBody(null, emptyList(), now, onStart = { started++ }, onStop = {}) }
        }
        rule.onNodeWithText(ctx.getString(R.string.visible_start)).performClick()
        assertEquals(1, started)
    }

    @Test
    fun an_open_window_shows_its_code_and_turns_off_early() {
        var stopped = 0
        rule.setContent {
            MinTheme {
                VisibleSectionBody(
                    VisibleWindowUi("7K4FQX", now + 9 * MINUTE_MS + 1),
                    emptyList(),
                    now,
                    onStart = {},
                    onStop = { stopped++ },
                )
            }
        }
        rule.onNodeWithText("7K4-FQX").assertIsDisplayed()
        rule.onNodeWithText(ctx.resources.getQuantityString(R.plurals.visible_on_title, 10, 10)).assertIsDisplayed()
        rule.onNodeWithText(ctx.getString(R.string.visible_stop)).performClick()
        assertEquals(1, stopped)
    }

    @Test
    fun a_neighbour_shows_until_its_window_is_over() {
        val live = VisibleNeighbour("ble://01", "M2R8TA", now + 3 * MINUTE_MS)
        val over = VisibleNeighbour("ble://02", "ZZZ999", now - 1)
        rule.setContent {
            MinTheme { VisibleSectionBody(null, listOf(live, over), now, onStart = {}, onStop = {}) }
        }
        rule.onNodeWithText(ctx.getString(R.string.visible_someone, "M2R-8TA")).assertIsDisplayed()
        assertTrue(
            rule.onAllNodesWithTextCount(ctx.getString(R.string.visible_someone, "ZZZ-999")) == 0,
        )
    }

    private fun androidx.compose.ui.test.junit4.ComposeContentTestRule.onAllNodesWithTextCount(text: String) =
        onAllNodes(androidx.compose.ui.test.hasText(text)).fetchSemanticsNodes().size

    @Test
    fun a_neighbour_seen_again_is_refreshed_not_doubled() {
        val first = emptyList<VisibleNeighbour>().withVisible("ble://01", "AAAAAA", 5, now)
        val again = first.withVisible("ble://01", "BBBBBB", 2, now + MINUTE_MS)
        assertEquals(listOf(VisibleNeighbour("ble://01", "BBBBBB", now + 3 * MINUTE_MS)), again)
        assertEquals(0, minutesLeft(now, now))
        assertEquals(1, minutesLeft(now + 1, now))
    }
}
