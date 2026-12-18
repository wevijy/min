// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.material3.Text
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-657, decision 2026-12-18: «Быть видимым» is frozen until after
 * the release — Nearby does not show it, and the requests stay. The probe is
 * the card's own button text; the control arm shows it with the flag on, so
 * a zero means hidden, not a probe that sees nothing.
 */
@RunWith(RobolectricTestRunner::class)
class VisibleHiddenTest {

    @get:Rule
    val rule = createComposeRule()

    private val ctx get() = RuntimeEnvironment.getApplication()

    private fun count(text: String) = rule.onAllNodesWithText(text).fetchSemanticsNodes().size

    private fun show(showVisible: Boolean? = null) = rule.setContent {
        MinTheme {
            val visible: @androidx.compose.runtime.Composable () -> Unit = {
                VisibleSectionBody(null, emptyList(), 0L, onStart = {}, onStop = {})
            }
            val requests: @androidx.compose.runtime.Composable () -> Unit = { Text("requests") }
            if (showVisible == null) NearbyTopSections(visible, requests) else NearbyTopSections(visible, requests, showVisible)
        }
    }

    @Test
    fun be_visible_is_not_shown_on_nearby() {
        show()
        rule.waitForIdle()
        assertEquals("«Быть видимым» is hidden until after the release", 0, count(ctx.getString(R.string.visible_start)))
        assertEquals("the requests stay", 1, count("requests"))
    }

    @Test
    fun control_the_probe_sees_the_card_when_shown() {
        show(showVisible = true)
        rule.waitForIdle()
        assertEquals(1, count(ctx.getString(R.string.visible_start)))
    }
}
