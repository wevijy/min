// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.privacy

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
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
 * TASK-190: nine rows with subtitles are taller than a landscape phone, so
 * the Privacy hub scrolls and its last toggle can be reached.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w640dp-h360dp-land")
class PrivacyScrollTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun last_toggle_is_reachable_in_landscape() {
        val last = RuntimeEnvironment.getApplication().getString(R.string.s_ask_nofwd)
        compose.setContent {
            MinTheme { PrivacySettingsScreen(onBack = {}, onOpenAppLock = {}, onOpenBlocked = {}) }
        }
        val screen = compose.onRoot().getUnclippedBoundsInRoot()
        // The premise, measured: unscrolled, the last row is not fully on screen.
        val before = compose.onNodeWithText(last).getUnclippedBoundsInRoot()
        assertTrue(
            "fits without scrolling: $before in $screen",
            before.bottom > screen.bottom || before.bottom - before.top < 10.dp,
        )
        compose.onNodeWithText(last).performScrollTo().assertIsDisplayed()
        val shown = compose.onNodeWithText(last).getUnclippedBoundsInRoot()
        assertTrue("last toggle squeezed: $shown in $screen", shown.bottom - shown.top >= 10.dp)
        assertTrue("last toggle off screen: $shown in $screen", shown.bottom <= screen.bottom)
    }
}
