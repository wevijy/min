// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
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
 * TASK-453: once the row subtitles wrap, the settings hub at 360 dp and
 * font 1.3 is taller than the screen, and it did not scroll — "About" fell
 * under the tab bar with no way to reach it (seen on the emulator).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp")
class SettingsScrollTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun last_row_is_reachable_with_a_large_font() {
        val last = RuntimeEnvironment.getApplication().getString(R.string.s_about)
        compose.setContent {
            val base = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(base.density, fontScale = 1.3f)) {
                MinTheme {
                    SettingsScreen(
                        current = "settings",
                        onTab = {},
                        onOpenIdentity = {},
                        onOpenNet = {},
                        onOpenPrivacy = {},
                        onOpenInterface = {},
                        onOpenData = {},
                        onOpenRecoveryBackup = {},
                        onOpenAbout = {},
                    )
                }
            }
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
        assertTrue("last row squeezed: $shown in $screen", shown.bottom - shown.top >= 10.dp)
        assertTrue("last row off screen: $shown in $screen", shown.bottom <= screen.bottom)
    }
}
