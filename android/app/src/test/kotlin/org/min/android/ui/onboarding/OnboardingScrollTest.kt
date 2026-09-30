// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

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
 * TASK-190: the onboarding step area scrolls when its content is taller than
 * the space above the buttons — here step 0 on a landscape phone, whose
 * high-security switch would otherwise be cut off.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w640dp-h360dp-land")
class OnboardingScrollTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun step0_switch_is_reachable_in_landscape() {
        val app = RuntimeEnvironment.getApplication()
        val label = app.getString(R.string.onb_hs_label)
        val vm = OnboardingViewModel(app)
        compose.setContent {
            MinTheme { OnboardingScreen(onComplete = {}, vm = vm) }
        }
        val screen = compose.onRoot().getUnclippedBoundsInRoot()
        compose.onNodeWithText(label).performScrollTo().assertIsDisplayed()
        val shown = compose.onNodeWithText(label).getUnclippedBoundsInRoot()
        val start = compose.onNodeWithText(app.getString(R.string.onb_start)).getUnclippedBoundsInRoot()
        assertTrue("switch squeezed: $shown", shown.bottom - shown.top >= 10.dp)
        assertTrue("switch under the buttons: $shown, start $start", shown.bottom <= start.top)
        assertTrue("switch off screen: $shown in $screen", shown.top >= screen.top)
    }
}
