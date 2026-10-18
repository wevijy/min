// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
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
 * name field would otherwise be cut off.
 *
 * TASK-390: step 0 offers no choice of phrase length; every identity gets
 * 24 words.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w640dp-h360dp-land")
class OnboardingScrollTest {

    @get:Rule
    val compose = createComposeRule()

    private fun showStep0(): android.app.Application {
        val app = RuntimeEnvironment.getApplication()
        val vm = OnboardingViewModel(app)
        compose.setContent {
            MinTheme { OnboardingScreen(onComplete = {}, vm = vm) }
        }
        return app
    }

    @Test
    fun step0_name_field_is_reachable_in_landscape() {
        val app = showStep0()
        val label = app.getString(R.string.onb_name_label)
        val screen = compose.onRoot().getUnclippedBoundsInRoot()
        compose.onNodeWithText(label).performScrollTo().assertIsDisplayed()
        val shown = compose.onNodeWithText(label).getUnclippedBoundsInRoot()
        val start = compose.onNodeWithText(app.getString(R.string.onb_start)).getUnclippedBoundsInRoot()
        assertTrue("field squeezed: $shown", shown.bottom - shown.top >= 10.dp)
        assertTrue("field under the buttons: $shown, start $start", shown.bottom <= start.top)
        assertTrue("field off screen: $shown in $screen", shown.top >= screen.top)
    }

    @Test
    fun step0_offers_no_phrase_length_choice() {
        val app = showStep0()
        // Control: step 0 is on screen, so a zero below is not an empty tree.
        compose.onAllNodesWithText(app.getString(R.string.onb_start)).assertCountEquals(1)
        compose.onAllNodes(isToggleable()).assertCountEquals(0)
        compose.onAllNodesWithText("24", substring = true).assertCountEquals(0)
    }
}
