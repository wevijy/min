// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertWidthIsAtLeast
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** TASK-190: accent swatches and segments are radio buttons with a selected state and a 48 dp target. */
@RunWith(RobolectricTestRunner::class)
class InterfaceChoiceSemanticsTest {

    @get:Rule
    val compose = createComposeRule()

    private val isRadio = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton)

    private fun swatchLabel(i: Int) =
        RuntimeEnvironment.getApplication().getString(R.string.iface_accent_option, i + 1, 4)

    @Test
    fun accent_swatches_are_selectable_radios_with_a_touch_target() {
        compose.setContent {
            MinTheme {
                var selected by remember { mutableIntStateOf(0) }
                AccentRow(selected = selected, onSelect = { selected = it })
            }
        }
        compose.onAllNodes(isRadio).assertCountEquals(4)
        compose.onAllNodes(hasClickAction()).assertCountEquals(4)
        compose.onNodeWithContentDescription(swatchLabel(0)).assertIsSelected()
        compose.onNodeWithContentDescription(swatchLabel(2))
            .assertIsNotSelected()
            .assertWidthIsAtLeast(48.dp)
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        compose.onNodeWithContentDescription(swatchLabel(2)).assertIsSelected()
        compose.onNodeWithContentDescription(swatchLabel(0)).assertIsNotSelected()
    }

    @Test
    fun segments_are_selectable_radios_with_a_touch_target() {
        compose.setContent {
            MinTheme {
                var selected by remember { mutableIntStateOf(1) }
                SegmentRow(title = "Theme", options = listOf("One", "Two"), selected = selected, onSelect = { selected = it })
            }
        }
        compose.onAllNodes(isRadio).assertCountEquals(2)
        compose.onNodeWithText("Two").assertIsSelected()
        compose.onNodeWithText("One")
            .assertIsNotSelected()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        compose.onNodeWithText("One").assertIsSelected()
        compose.onNodeWithText("Two").assertIsNotSelected()
    }
}
