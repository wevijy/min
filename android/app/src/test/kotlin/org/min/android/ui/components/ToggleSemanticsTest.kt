// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/** TASK-190: TalkBack hears a switch with its state, once per row. */
@RunWith(RobolectricTestRunner::class)
class ToggleSemanticsTest {

    @get:Rule
    val compose = createComposeRule()

    private val isSwitch = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Switch)

    @Test
    fun standalone_toggle_is_a_switch_with_state() {
        compose.setContent {
            MinTheme {
                var on by remember { mutableStateOf(false) }
                Toggle(on = on, onChange = { on = it })
            }
        }
        compose.onNode(isSwitch).assertIsOff().performClick()
        compose.onNode(isSwitch).assertIsOn()
    }

    @Test
    fun a_switch_row_is_one_focus_stop() {
        compose.setContent {
            MinTheme {
                var on by remember { mutableStateOf(true) }
                MinRow(
                    title = "Typing indicator",
                    modifier = Modifier.switchRow(on = on) { on = it },
                    subtitle = "Show when I type",
                    right = { Toggle(on = on) },
                )
            }
        }
        compose.onAllNodes(hasClickAction()).assertCountEquals(1)
        compose.onAllNodes(isSwitch).assertCountEquals(1)
        compose.onNodeWithText("Typing indicator").assertIsOn().performClick()
        compose.onNodeWithText("Typing indicator").assertIsOff()
    }
}
