// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertWidthIsAtLeast
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** TASK-190: the server row's delete button is named, not read as "✕". */
@RunWith(RobolectricTestRunner::class)
class DeleteButtonLabelTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun delete_button_reads_its_action() {
        val label = RuntimeEnvironment.getApplication().getString(R.string.net_node_delete_cd)
        compose.setContent { MinTheme { DeleteButton(onClick = {}) } }
        compose.onNodeWithContentDescription(label).assertHasClickAction()
        compose.onAllNodesWithText("✕").assertCountEquals(0)
    }

    @Test
    fun delete_button_is_a_full_touch_target() {
        val label = RuntimeEnvironment.getApplication().getString(R.string.net_node_delete_cd)
        compose.setContent { MinTheme { DeleteButton(onClick = {}) } }
        compose.onNodeWithContentDescription(label)
            .assertWidthIsAtLeast(MinDimens.touchTarget)
            .assertHeightIsAtLeast(MinDimens.touchTarget)
    }
}
