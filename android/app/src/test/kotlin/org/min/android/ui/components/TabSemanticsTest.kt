// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.chats.ChatFolder
import org.min.android.ui.chats.ChatFolderTabs
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** TASK-190: bottom tabs and folder tabs are tabs with a selected state, named once. */
@RunWith(RobolectricTestRunner::class)
class TabSemanticsTest {

    @get:Rule
    val compose = createComposeRule()

    private val isTab = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)
    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun bottom_tabs_are_tabs_named_once() {
        compose.setContent {
            MinTheme {
                var current by remember { mutableStateOf(MinTab.Chats.route) }
                BottomTabBar(current = current, onTab = { current = it })
            }
        }
        compose.onAllNodes(isTab).assertCountEquals(MinTab.entries.size)
        compose.onAllNodesWithContentDescription(str(R.string.tab_chats)).assertCountEquals(0)
        compose.onNodeWithText(str(R.string.tab_chats)).assertIsSelected()
        compose.onNodeWithText(str(R.string.tab_settings)).assertIsNotSelected().performClick()
        compose.onNodeWithText(str(R.string.tab_settings)).assertIsSelected()
        compose.onNodeWithText(str(R.string.tab_chats)).assertIsNotSelected()
    }

    @Test
    fun folder_tabs_are_tabs_with_a_touch_target() {
        compose.setContent {
            MinTheme {
                var selected by remember { mutableStateOf(ChatFolder.All) }
                // All four folders: the semantics hold whether or not groups are shown (TASK-455).
                ChatFolderTabs(
                    selected = selected,
                    onSelect = { selected = it },
                    counts = emptyMap(),
                    folders = ChatFolder.entries,
                )
            }
        }
        compose.onAllNodes(isTab).assertCountEquals(ChatFolder.entries.size)
        compose.onNodeWithText(str(R.string.folder_all)).assertIsSelected()
        compose.onNodeWithText(str(R.string.folder_groups))
            .assertIsNotSelected()
            .assertHeightIsAtLeast(48.dp)
            .performClick()
        compose.onNodeWithText(str(R.string.folder_groups)).assertIsSelected()
    }
}
