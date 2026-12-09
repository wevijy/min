// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.isSelected
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/**
 * TASK-676 (design page `chats-v1` §1.7): the selected chat folder is a
 * filled pill, as wide as its tab — not told from the others by the text
 * colour alone (the reason the old underline had a test of its width). And
 * decision 1: the tabs appear only once there is a group or a channel.
 */
@RunWith(RobolectricTestRunner::class)
class ChatFolderIndicatorTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun selected_folder_is_a_filled_pill_as_wide_as_its_tab() {
        compose.setContent {
            MinTheme {
                ChatFolderTabs(
                    selected = ChatFolder.All,
                    onSelect = {},
                    counts = mapOf(ChatFolder.All to 3, ChatFolder.Direct to 3),
                    folders = listOf(ChatFolder.All, ChatFolder.Direct),
                )
            }
        }
        compose.onAllNodesWithTag(FOLDER_INDICATOR_TAG, useUnmergedTree = true).assertCountEquals(1)
        val tab = compose.onNode(isSelected()).getUnclippedBoundsInRoot()
        val fill = compose.onNodeWithTag(FOLDER_INDICATOR_TAG, useUnmergedTree = true).getUnclippedBoundsInRoot()
        val tabWidth = tab.right - tab.left
        val fillWidth = fill.right - fill.left
        assertTrue("fill is $fillWidth wide in a $tabWidth tab", fillWidth >= tabWidth - 0.5.dp)
        assertTrue("an empty fill", fill.bottom - fill.top > 0.dp)
    }

    @Test
    fun folder_tabs_wait_for_a_group_or_a_channel() {
        val direct = FeedItem.Direct("a1", "Anna", "", 1L, 0)
        assertFalse("personal chats only", folderTabsShown(listOf(direct)))
        assertFalse("an empty list", folderTabsShown(emptyList()))
        assertTrue("a group", folderTabsShown(listOf(direct, FeedItem.Group("g1", "Bikes", "", 2L, 0))))
        assertTrue("a channel", folderTabsShown(listOf(FeedItem.Channel("c1", "News", "", 2L, 0))))
    }
}
