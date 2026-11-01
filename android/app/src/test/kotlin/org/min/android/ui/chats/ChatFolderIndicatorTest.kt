// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.isSelected
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/**
 * The selected chat folder carries a visible underline (`.folder-tab::after`):
 * as wide as the tab less its 8 dp insets, sitting on the tab's bottom edge.
 * It used to take `fillMaxWidth()` inside a horizontally scrolled row, where
 * the width is unbounded, and so measured 0 dp: the selected tab differed
 * from the others by colour alone.
 */
@RunWith(RobolectricTestRunner::class)
class ChatFolderIndicatorTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun selected_folder_has_a_visible_underline_on_its_bottom_edge() {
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
        val tab = compose.onNode(isSelected()).getUnclippedBoundsInRoot()
        val bar = compose.onNodeWithTag(FOLDER_INDICATOR_TAG, useUnmergedTree = true)
            .getUnclippedBoundsInRoot()
        val tabWidth = tab.right - tab.left
        val barWidth = bar.right - bar.left
        assertTrue(
            "underline is $barWidth wide under a $tabWidth tab",
            barWidth >= tabWidth - 16.dp - 0.5.dp,
        )
        assertEquals(tab.bottom.value, bar.bottom.value, 0.5f)
    }
}
