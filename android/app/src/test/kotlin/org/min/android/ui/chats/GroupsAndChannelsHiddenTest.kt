// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-455: while groups and channels are paused ([GROUPS_AND_CHANNELS_SHOWN]
 * off), the chat list shows no "Groups" / "Channels" folder tabs and its empty
 * text does not name them; the ones a user already has stay in "All". Each
 * `..._when_shown` test is the counterfactual arm with the flag on.
 */
@RunWith(RobolectricTestRunner::class)
class GroupsAndChannelsHiddenTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun countOf(id: Int) = compose.onAllNodesWithText(str(id))

    private val feed = listOf(
        FeedItem.Direct("aa11", "Аня", "", 3_000L, 0),
        FeedItem.Group("bb22", "Соседи", "", 2_000L, 0),
        FeedItem.Channel("cc33", "Район", "", 1_000L, 0),
    )

    @Test
    fun folder_tabs_hide_groups_and_channels_by_default() {
        compose.setContent {
            MinTheme { ChatFolderTabs(selected = ChatFolder.All, onSelect = {}, counts = emptyMap()) }
        }
        countOf(R.string.folder_all).assertCountEquals(1)
        countOf(R.string.folder_direct).assertCountEquals(1)
        countOf(R.string.folder_groups).assertCountEquals(0)
        countOf(R.string.folder_channels).assertCountEquals(0)
    }

    @Test
    fun folder_tabs_show_groups_and_channels_when_shown() {
        compose.setContent {
            MinTheme {
                ChatFolderTabs(
                    selected = ChatFolder.All,
                    onSelect = {},
                    counts = emptyMap(),
                    folders = chatFolders(groupsAndChannels = true),
                )
            }
        }
        countOf(R.string.folder_groups).assertCountEquals(1)
        countOf(R.string.folder_channels).assertCountEquals(1)
    }

    @Test
    fun existing_groups_and_channels_stay_in_all() {
        val folder = shownFolder(ChatFolder.All.ordinal, chatFolders())
        assertEquals(feed, feed.inFolder(folder))
    }

    @Test
    fun a_saved_hidden_folder_falls_back_to_all() {
        // A "Groups" index saved before the flag flipped must not leave a
        // filter with no tab to clear it.
        assertEquals(ChatFolder.All, shownFolder(ChatFolder.Groups.ordinal, chatFolders()))
        assertEquals(ChatFolder.Groups, shownFolder(ChatFolder.Groups.ordinal, chatFolders(groupsAndChannels = true)))
    }

    @Test
    fun empty_text_does_not_name_groups_or_channels() {
        val text = str(chatsEmptyText())
        assertFalse(text, text.contains("group", ignoreCase = true))
        assertFalse(text, text.contains("channel", ignoreCase = true))
    }

    @Test
    @Config(qualifiers = "ru")
    fun russian_empty_text_does_not_name_groups_or_channels() {
        val text = str(chatsEmptyText())
        assertFalse(text, text.contains("групп", ignoreCase = true))
        assertFalse(text, text.contains("канал", ignoreCase = true))
        assertTrue(text, str(chatsEmptyText(groupsAndChannels = true)).contains("канал"))
    }

    @Test
    fun empty_text_names_groups_and_channels_when_shown() {
        val text = str(chatsEmptyText(groupsAndChannels = true))
        assertTrue(text, text.contains("group", ignoreCase = true))
        assertTrue(text, text.contains("channel", ignoreCase = true))
    }
}
