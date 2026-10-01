// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.channels.ChannelTags
import org.min.android.ui.channels.CreateChannelDialog
import org.min.android.ui.chat.Bubble
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chats.DirectRow
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.chats.unreadBadge
import org.min.android.ui.components.ConfigIgnoredBanner
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.ConfigFallback

/**
 * TASK-190: each control says what it does and is one target — a bubble
 * tap is never a silent no-op, the unread badge reads as words, the
 * "private" label toggles its checkbox, and "More" on the config banner is
 * a button.
 */
@RunWith(RobolectricTestRunner::class)
class ActionSemanticsTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    @Test
    fun a_bubble_tap_opens_its_actions_and_says_so() {
        val label = app.getString(R.string.chat_msg_actions)
        compose.setContent {
            MinTheme { Bubble(ChatMsg("1", mine = false, text = "Привет", timeMs = 0L), onReply = {}) }
        }
        val named = SemanticsMatcher("tap labelled '$label'") {
            it.config.getOrElseNullable(SemanticsActions.OnClick) { null }?.label == label &&
                it.config.getOrElseNullable(SemanticsActions.OnLongClick) { null }?.label == label
        }
        compose.onNode(hasText("Привет", substring = true) and hasClickAction(), useUnmergedTree = false)
            .assert(named)
            .performClick()
        compose.onNodeWithText(app.getString(R.string.chat_reply)).assertExists()
    }

    @Test
    fun the_unread_badge_is_capped_and_read_as_words() {
        assertEquals("7", unreadBadge(7))
        assertEquals("99", unreadBadge(99))
        assertEquals("99+", unreadBadge(150))
        val item = FeedItem.Direct(
            peerHashHex = "ab".repeat(16),
            title = "Alice",
            subtitle = "",
            lastActivityMs = 0L,
            unread = 150,
        )
        compose.setContent {
            MinTheme {
                DirectRow(item, null, onOpen = {}, onTogglePin = {}, onRename = {}, onBlock = {}, onDelete = {})
            }
        }
        val words = app.resources.getQuantityString(R.plurals.chat_unread_cd, 150, 150)
        compose.onNodeWithContentDescription(words, useUnmergedTree = true).assertExists()
    }

    @Test
    fun the_private_label_toggles_the_checkbox() {
        compose.setContent { MinTheme { CreateChannelDialog(onDismiss = {}, onCreate = { _, _, _ -> }) } }
        val row = compose.onNodeWithTag(ChannelTags.CREATE_PRIVATE)
        row.assertIsOff()
        row.assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Checkbox))
        compose.onNodeWithText(app.getString(R.string.channels_private), useUnmergedTree = true).performClick()
        row.assertIsOn()
    }

    @Test
    fun more_on_the_config_banner_is_a_button() {
        compose.setContent {
            MinTheme { ConfigIgnoredBanner(ConfigFallback("malformed", "line 3", "/x/config.toml")) }
        }
        compose.onNodeWithText(app.getString(R.string.cfg_ignored_detail))
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
    }
}
