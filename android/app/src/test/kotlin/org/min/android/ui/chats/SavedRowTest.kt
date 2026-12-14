// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performTouchInput
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.chat.PreviewLabels
import org.min.android.ui.chat.chatPreviewText
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-676: the chat row after the redesign. Decision 3 — Saved's long
 * press offers only Pin: on Saved, Delete contact erased every note and
 * Block hid Saved from the list (the task file has the code path). Decision
 * 5 — the peek promises in words about the peer. П5 — a file, a photo, a
 * voice note go by a glyph, not by the emoji in the preview text.
 */
@RunWith(RobolectricTestRunner::class)
class SavedRowTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun item(title: String) = FeedItem.Direct(
        peerHashHex = "ab".repeat(16),
        title = title,
        subtitle = "a note",
        lastActivityMs = 0L,
        unread = 0,
    )

    private fun peek(title: String, saved: Boolean) {
        compose.setContent {
            MinTheme {
                DirectRow(
                    item = item(title),
                    photo = null,
                    onOpen = {},
                    onTogglePin = {},
                    onRename = {},
                    onBlock = {},
                    onDelete = {},
                    saved = saved,
                    peek = ChatPeekSource(messages = { emptyList() }, unreadHint = !saved),
                )
            }
        }
        compose.onNodeWithText(title).performTouchInput { longClick() }
        compose.waitForIdle()
    }

    private val peerItems = listOf(R.string.chat_rename_contact, R.string.chat_block_contact, R.string.chat_delete_contact)

    @Test
    fun the_saved_peek_offers_only_pin() {
        peek("Saved", saved = true)
        compose.onAllNodesWithText(app.getString(R.string.chat_pin)).assertCountEquals(1)
        for (label in peerItems) compose.onAllNodesWithText(app.getString(label)).assertCountEquals(0)
        compose.onAllNodesWithTag("place:${ChatsPlace.ROW_SAVED_AVATAR.name}", useUnmergedTree = true).assertCountEquals(1)
    }

    /** Control arm: a person's peek keeps all four, so the zero above is Saved's. */
    @Test
    fun a_peer_peek_keeps_all_four_and_names_the_peer() {
        peek("Alice", saved = false)
        compose.onAllNodesWithText(app.getString(R.string.chat_pin)).assertCountEquals(1)
        for (label in peerItems) compose.onAllNodesWithText(app.getString(label)).assertCountEquals(1)
        compose.onAllNodesWithText(app.getString(R.string.chat_peek_hint_peer, "Alice")).assertCountEquals(1)
    }

    @Test
    fun a_message_without_text_goes_by_a_glyph() {
        val labels = PreviewLabels(voice = "Voice message", photo = "Photo", needsNewerApp = "Needs a newer Min")
        val file = chatPreviewText("", image = false, fileName = "scan.pdf", voice = false, labels = labels)
        val photo = chatPreviewText("", image = true, fileName = "img.jpg", voice = false, labels = labels)
        val voice = chatPreviewText("", image = false, fileName = "voice_1.ogg", voice = true, labels = labels)
        assertEquals(PreviewKind.FILE to "scan.pdf", previewGlyph(file))
        assertEquals(PreviewKind.PHOTO to "Photo", previewGlyph(photo))
        assertEquals(PreviewKind.VOICE to "Voice message", previewGlyph(voice))
        assertNull("text stays text", previewGlyph(chatPreviewText("hi", false, null, false, labels)))
    }
}
