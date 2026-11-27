// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.ui.draft.DirectDrafts

/**
 * TASK-572, the round of 2026-11-03: a chat with an unsent draft showed its
 * last message in the list; Telegram shows "Draft: …".
 */
class ChatRowDraftTest {

    private val accent = Color.Red

    private fun row(draft: String?) = FeedItem.Direct(
        peerHashHex = "ab".repeat(16),
        title = "bob",
        subtitle = "see you",
        lastActivityMs = 1L,
        unread = 0,
        draft = draft,
    )

    @Test
    fun a_chat_with_a_draft_shows_it_after_the_prefix() {
        val line = directRowPreview(row("half a\nthought"), "Draft:", accent)
        assertEquals("Draft: half a thought", line.text)
        assertEquals("the prefix alone takes the accent", 1, line.spanStyles.size)
        assertEquals(accent, line.spanStyles.single().item.color)
        assertEquals(0 until "Draft:".length, line.spanStyles.single().let { it.start until it.end })

        assertEquals("see you", directRowPreview(row(null), "Draft:", accent).text)
        assertEquals("see you", directRowPreview(row("  "), "Draft:", accent).text)
    }

    @Test
    fun a_saved_draft_reaches_the_list_and_an_emptied_one_leaves_it() {
        val chat = "CD".repeat(16)
        DirectDrafts.put("alice", chat, "later")
        assertEquals("later", DirectDrafts.texts.value[chat.lowercase()])
        DirectDrafts.put("alice", chat, "")
        assertEquals(null, DirectDrafts.texts.value[chat.lowercase()])
    }

    /** Security review: a draft's text goes with its identity and with a clear. */
    @Test
    fun drafts_go_with_their_identity() {
        val chat = "EF".repeat(16)
        DirectDrafts.put("alice", chat, "alice's")
        DirectDrafts.put("bob", "01".repeat(16), "bob's")
        assertEquals("another identity starts afresh", null, DirectDrafts.texts.value[chat.lowercase()])
        DirectDrafts.clear()
        assertEquals(emptyMap<String, String>(), DirectDrafts.texts.value)
    }
}
