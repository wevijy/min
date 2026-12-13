// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.ClipboardManager
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.lazy.LazyListState
import org.junit.Assert.assertEquals
import android.os.Looper
import java.time.Duration
import org.robolectric.Shadows.shadowOf
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.security.SensitiveClipboard
import org.min.android.ui.components.FollowNewest
import org.min.android.ui.components.NewMessagesPill
import org.min.android.ui.components.rememberUndoableDelete
import org.min.android.ui.nearby.Presence
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-564: the chat surface — a note deleted with Undo, Copy in the message
 * sheet, a "N new" pill instead of a jump while reading history, and the
 * header leading to the contact.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class ChatSurfaceTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun s(id: Int) = app.getString(id)

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    @Test
    fun savedNoteDeleteOffersUndo() {
        val committed = mutableListOf<String>()
        lateinit var delete: (String) -> Unit
        compose.setContent {
            MinTheme {
                val host = remember { SnackbarHostState() }
                val undo = rememberUndoableDelete(host, s(R.string.note_deleted), s(R.string.undo)) { committed += it }
                delete = undo::delete
                Box(Modifier.fillMaxSize()) {
                    LazyColumn {
                        items(listOf("n1", "n2").filterNot { it in undo.hidden }) { Text("note $it") }
                    }
                    SnackbarHost(host, Modifier.align(Alignment.BottomCenter))
                }
            }
        }
        compose.runOnUiThread { delete("n1") }
        compose.waitForIdle()
        assertFalse("hidden at once", shown("note n1"))
        assertTrue("the offer is on screen", shown(s(R.string.note_deleted)))
        compose.onNode(hasText(s(R.string.undo)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertTrue("Undo brings it back", shown("note n1"))
        assertTrue("and deletes nothing", committed.isEmpty())

        // Control: left alone, the offer times out and the delete goes through.
        compose.mainClock.autoAdvance = false
        compose.runOnUiThread { delete("n2") }
        compose.mainClock.advanceTimeBy(SNACKBAR_GONE_MS)
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        assertEquals(listOf("n2"), committed)
        assertFalse(shown("note n2"))
    }

    @Test
    fun messageSheetCopiesText() {
        var copies = 0
        val msg = ChatMsg("1", mine = false, text = "meet at the north gate", timeMs = 0L)
        compose.setContent {
            MinTheme {
                MessageActionSheet(
                    msg = msg, canRetry = false, onDismiss = {}, onRetry = null, onReply = null, onReact = null,
                    onEdit = null, onDelete = null, onForward = null,
                    onCopy = {
                        copies++
                        copyMessageText(app, msg.text)
                    },
                )
            }
        }
        compose.waitForIdle()
        compose.onNode(hasText(s(R.string.chat_copy)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals(1, copies)
        val clip = app.getSystemService(ClipboardManager::class.java).primaryClip
        assertEquals("the text is on the clipboard", msg.text, clip?.getItemAt(0)?.text?.toString())
        assertTrue(
            "marked sensitive",
            clip?.description?.extras?.getBoolean(SensitiveClipboard.EXTRA_IS_SENSITIVE) == true,
        )
        // Decision 2026-11-15: a copied message leaves like a secret.
        val cm = app.getSystemService(ClipboardManager::class.java)
        shadowOf(Looper.getMainLooper()).idleFor(SensitiveClipboard.CLEAR_AFTER.minusSeconds(1))
        assertTrue("cleared too early", cm.hasPrimaryClip())
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
        assertFalse("the message is still on the clipboard", cm.hasPrimaryClip())
    }

    /**
     * TASK-719 (design audit №2): an edited message's sheet shows and copies
     * the text the bubble shows, not the original the edit replaced.
     */
    @Test
    fun design_audit_p1_edited_message_sheet_shows_and_copies_the_edit() {
        val msg = ChatMsg("1", mine = true, text = "meet at the south gate", timeMs = 0L, editContent = "meet at the north gate")
        assertEquals("meet at the north gate", msg.shownText())
        compose.setContent {
            MinTheme {
                MessageActionSheet(
                    msg = msg, canRetry = false, onDismiss = {}, onRetry = null, onReply = null, onReact = null,
                    onEdit = null, onDelete = null, onForward = null,
                    onCopy = { copyMessageText(app, msg.shownText()) },
                )
            }
        }
        compose.waitForIdle()
        assertTrue("the sheet shows the edit", shown("meet at the north gate"))
        assertFalse("not the replaced original", shown("meet at the south gate"))
        compose.onNode(hasText(s(R.string.chat_copy)) and hasClickAction()).performClick()
        compose.waitForIdle()
        val clip = app.getSystemService(ClipboardManager::class.java).primaryClip
        assertEquals("Copy takes the edit", "meet at the north gate", clip?.getItemAt(0)?.text?.toString())
    }

    @Test
    fun newMessagesPillWhenScrolledUp() {
        val items = mutableStateListOf<String>().apply { repeat(40) { add("m$it") } }
        lateinit var state: LazyListState
        compose.setContent {
            MinTheme {
                state = rememberLazyListState()
                val missed = FollowNewest(state, items.size, items.lastOrNull(), lastIsMine = false, followKeyboard = false)
                Box(Modifier.fillMaxSize()) {
                    LazyColumn(state = state, modifier = Modifier.fillMaxSize()) {
                        items(items, key = { it }) { Text(it, Modifier.height(48.dp)) }
                    }
                    NewMessagesPill(missed, state, Modifier.align(Alignment.BottomCenter))
                }
            }
        }
        compose.waitForIdle()
        compose.runOnUiThread { kotlinx.coroutines.runBlocking { state.scrollToItem(0) } }
        compose.waitForIdle()
        compose.runOnUiThread { items += "m40" }
        compose.waitForIdle()
        assertEquals("the reader stays where they were", 0, state.firstVisibleItemIndex)
        val pill = app.resources.getQuantityString(R.plurals.chat_new_messages, 1, 1)
        assertTrue("the pill says one new", shown(pill))

        compose.onNodeWithText(pill).performClick()
        compose.waitForIdle()
        assertTrue("at the newest", state.layoutInfo.visibleItemsInfo.last().index == items.size - 1)
        assertFalse("the pill is gone", shown(pill))
    }

    @Test
    fun chatHeaderOpensProfile() {
        var opened = 0
        compose.setContent {
            MinTheme {
                ChatHeader(
                    peerName = "Boris", peerPhoto = null, isSaved = false, peerStatus = null, verified = false,
                    presence = Presence.Away(0L), isPeerTyping = false,
                    pqBinding = null, ttlSel = null, ttlMenuOpen = false, onTtlMenuOpen = {}, onTtlSelect = {},
                    muted = false, onMutedToggle = {},
                    searchOpen = false, onSearchToggle = {}, onBack = {}, onVerify = {},
                    onOpenProfile = { opened++ },
                )
            }
        }
        compose.onNodeWithText("Boris").performClick()
        compose.waitForIdle()
        assertEquals("the name opens the contact", 1, opened)
    }

    private companion object {
        /** Longer than `SnackbarDuration.Long` (10 s). */
        const val SNACKBAR_GONE_MS = 11_000L
    }
}
