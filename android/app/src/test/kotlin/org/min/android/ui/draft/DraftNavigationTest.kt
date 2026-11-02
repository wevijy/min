// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.draft

import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performTextInput
import androidx.navigation.NavHostController
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.navigation.GatedApp
import org.min.android.navigation.MinNavGraph
import org.min.android.navigation.Routes
import org.min.android.ui.chat.PendingReply
import org.min.android.ui.chat.PendingReplyCodec
import org.min.android.ui.chat.ReplyTarget
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.ChatDraft
import uniffi.min_ffi.DraftChatKind

/** The drafts in memory, with the store's rule: an empty draft is no draft. */
internal class MemoryDraftStore : DraftStore {
    val drafts = mutableMapOf<Pair<DraftChatKind, String>, ChatDraft>()

    override suspend fun load(kind: DraftChatKind, chat: String): ChatDraft? = drafts[kind to chat]

    override suspend fun save(kind: DraftChatKind, chat: String, draft: ChatDraft) {
        if (draft.text.isEmpty() && draft.reply == null) drafts.remove(kind to chat) else drafts[kind to chat] = draft
    }
}

/**
 * TASK-553: what was typed in a chat survives leaving it — for the app lock
 * and for the verify screen. Driven through the real navigation graph and
 * [GatedApp], the piece `MainActivity` puts between the gates and the graph.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class DraftNavigationTest {

    @get:Rule
    val compose = createComposeRule()

    private val peer = "ab".repeat(16)
    private val store = MemoryDraftStore()
    private val locked = mutableStateOf(false)
    private lateinit var nav: NavHostController

    private fun show() {
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                CompositionLocalProvider(LocalDraftStore provides store) {
                    GatedApp(gate = if (locked.value) ({ Text(LOCK) }) else null) { controller ->
                        nav = controller
                        MinNavGraph(isOnboarded = true, navController = controller)
                    }
                }
            }
        }
        compose.waitForIdle()
    }

    private fun go(route: String) {
        compose.runOnUiThread { nav.navigate(route) }
        compose.waitForIdle()
    }

    private fun typeInChat(text: String) {
        go("${Routes.CHAT}/$peer/Boris")
        compose.onNode(hasSetTextAction()).performTextInput(text)
        // Past the typing pause, so the draft is in the store.
        compose.mainClock.advanceTimeBy(SETTLE_MS)
        compose.waitForIdle()
    }

    private fun route() = nav.currentBackStackEntry?.destination?.route.orEmpty()

    @Test
    fun unlockKeepsBackStackAndDraft() {
        show()
        typeInChat(TYPED)
        assertEquals("premise: the draft reached the store", TYPED, store.drafts[DraftChatKind.DIRECT to peer]?.text)

        locked.value = true
        compose.waitForIdle()
        assertTrue("the lock replaces the app", compose.onAllNodesWithText(LOCK).fetchSemanticsNodes().isNotEmpty())
        assertTrue(
            "nothing typed stays drawn under the lock",
            compose.onAllNodesWithText(TYPED).fetchSemanticsNodes().isEmpty(),
        )

        locked.value = false
        compose.waitForIdle()
        assertTrue("back in the chat, not on the tabs: ${route()}", route().startsWith(Routes.CHAT))
        compose.onNode(hasSetTextAction()).assertTextContains(TYPED)
    }

    @Test
    fun chatDraftSurvivesVerifyRoundTrip() {
        show()
        typeInChat(TYPED)
        go("${Routes.VERIFY}/$peer/Boris")
        assertTrue("premise: on the verify screen: ${route()}", route().startsWith(Routes.VERIFY))
        compose.runOnUiThread { nav.popBackStack() }
        compose.waitForIdle()
        assertTrue(route().startsWith(Routes.CHAT))
        compose.onNode(hasSetTextAction()).assertTextContains(TYPED)
    }

    @Test
    fun leaving_the_chat_keeps_the_draft() {
        show()
        typeInChat(TYPED)
        compose.runOnUiThread { nav.popBackStack() }
        compose.waitForIdle()
        assertEquals("leaving keeps it", TYPED, store.drafts[DraftChatKind.DIRECT to peer]?.text)
    }

    @Test
    fun the_reply_codec_round_trips() {
        val reply = PendingReply("see you at six", ReplyTarget(1_700_000_000.5, mine = true))
        assertEquals(reply, PendingReplyCodec.decode(PendingReplyCodec.encode(reply)))
        val noTarget = PendingReply("old quote", null)
        assertEquals(noTarget, PendingReplyCodec.decode(PendingReplyCodec.encode(noTarget)))
        assertEquals("a broken stored reply is dropped", null, PendingReplyCodec.decode("{not json"))
    }

    private companion object {
        const val LOCK = "LOCKED"
        const val TYPED = "half a thought"
        const val SETTLE_MS = 1_000L
    }
}
