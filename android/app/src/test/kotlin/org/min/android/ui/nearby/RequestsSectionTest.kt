// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onLast
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.RequestRow
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinTab
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-581 AC: a request for a conversation shows under "Want to add you"
 * with what it wrote, and each of Accept, Decline and Block acts on that
 * request; the Contacts tab carries the count, read out in words.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class RequestsSectionTest {

    @get:Rule
    val compose = createComposeRule()

    private val res get() = RuntimeEnvironment.getApplication().resources

    private val misha = "b0b0".repeat(12)

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    private fun setSection(acted: MutableList<String>, rows: List<RequestRow> = listOf(RequestRow(misha, "b0b0b0b0", "hello, I have your link"))) {
        compose.setContent {
            MinTheme {
                val host = remember { SnackbarHostState() }
                Box(Modifier.fillMaxSize()) {
                    RequestsSection(
                        rows = rows,
                        onAccept = { acted += "accept:$it" },
                        onDecline = { acted += "decline:$it" },
                        onBlock = { acted += "block:$it" },
                        undoHost = host,
                    )
                    SnackbarHost(host, Modifier.align(Alignment.BottomCenter))
                }
            }
        }
    }

    private fun checkSection() {
        val acted = mutableListOf<String>()
        setSection(acted)
        compose.onNodeWithText(res.getString(R.string.requests_title, 1)).assertIsDisplayed()
        compose.onNodeWithText("hello, I have your link").assertIsDisplayed()
        compose.onNodeWithText(res.getString(R.string.request_accept)).performClick()
        assertEquals(listOf("accept:$misha"), acted)

        // TASK-719 (audit №1): Block asks first, then blocks.
        compose.onNodeWithText(res.getString(R.string.request_block)).performClick()
        compose.waitForIdle()
        // The dialog's button: the row's own "Block" has the same words, and the dialog's window is the later root.
        compose.onAllNodes(hasText(res.getString(R.string.chat_block_contact)) and hasClickAction()).onLast().performClick()
        compose.waitForIdle()
        assertEquals(listOf("accept:$misha", "block:$misha"), acted)

        // Decline goes through when its Undo is left alone.
        compose.mainClock.autoAdvance = false
        compose.onNodeWithText(res.getString(R.string.request_decline)).performClick()
        compose.mainClock.advanceTimeBy(SNACKBAR_GONE_MS)
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        assertEquals(listOf("accept:$misha", "block:$misha", "decline:$misha"), acted)
    }

    /**
     * TASK-719 (design audit №1): "Block" does not block at one touch — it
     * asks, as the chat list does, and the question can be turned down.
     */
    @Test
    fun design_audit_p1_request_block_asks_first() {
        val acted = mutableListOf<String>()
        setSection(acted)
        compose.onNodeWithText(res.getString(R.string.request_block)).performClick()
        compose.waitForIdle()
        assertTrue("nothing blocked at one touch", acted.isEmpty())
        assertTrue("the question is on screen", shown(res.getString(R.string.chat_block_dialog_title, "b0b0b0b0")))
        compose.onNode(hasText(res.getString(android.R.string.cancel)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertTrue("Cancel blocks nothing", acted.isEmpty())
        assertTrue("the request stays", shown("hello, I have your link"))
    }

    /**
     * TASK-719 (design audit №1): "Decline" erases the request and its first
     * message, so it hides the request and offers Undo; Undo brings it back
     * and erases nothing.
     */
    @Test
    fun design_audit_p1_request_decline_offers_undo() {
        val acted = mutableListOf<String>()
        setSection(acted)
        compose.onNodeWithText(res.getString(R.string.request_decline)).performClick()
        compose.waitForIdle()
        assertTrue("nothing erased at one touch", acted.isEmpty())
        assertFalse("the request is hidden at once", shown("hello, I have your link"))
        assertTrue("the offer is on screen", shown(res.getString(R.string.request_declined)))
        compose.onNode(hasText(res.getString(R.string.undo)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertTrue("Undo brings it back", shown("hello, I have your link"))
        assertTrue("and erases nothing", acted.isEmpty())
    }

    @Test
    fun requests_section_offers_accept_decline_block() = checkSection()

    @Test
    @Config(qualifiers = "ru")
    fun requests_section_offers_accept_decline_block_ru() = checkSection()

    @Test
    fun the_contacts_tab_counts_requests() {
        compose.setContent {
            MinTheme { BottomTabBar(current = MinTab.Chats.route, onTab = {}, contactsBadge = 2) }
        }
        val words = res.getQuantityString(R.plurals.tab_requests_cd, 2, 2)
        compose.onNodeWithContentDescription(words, substring = true, useUnmergedTree = true).assertIsDisplayed()
    }

    private companion object {
        /** Longer than `SnackbarDuration.Long` (10 s). */
        const val SNACKBAR_GONE_MS = 11_000L
    }
}
