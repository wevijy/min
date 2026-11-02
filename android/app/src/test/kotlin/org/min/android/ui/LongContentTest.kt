// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import kotlin.math.abs
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.chat.Bubble
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chats.DirectRow
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.theme.LongTextProvider
import org.min.android.ui.theme.MinTheme
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-560 AC#2: the chat row and the bubble along the "break it" axes of
 * [LongTextProvider], at font scale 1.3 on a 360 dp screen. The previews show
 * them; this pins what must hold whatever the text: nothing is pushed past
 * the right edge, and the row's unread badge stays on screen.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class LongContentTest {

    @get:Rule
    val compose = createComposeRule()

    private val texts = LongTextProvider().values.toList()

    @Test
    fun longContentPreviewsRender() {
        assertTrue("axis: empty", "" in texts)
        assertTrue("axis: an unbroken string", texts.any { it.length > UNBROKEN && ' ' !in it })
        assertTrue("axis: RTL", texts.any { t -> t.any { Character.getDirectionality(it) == Character.DIRECTIONALITY_RIGHT_TO_LEFT } })
        assertTrue("axis: a ZWJ emoji sequence", texts.any { '\u200D' in it })

        val current = mutableStateOf(texts.first())
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                val base = LocalDensity.current
                CompositionLocalProvider(LocalDensity provides Density(base.density, FONT_SCALE)) {
                    Column(Modifier.width(SCREEN_DP.dp)) {
                        DirectRow(
                            item = FeedItem.Direct(
                                peerHashHex = "a1b2c3d4",
                                title = current.value,
                                subtitle = current.value,
                                lastActivityMs = 0L,
                                unread = UNREAD,
                                pinned = true,
                            ),
                            photo = null,
                            onOpen = {}, onTogglePin = {}, onRename = {}, onBlock = {}, onDelete = {},
                        )
                        Bubble(ChatMsg("1", mine = false, text = current.value, timeMs = 0L))
                        Bubble(ChatMsg("2", mine = true, text = current.value, timeMs = 0L, status = MsgStatus.DELIVERED))
                    }
                }
            }
        }
        val badge = RuntimeEnvironment.getApplication().resources
            .getQuantityString(R.plurals.chat_unread_cd, UNREAD, UNREAD)
        // The badge reads out as words (TASK-190), so it is found by its description.
        fun badgeWidth(text: String): Float {
            current.value = text
            compose.waitForIdle()
            // Unmerged: the clickable row merges the badge's description into itself.
            return compose.onNodeWithContentDescription(badge, useUnmergedTree = true).assertIsDisplayed()
                .fetchSemanticsNode().boundsInRoot.width
        }
        val natural = badgeWidth(SHORT)
        var checked = 0
        for (text in texts) {
            val width = badgeWidth(text)
            // Squeezed, not pushed out: a row that lets the name take the badge's
            // room keeps everything inside the edge, so the edge alone misses it.
            assertTrue(
                "\"${text.take(20)}\": the unread badge shrank to $width px from $natural px",
                abs(width - natural) <= HALF_PX,
            )
            val root = compose.onRoot(useUnmergedTree = true).fetchSemanticsNode()
            val edge = with(compose.density) { SCREEN_DP.dp.toPx() } + HALF_PX
            val over = descendants(root).filter { it.boundsInRoot.right > edge }
            assertTrue("\"${text.take(20)}\": past the right edge: ${over.map { it.config }}", over.isEmpty())
            checked++
        }
        assertTrue("every provider value was rendered", checked == texts.size)
    }

    private fun descendants(node: SemanticsNode): List<SemanticsNode> =
        node.children.flatMap { listOf(it) + descendants(it) }

    private companion object {
        const val FONT_SCALE = 1.3f
        const val SCREEN_DP = 360
        const val UNREAD = 1_234
        const val UNBROKEN = 60
        const val HALF_PX = 0.5f
        const val SHORT = "Ok"
    }
}
