// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.components.FollowNewest
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.AttachmentBlob
import java.io.ByteArrayOutputStream

/**
 * TASK-910: the menu of a message closed by itself. Its state lives in the
 * message's row; a photo above that decoded and grew pushed the row off the
 * screen, the list dropped the row, and the menu went with it.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp")
class MessageMenuOutlivesRowTest {

    @get:Rule
    val compose = createComposeRule()

    private val bytesArrive = CompletableDeferred<Unit>()
    private lateinit var list: LazyListState
    private lateinit var scope: CoroutineScope
    private lateinit var spotlight: MessageSpotlight
    private var replies = 0

    private val photo: ByteArray = ByteArrayOutputStream().also {
        Bitmap.createBitmap(480, 640, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.PNG, 100, it)
    }.toByteArray()

    private val chat = (0 until 12).map {
        ChatMsg("p$it", mine = false, text = "", timeMs = it * 1_000L, imageType = "png", imageSize = photo.size)
    } + ChatMsg(NEWEST, mine = true, text = NEWEST, timeMs = 100_000L, lxmfTimestampF64 = 0.5)

    private var messages by mutableStateOf(chat)

    private fun string(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun shown() = list.layoutInfo.visibleItemsInfo.any { it.key == NEWEST }

    private fun where() = list.layoutInfo.run {
        "first=${list.firstVisibleItemIndex}+${list.firstVisibleItemScrollOffset} viewport=$viewportSize " +
            visibleItemsInfo.map { "${it.key}@${it.offset}h${it.size}" }
    }

    private fun openMenu() {
        compose.setContent {
            MinTheme {
                list = rememberLazyListState()
                scope = rememberCoroutineScope()
                spotlight = rememberMessageSpotlight()
                FollowNewest(list, chat.size, chat.last().id, lastIsMine = true, followKeyboard = false)
                Box(Modifier.height(500.dp)) {
                    LazyColumn(state = list) {
                        itemsIndexed(messages, key = { _, m -> m.id }) { _, m ->
                            Bubble(
                                m,
                                spotlight = spotlight,
                                onReply = { replies++ },
                                loadAttachment = if (m.imageType == null) null else {
                                    { bytesArrive.await(); AttachmentBlob(photo, "png", null, null) }
                                },
                            )
                        }
                    }
                }
            }
        }
        compose.waitForIdle()
        compose.onNodeWithText(NEWEST).performTouchInput { longClick() }
        compose.waitForIdle()
        compose.onNodeWithText(string(R.string.chat_reply)).assertIsDisplayed()
    }

    private fun menuIsOpen() =
        compose.onAllNodes(hasText(string(R.string.chat_reply))).fetchSemanticsNodes().isNotEmpty()

    @Test
    fun the_menu_stays_when_photos_above_grow() {
        openMenu()
        bytesArrive.complete(Unit)
        compose.waitUntil(10_000) {
            compose.onAllNodesWithContentDescription(string(R.string.chat_image_attachment)).fetchSemanticsNodes().isNotEmpty()
        }
        repeat(10) { Thread.sleep(30); compose.waitForIdle() }
        assertTrue("the menu closed by itself", menuIsOpen())
        compose.onNodeWithText(string(R.string.chat_reply)).performClick()
        compose.waitForIdle()
        assertTrue("Reply did nothing", replies == 1)
    }

    @Test
    fun the_menu_stays_when_its_row_leaves_the_screen_and_the_row_goes_after_it() {
        openMenu()
        // As the app scrolls: `requestScrollToItem` only asks for a layout, and
        // with the menu open none came here in 10 s. The scroll starts once the
        // test clock moves, which `waitForIdle` alone does not do.
        compose.runOnIdle { scope.launch { list.scrollToItem(0) } }
        compose.waitUntil(10_000) { !shown() }
        compose.waitForIdle()
        assertFalse("control: the row is back on screen: ${where()}", shown())
        assertTrue("the menu closed by itself", menuIsOpen())
        compose.onNodeWithText(string(R.string.chat_reply)).performClick()
        compose.waitForIdle()
        assertFalse("the menu is still open", menuIsOpen())
        assertTrue("Reply did nothing", replies == 1)
        // Let go of the row: the list drops it again.
        assertTrue(compose.onAllNodes(hasText(NEWEST)).fetchSemanticsNodes().isEmpty())
    }

    @Test
    fun the_chat_is_not_left_dimmed_when_the_message_is_taken_back_under_its_menu() {
        openMenu()
        assertTrue("control: the message is not lifted", spotlight.liftedId == NEWEST)
        messages = chat.dropLast(1)
        compose.waitForIdle()
        assertFalse(menuIsOpen())
        assertTrue("the chat stays dimmed", spotlight.liftedId == null)
    }

    private companion object {
        const val NEWEST = "newest text"
    }
}
