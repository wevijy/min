// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.components.FeedPlace
import org.min.android.ui.components.FeedPositions
import org.min.android.ui.components.FollowNewest
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.AttachmentBlob
import java.io.ByteArrayOutputStream

/**
 * TASK-672: a chat with photos opened among the old photos, not at the newest
 * message. The list jumped to its newest entry once, while the photos still
 * had no height (their bytes load and decode after the first frame); then
 * they grew and pushed the newest rows down off the screen, and nothing
 * scrolled again. The feed below is ChatScreen's: the same [Bubble], the same
 * [FollowNewest], history rows whose bytes come from a lazy loader.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp")
class ChatOpensAtNewestTest {

    @get:Rule
    val compose = createComposeRule()

    private fun png(width: Int, height: Int): ByteArray {
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bitmap.eraseColor(0xFF336699.toInt())
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    /** The chat's photos: 4:3, as most are; a test may make them portrait. */
    private var photo: ByteArray = png(640, 480)

    /**
     * Twelve photos from history (no bytes yet), then three texts, newest
     * last. The history gives a picture's size with its type; TASK-855: a
     * type without a size is a picture freed on this device.
     */
    private val chat: List<ChatMsg> =
        (0 until PHOTOS).map {
            ChatMsg("p$it", mine = it % 2 == 0, text = "", timeMs = it * 1_000L, imageType = "png", imageSize = photo.size)
        } +
            (0 until TEXTS).map { ChatMsg("t$it", mine = false, text = "newest text $it", timeMs = 100_000L + it, lxmfTimestampF64 = it + 0.5) }

    /** The photos' bytes arrive only when the test lets them: after the first frame. */
    private val bytesArrive = CompletableDeferred<Unit>()

    @Composable
    private fun Feed(messages: List<ChatMsg>, list: LazyListState, place: FeedPlace? = null) {
        val latest by rememberUpdatedState(messages)
        FollowNewest(
            listState = list,
            count = messages.size,
            lastKey = messages.lastOrNull()?.id,
            lastIsMine = messages.lastOrNull()?.mine == true,
            followKeyboard = false,
            place = place?.let { it.copy(indexOf = { key -> latest.indexOfFirst { m -> m.id == key } }) },
        )
        Box(Modifier.height(FEED_HEIGHT.dp)) {
            LazyColumn(state = list) {
                itemsIndexed(messages, key = { _, m -> m.id }) { _, m ->
                    Bubble(
                        m,
                        loadAttachment = if (m.imageType != null) {
                            {
                                bytesArrive.await()
                                AttachmentBlob(photo, "png", null, null)
                            }
                        } else null,
                    )
                }
            }
        }
    }

    private fun photosShown() = compose
        .onAllNodesWithContentDescription(RuntimeEnvironment.getApplication().getString(R.string.chat_image_attachment))
        .fetchSemanticsNodes().size

    /** Lets the bytes in and waits until the photos on screen have decoded and settled. */
    private fun letPhotosIn() {
        compose.waitForIdle()
        bytesArrive.complete(Unit)
        compose.waitUntil(WAIT_MS) { photosShown() > 0 }
        repeat(SETTLE_ROUNDS) {
            Thread.sleep(SETTLE_SLEEP_MS)
            compose.waitForIdle()
        }
    }

    @Test
    fun a_chat_with_photos_opens_at_the_newest() {
        lateinit var list: LazyListState
        compose.setContent {
            MinTheme {
                list = rememberLazyListState()
                Feed(chat, list)
            }
        }
        letPhotosIn()
        compose.onNodeWithText("newest text ${TEXTS - 1}").assertIsDisplayed()
        assertFalse("nothing newer below the screen", list.canScrollForward)
    }

    /**
     * Portrait photos: their place while the bytes load is a 4:3 guess, so
     * they still grow when they come — the newest must stay in view anyway.
     */
    @Test
    fun portrait_photos_that_grow_keep_the_newest_in_view() {
        photo = png(300, 900)
        lateinit var list: LazyListState
        compose.setContent {
            MinTheme {
                list = rememberLazyListState()
                Feed(chat, list)
            }
        }
        letPhotosIn()
        compose.onNodeWithText("newest text ${TEXTS - 1}").assertIsDisplayed()
        assertFalse("nothing newer below the screen", list.canScrollForward)
    }

    /**
     * AC#2: a picture whose bytes are here holds its height from the header
     * on the frame before its decode — the row does not jump when it draws.
     */
    @Test
    fun a_photo_holds_its_height_before_it_decodes() {
        photo = png(300, 900)
        val msg = ChatMsg("live", mine = false, text = "", timeMs = 1L, imageBytes = photo, imageType = "png")
        compose.mainClock.autoAdvance = false
        compose.setContent {
            MinTheme {
                Box(Modifier.testTag(ROW)) { Bubble(msg) }
            }
        }
        val before = compose.onNodeWithTag(ROW).fetchSemanticsNode().size
        assertEquals("execution proof: not decoded yet", 0, photosShown())
        compose.mainClock.autoAdvance = true
        compose.waitUntil(WAIT_MS) { photosShown() > 0 }
        val after = compose.onNodeWithTag(ROW).fetchSemanticsNode().size
        assertEquals("the row before the decode is the row after it", after, before)
    }

    /**
     * The control arm: the same chat whose photos never arrive opens at the
     * newest — what moves the reader is the photos growing after the jump.
     */
    @Test
    fun photos_that_never_arrive_leave_the_newest_in_view() {
        lateinit var list: LazyListState
        compose.setContent {
            MinTheme {
                list = rememberLazyListState()
                Feed(chat, list)
            }
        }
        repeat(SETTLE_ROUNDS) {
            Thread.sleep(SETTLE_SLEEP_MS)
            compose.waitForIdle()
        }
        assertEquals("execution proof: no photo drew", 0, photosShown())
        compose.onNodeWithText("newest text ${TEXTS - 1}").assertIsDisplayed()
    }

    @Test
    fun the_chat_reopens_where_the_reader_left() {
        val positions = FeedPositions()
        val place = FeedPlace(positions, chat = "peer", indexOf = { -1 })
        var open by mutableStateOf(true)
        var messages by mutableStateOf(chat)
        lateinit var list: LazyListState
        compose.setContent {
            MinTheme {
                if (open) {
                    list = rememberLazyListState()
                    Feed(messages, list, place)
                }
            }
        }
        letPhotosIn()
        // The reader goes up to the fourth photo and leaves the chat.
        compose.runOnIdle { kotlinx.coroutines.runBlocking { list.scrollToItem(3, 40) } }
        compose.waitForIdle()
        open = false
        compose.waitForIdle()
        open = true
        repeat(SETTLE_ROUNDS) {
            Thread.sleep(SETTLE_SLEEP_MS)
            compose.waitForIdle()
        }
        assertEquals("back at the photo the reader left", 3, list.firstVisibleItemIndex)
        assertEquals(40, list.firstVisibleItemScrollOffset)

        // Now they go down to the newest and leave; a message arrives meanwhile.
        compose.runOnIdle { kotlinx.coroutines.runBlocking { list.scrollToItem(messages.size - 1) } }
        compose.waitForIdle()
        open = false
        compose.waitForIdle()
        messages = messages + ChatMsg("t-new", mine = false, text = "arrived while away", timeMs = 200_000L)
        open = true
        repeat(SETTLE_ROUNDS) {
            Thread.sleep(SETTLE_SLEEP_MS)
            compose.waitForIdle()
        }
        compose.onNodeWithText("arrived while away").assertIsDisplayed()
        assertFalse("at the newest again", list.canScrollForward)
    }

    private companion object {
        const val ROW = "row"
        const val PHOTOS = 12
        const val TEXTS = 3
        const val FEED_HEIGHT = 600
        const val WAIT_MS = 5_000L
        const val SETTLE_ROUNDS = 10
        const val SETTLE_SLEEP_MS = 50L
    }
}
