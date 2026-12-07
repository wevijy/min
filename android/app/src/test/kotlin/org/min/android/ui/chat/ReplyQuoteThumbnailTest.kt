// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FilePreview
import java.io.ByteArrayOutputStream

/**
 * TASK-667: a reply to a picture quoted nothing — the quote took the target's
 * text, and a picture sent without a caption has none. The quote now says
 * what the message carries: a thumbnail and "Photo", a video's frame and
 * "Video", a file's icon and name — above the input field while the reply is
 * composed and in the bubble once it is sent.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ReplyQuoteThumbnailTest {

    @get:Rule
    val compose = createComposeRule()

    private fun png(): ByteArray {
        val bitmap = Bitmap.createBitmap(64, 48, Bitmap.Config.ARGB_8888)
        bitmap.eraseColor(0xFF336699.toInt())
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    private fun string(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun replyTo(target: ChatMsg) = ChatMsg(
        id = "r-${target.id}",
        mine = true,
        text = "nice",
        timeMs = 2_000,
        replyTo = target.asReplyTarget(),
        lxmfTimestampF64 = 12.0,
    )

    private fun thumbs(chat: List<ChatMsg>, meta: FileMeta? = null) =
        QuoteThumbs(find = { id -> chat.firstOrNull { it.id == id } }, attachment = { null }, fileInfo = { meta })

    /** The quote above the field and the one in the sent bubble, side by side. */
    private fun showBoth(target: ChatMsg, thumbs: QuoteThumbs) {
        val reply = replyTo(target)
        val chat = listOf(target, reply)
        compose.setContent {
            MinTheme {
                Column {
                    ReplyComposerStrip(target.pendingReply().quoteView(), thumbs, onCancel = {})
                    Bubble(reply, quote = quoteView(reply, chat), quoteThumbs = thumbs, onReply = {})
                }
            }
        }
    }

    @Test
    fun a_reply_to_a_picture_quotes_its_thumbnail() {
        val picture = ChatMsg(
            id = "p", mine = false, text = "", timeMs = 1_000,
            imageBytes = png(), imageType = "png", lxmfTimestampF64 = 10.0,
        )
        showBoth(picture, thumbs(listOf(picture)))
        compose.waitUntil(WAIT_MS) {
            compose.onAllNodesWithTag(QuoteTags.THUMB, useUnmergedTree = true).fetchSemanticsNodes().size == 2
        }
        compose.onAllNodesWithText(string(R.string.chat_quote_photo), useUnmergedTree = true).assertCountEquals(2)
    }

    @Test
    fun a_reply_to_a_captioned_picture_quotes_the_caption_beside_the_thumbnail() {
        val picture = ChatMsg(
            id = "p", mine = false, text = "the harbour", timeMs = 1_000,
            imageBytes = png(), imageType = "png", lxmfTimestampF64 = 10.0,
        )
        showBoth(picture, thumbs(listOf(picture)))
        compose.waitUntil(WAIT_MS) {
            compose.onAllNodesWithTag(QuoteTags.THUMB, useUnmergedTree = true).fetchSemanticsNodes().size == 2
        }
        compose.onAllNodesWithText("the harbour", useUnmergedTree = true).assertCountEquals(2)
    }

    @Test
    fun a_reply_to_a_video_quotes_its_frame() {
        val video = ChatMsg(
            id = "v", mine = false, text = "", timeMs = 1_000,
            fileIdHex = "ab12", fileName = "clip.mp4", lxmfTimestampF64 = 10.0,
        )
        val meta = FileMeta("clip.mp4", "video/mp4", 1_000uL, null, false, false, FilePreview(5_000u, png()), null)
        showBoth(video, thumbs(listOf(video), meta))
        compose.waitUntil(WAIT_MS) {
            compose.onAllNodesWithTag(QuoteTags.THUMB, useUnmergedTree = true).fetchSemanticsNodes().size == 2
        }
        compose.onAllNodesWithText(string(R.string.chat_quote_video), useUnmergedTree = true).assertCountEquals(2)
    }

    @Test
    fun a_reply_to_a_file_quotes_its_icon_and_name() {
        val file = ChatMsg(
            id = "f", mine = false, text = "", timeMs = 1_000,
            fileIdHex = "cd34", fileName = "report.pdf", lxmfTimestampF64 = 10.0,
        )
        val meta = FileMeta("report.pdf", "application/pdf", 1_000uL, null, false, false, null, null)
        showBoth(file, thumbs(listOf(file), meta))
        compose.waitForIdle()
        compose.onAllNodesWithText("report.pdf", useUnmergedTree = true).assertCountEquals(2)
        compose.onAllNodesWithTag(QuoteTags.ICON, useUnmergedTree = true).assertCountEquals(2)
        compose.onAllNodesWithTag(QuoteTags.THUMB, useUnmergedTree = true).assertCountEquals(0)
    }

    @Test
    fun a_reply_to_text_quotes_no_picture() {
        val text = ChatMsg(id = "t", mine = false, text = "hello", timeMs = 1_000, lxmfTimestampF64 = 10.0)
        showBoth(text, thumbs(listOf(text)))
        compose.waitForIdle()
        compose.onAllNodesWithText("hello", useUnmergedTree = true).assertCountEquals(2)
        compose.onAllNodesWithTag(QuoteTags.THUMB, useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithTag(QuoteTags.ICON, useUnmergedTree = true).assertCountEquals(0)
    }

    /** The draft keeps what the reply quotes, so a restored reply still says "Photo". */
    @Test
    fun a_saved_reply_keeps_what_it_quotes() {
        val picture = ChatMsg(id = "p", mine = false, text = "", timeMs = 1_000, imageType = "png", lxmfTimestampF64 = 10.0)
        val pending = picture.pendingReply()
        assertEquals(pending, PendingReplyCodec.decode(PendingReplyCodec.encode(pending)))
        val file = ChatMsg(id = "f", mine = true, text = "", timeMs = 1_000, fileIdHex = "cd", fileName = "a.pdf")
        assertEquals(file.pendingReply(), PendingReplyCodec.decode(PendingReplyCodec.encode(file.pendingReply())))
    }

    private companion object {
        const val WAIT_MS = 5_000L
    }
}
