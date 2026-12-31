// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.FileLive
import org.min.android.service.FilePhase
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FilePreview
import uniffi.min_ffi.FilePull
import uniffi.min_ffi.FilePullState

/**
 * TASK-710: an original over 512 KiB goes as a file by reference (TASK-708),
 * and the peer saw a file tile with a small frame and ▶ on it, as if it were
 * a video; the downloaded photo opened in another app. A picture file, once
 * here, is now drawn as a picture in the bubble and a tap opens the in-app
 * viewer; before the download it shows its frame, its size and "Download",
 * with no ▶.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // real JPEG and WebP decodes
class ImageFileAsPictureTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int, vararg args: Any) = RuntimeEnvironment.getApplication().getString(id, *args)

    private val id = "cd".repeat(32)
    private val pictureTag = "chat:${ChatElement.FILE_PICTURE.name}"
    private val size = 3_400_000uL

    private companion object {
        const val DECODE_WAIT_MS = 5_000L
    }

    private fun meta(name: String, mime: String, preview: FilePreview?) = FileMeta(
        name = name,
        mime = mime,
        size = size,
        pull = FilePull(FilePullState.ASK_TO_DOWNLOAD, 0uL),
        dropped = false,
        peerHasIt = false,
        preview = preview,
        upload = null,
    )

    private fun encoded(format: Bitmap.CompressFormat, w: Int, h: Int): ByteArray {
        val out = ByteArrayOutputStream()
        Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).compress(format, 80, out)
        return out.toByteArray()
    }

    private class Calls {
        val read = mutableListOf<String>()
        val opened = mutableListOf<String>()
        val external = mutableListOf<String>()
    }

    private fun actions(meta: FileMeta, bytes: ByteArray?, calls: Calls) = FileRefActions(
        info = { meta },
        localFrame = { _, _ -> null },
        download = { _, _ -> },
        pause = {},
        open = { calls.external += it },
        play = { calls.external += it },
        share = {},
        save = {},
        upload = {},
        cancelUpload = {},
        uploadByHand = { true },
        picture = { calls.read += it; bytes },
        openPicture = { calls.opened += it },
    )

    private fun show(meta: FileMeta, bytes: ByteArray?, calls: Calls, live: () -> FileLive) {
        compose.setContent {
            MinTheme {
                FileRefChip(
                    fileIdHex = id,
                    fallbackName = null,
                    mine = false,
                    live = live(),
                    peerReceived = null,
                    peerHasIt = false,
                    liveUpload = null,
                    epoch = 0,
                    actions = actions(meta, bytes, calls),
                )
            }
        }
    }

    @Test
    fun a_downloaded_image_file_renders_as_a_picture() {
        val calls = Calls()
        val frame = FilePreview(0u, encoded(Bitmap.CompressFormat.WEBP_LOSSY, 32, 24))
        val meta = meta("IMG_0001.jpg", "image/jpeg", frame)
        var live by mutableStateOf(FileLive(FilePhase.ASK))
        show(meta, encoded(Bitmap.CompressFormat.JPEG, 640, 480), calls) { live }
        assertTrue("read before the download: ${calls.read}", calls.read.isEmpty())

        live = FileLive(FilePhase.DONE)
        // The decode runs off the composition thread, which waitForIdle does not wait for.
        val drawn = runCatching {
            compose.waitUntil(DECODE_WAIT_MS) {
                compose.onAllNodesWithTag(pictureTag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
            }
        }.isSuccess
        compose.waitForIdle()
        assertTrue("the downloaded picture file is still drawn as a file tile", drawn)

        assertEquals("the picture read once, by its id", listOf(id), calls.read)
        compose.onNodeWithTag(pictureTag, useUnmergedTree = true).assertIsDisplayed()
        compose.onAllNodesWithTag(VIDEO_TILE_TAG, useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithText("IMG_0001.jpg", useUnmergedTree = true).assertCountEquals(0)

        compose.onNodeWithTag(pictureTag, useUnmergedTree = true).performClick()
        assertEquals("a tap opens the in-app viewer", listOf(id), calls.opened)
        assertTrue("nothing handed to another app: ${calls.external}", calls.external.isEmpty())
    }

    @Test
    fun an_image_file_before_download_shows_its_frame_and_size() {
        val calls = Calls()
        val frame = FilePreview(0u, encoded(Bitmap.CompressFormat.WEBP_LOSSY, 32, 24))
        show(meta("IMG_0001.jpg", "image/jpeg", frame), null, calls) { FileLive(FilePhase.ASK) }

        compose.onNodeWithTag(VIDEO_FRAME_TAG, useUnmergedTree = true).assertIsDisplayed()
        val sizeText = humanSize(RuntimeEnvironment.getApplication(), size.toLong())
        compose.onNodeWithText(str(R.string.file_download, sizeText)).assertIsDisplayed()
        compose.onAllNodesWithTag(VIDEO_PLAY_TAG, useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithTag(pictureTag, useUnmergedTree = true).assertCountEquals(0)
    }

    /** A long press on the picture is the bubble's menu, as on an inline picture. */
    @Test
    fun a_long_press_on_the_picture_opens_the_message_menu() {
        val calls = Calls()
        val actions = actions(meta("IMG_0001.jpg", "image/jpeg", null), encoded(Bitmap.CompressFormat.JPEG, 640, 480), calls)
        compose.setContent {
            MinTheme {
                Bubble(
                    ChatMsg("1", mine = false, text = "", timeMs = 0L, fileIdHex = id),
                    onReply = {},
                    fileRef = { m ->
                        FileRefChip(id, null, false, FileLive(FilePhase.DONE), null, false, null, 0, actions, m)
                    },
                )
            }
        }
        compose.waitUntil(DECODE_WAIT_MS) {
            compose.onAllNodesWithTag(pictureTag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithTag(pictureTag, useUnmergedTree = true).performTouchInput { longClick() }
        compose.waitForIdle()
        val menu = compose.onAllNodesWithTag("chat:${ChatElement.REPLY.name}", useUnmergedTree = true)
            .fetchSemanticsNodes().size
        assertEquals("the message menu after a long press on the picture", 1, menu)
        assertTrue("a long press does not open the viewer: ${calls.opened}", calls.opened.isEmpty())
    }

    /**
     * TASK-913: a file's name and a video's tile take a tap of their own, and
     * a long press on them opened the file's menu or nothing. It is the
     * bubble's menu everywhere in the bubble.
     */
    private fun longPressOpensTheMessageMenu(name: String, mime: String, press: () -> SemanticsNodeInteraction) {
        val calls = Calls()
        val actions = actions(meta(name, mime, null), null, calls)
        compose.setContent {
            MinTheme {
                Bubble(
                    ChatMsg("1", mine = false, text = "", timeMs = 0L, fileIdHex = id),
                    onReply = {},
                    fileRef = { m ->
                        FileRefChip(id, null, false, FileLive(FilePhase.DONE), null, false, null, 0, actions, m)
                    },
                )
            }
        }
        press().performTouchInput { longClick() }
        compose.waitForIdle()
        compose.onAllNodesWithText(str(R.string.file_share), useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithTag("chat:${ChatElement.REPLY.name}", useUnmergedTree = true).assertCountEquals(1)
        assertTrue("a long press opens nothing: ${calls.external}", calls.external.isEmpty())
    }

    @Test
    fun a_long_press_on_a_file_name_opens_the_message_menu() =
        longPressOpensTheMessageMenu("report.pdf", "application/pdf") {
            compose.onNodeWithText("report.pdf", useUnmergedTree = true)
        }

    @Test
    fun a_long_press_on_a_video_tile_opens_the_message_menu() =
        longPressOpensTheMessageMenu("clip.mp4", "video/mp4") {
            compose.onNodeWithTag(VIDEO_TILE_TAG, useUnmergedTree = true)
        }

    /** CONTROL: a tap on the name is still the file's own menu. */
    @Test
    fun a_tap_on_a_file_name_opens_the_file_menu() {
        val calls = Calls()
        show(meta("report.pdf", "application/pdf", null), null, calls) { FileLive(FilePhase.DONE) }
        compose.onNodeWithText("report.pdf", useUnmergedTree = true).performClick()
        compose.onAllNodesWithText(str(R.string.file_share), useUnmergedTree = true).assertCountEquals(1)
    }

    /** CONTROL: a file of another type stays a file once here, and a video keeps its ▶. */
    @Test
    fun other_files_keep_their_tile() {
        val calls = Calls()
        show(meta("report.pdf", "application/pdf", null), null, calls) { FileLive(FilePhase.DONE) }
        compose.onNodeWithText("report.pdf").assertIsDisplayed()
        compose.onAllNodesWithTag(pictureTag, useUnmergedTree = true).assertCountEquals(0)
        assertTrue("a pdf is not read as a picture: ${calls.read}", calls.read.isEmpty())
    }

    @Test
    fun a_video_keeps_its_play_mark() {
        val calls = Calls()
        show(meta("clip.mp4", "video/mp4", null), null, calls) { FileLive(FilePhase.ASK) }
        compose.onAllNodesWithTag(VIDEO_PLAY_TAG, useUnmergedTree = true).assertCountEquals(1)
    }
}
