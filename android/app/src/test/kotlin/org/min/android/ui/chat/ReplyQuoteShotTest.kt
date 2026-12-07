// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.Density
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FilePreview
import java.io.ByteArrayOutputStream

/**
 * TASK-667: reply quotes of a picture, a video, a file and a text, above the
 * input field and in sent bubbles, for the agent's eyes
 * (`-Proborazzi.test.record=true` writes `build/outputs/roborazzi/quotes/`).
 * Not a golden: nothing is compared.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "ru-w360dp-h740dp")
class ReplyQuoteShotTest(private val variant: Variant) {

    @get:Rule
    val compose = createComposeRule()

    private fun picture(argb: Int): ByteArray {
        val bitmap = Bitmap.createBitmap(160, 120, Bitmap.Config.ARGB_8888)
        bitmap.eraseColor(argb)
        // A diagonal band, so crop and scale show in the thumbnail.
        for (x in 0 until 160) for (y in maxOf(0, x - 60) until minOf(120, x - 20).coerceAtLeast(0)) {
            bitmap.setPixel(x, y, 0xFFFFC857.toInt())
        }
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    @Test
    fun quotes() {
        val photo = ChatMsg("p", mine = false, text = "", timeMs = 0, imageBytes = picture(0xFF3A6EA5.toInt()), imageType = "png", lxmfTimestampF64 = 1.0)
        val captioned = ChatMsg("c", mine = true, text = "Вид из окна в субботу утром", timeMs = 0, imageBytes = picture(0xFF6A994E.toInt()), imageType = "png", lxmfTimestampF64 = 2.0)
        val video = ChatMsg("v", mine = false, text = "", timeMs = 0, fileIdHex = "aa", fileName = "clip.mp4", lxmfTimestampF64 = 3.0)
        val file = ChatMsg("f", mine = false, text = "", timeMs = 0, fileIdHex = "bb", fileName = "отчёт за ноябрь.pdf", lxmfTimestampF64 = 4.0)
        val text = ChatMsg("t", mine = false, text = "Встречаемся у метро в шесть", timeMs = 0, lxmfTimestampF64 = 5.0)
        val targets = listOf(photo, captioned, video, file, text)
        val metas = mapOf(
            "aa" to FileMeta("clip.mp4", "video/mp4", 1uL, null, false, false, FilePreview(5_000u, picture(0xFF9C4A1A.toInt())), null),
            "bb" to FileMeta("отчёт за ноябрь.pdf", "application/pdf", 1uL, null, false, false, null, null),
        )
        val thumbs = QuoteThumbs(find = { id -> targets.firstOrNull { it.id == id } }, attachment = { null }, fileInfo = { metas[it] })
        val replies = targets.mapIndexed { i, t ->
            ChatMsg("r$i", mine = i % 2 == 0, text = "Ответ", timeMs = 0, replyTo = t.asReplyTarget(), status = MsgStatus.DELIVERED)
        }
        val chat = targets + replies
        compose.setContent {
            MinTheme(useDarkTheme = variant.night) {
                val base = LocalDensity.current
                CompositionLocalProvider(LocalDensity provides Density(base.density, variant.fontScale)) {
                    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.background)) {
                        ReplyComposerStrip(photo.pendingReply().quoteView(), thumbs, onCancel = {})
                        ReplyComposerStrip(file.pendingReply().quoteView(), thumbs, onCancel = {})
                        replies.forEach { r -> Bubble(r, quote = quoteView(r, chat), quoteThumbs = thumbs, onReply = {}) }
                    }
                }
            }
        }
        // The picture twice (strip, bubble), the captioned one, the video's frame.
        compose.waitUntil(WAIT_MS) {
            compose.onAllNodesWithTag(QuoteTags.THUMB, useUnmergedTree = true).fetchSemanticsNodes().size == THUMBS
        }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/quotes/reply_quotes_${variant.id}.png")
    }

    enum class Variant(val id: String, val night: Boolean, val fontScale: Float) {
        LIGHT("light", night = false, fontScale = 1f),
        DARK("dark", night = true, fontScale = 1f),
        LIGHT_FONT_1_3("light-font1.3", night = false, fontScale = 1.3f),
    }

    companion object {
        private const val WAIT_MS = 5_000L
        private const val THUMBS = 4

        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun params(): List<Array<Any>> = Variant.entries.map { arrayOf<Any>(it) }
    }
}
