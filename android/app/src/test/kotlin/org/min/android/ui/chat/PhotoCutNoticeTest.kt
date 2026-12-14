// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.ImageAttachment
import org.min.android.media.PhotoLocation
import org.min.android.media.TestExif
import org.min.android.ui.components.MinNotices
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-715 (decision 2026-12-14): "say it before, or not at all". When
 * part of the original cannot be cleaned and is cut off, the preview's
 * banner says so once the switch is on, before Send; after the send nothing
 * is said — no snackbar, and the strings the old after-send notices used are
 * gone ("File" has no screen before it leaves; its setting's text says it).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PhotoCutNoticeTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun note() = compose.onNodeWithTag("chat:${ChatElement.PHOTO_ORIGINAL_NOTE.name}", useUnmergedTree = true)

    private fun awaitNote(id: Int) {
        compose.waitUntil(10_000) {
            compose.onAllNodes(hasTestTag("chat:${ChatElement.PHOTO_ORIGINAL_NOTE.name}") and hasText(str(id)), useUnmergedTree = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
        note().assertTextEquals(str(id))
    }

    @Test
    fun a_cut_is_said_before_sending_only() {
        // A located photo with a part after it the clean refuses: it is cut, and only that.
        val photo = TestExif.photo(Bitmap.createBitmap(1600, 1200, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(40, 120, 200)) })
        val odd = photo + TestExif.app1()
        val encoded = ImageAttachment.recompress(odd)
        assertNotNull(encoded)
        assertTrue("premise: shrunk, so the original is a choice", encoded!!.recompressed)
        while (MinNotices.takeForTest() != null) Unit

        val state = PendingPhoto().apply {
            show(PendingPhoto.Picked(odd, encoded, Uri.parse("content://media/picker/0/1")))
            originalChosen = true
        }
        val sent = mutableListOf<Pair<ByteArray, PhotoChoice>>()
        compose.setContent {
            MinTheme {
                PhotoSendPreview(
                    state = state, caption = "", onCaption = {}, originalRefused = false, limitText = "",
                    onSend = { _, bytes, choice -> sent += bytes to choice }, onDismiss = {},
                )
            }
        }

        // Not cleaned: the line says what these bytes carry — here, the place.
        awaitNote(R.string.photo_original_as_is)
        // Asked: before Send, the banner says a part will be cut.
        compose.onNodeWithTag("chat:${ChatElement.PHOTO_CLEAN_LOCATION.name}").performClick()
        awaitNote(R.string.photo_original_cut)
        assertEquals("nothing sent yet", 0, sent.size)

        compose.onNodeWithTag("chat:${ChatElement.PHOTO_SEND.name}").performClick()
        compose.waitForIdle()
        assertEquals("sent once, the original cleaned", listOf(PhotoChoice.ORIGINAL_CLEANED), sent.map { it.second })
        val send = runBlocking { pictureSend("jpg", sent[0].first, false, PhotoChoice.ORIGINAL_CLEANED) { false } }
        assertTrue("it went: $send", send is PictureSend.Inline)

        // After the send: nothing said, and the after-send notices no longer exist.
        assertNull("a notice after the send", MinNotices.takeForTest())
        val strings = R.string::class.java.fields.map { it.name }.toSet()
        for (gone in listOf("photo_clean_cut", "file_location_cut")) {
            assertTrue("the after-send notice $gone is gone", gone !in strings)
        }
    }

    /** The line under the original, by what is known about it. */
    @Test
    fun the_original_line_says_what_these_bytes_carry() {
        val bytes = ByteArray(1)
        assertNull("still measuring: no line", originalNote(clean = false, located = null, cleaned = null))
        assertEquals(R.string.photo_original_as_is, originalNote(false, located = true, cleaned = null))
        assertEquals(R.string.photo_original_camera_data, originalNote(false, located = false, cleaned = null))
        assertEquals(R.string.photo_original_cleaning, originalNote(true, located = true, cleaned = null))
        assertEquals(R.string.photo_original_cleaned, originalNote(true, true, PhotoLocation.Scrubbed.Whole(bytes)))
        assertEquals(R.string.photo_original_cut, originalNote(true, true, PhotoLocation.Scrubbed.Cut(bytes)))
        assertEquals(
            R.string.photo_original_unclean,
            originalNote(true, true, PhotoLocation.Scrubbed.Refused(PhotoLocation.Reason.UNREADABLE)),
        )
    }
}
