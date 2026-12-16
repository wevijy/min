// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.media.TestExif
import org.min.android.service.FileSendSource
import org.min.android.service.OutgoingCopy
import org.min.android.service.fileSendSource
import org.min.android.service.isPhotoFile
import org.min.android.service.sealSource
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-810 (decided 2026-12-16): no Privacy setting; a photo picked as "File"
 * asks, on each send, whether to remove its metadata, the flag off by
 * default. From the tap to the bytes the seal reads: the flag the choice
 * hands the send decides [fileSendSource], and what leaves is judged the way
 * `MessageActions.sendFile` wires it (the cleaned copy when there is one,
 * else the picked file).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class FileSendFlagTest {

    @get:Rule
    val compose = createComposeRule()

    @get:Rule
    val tmp = TemporaryFolder()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    private val photo by lazy {
        TestExif.photo(Bitmap.createBitmap(320, 240, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(40, 120, 200)) })
    }

    /** What the choice hands the send: the picked file and the flag, after [toggle] taps on the switch. */
    private fun choose(toggle: Int): Pair<Uri, Boolean> {
        val state = PendingFile()
        val uri = Uri.parse("content://test/IMG_0001.jpg")
        state.show(PendingFile.Picked(uri, "IMG_0001.jpg"))
        var sent: Pair<Uri, Boolean>? = null
        compose.setContent { MinTheme { FileSendChoice(state) { u, strip -> sent = u to strip } } }
        repeat(toggle) { compose.onNodeWithText(app.getString(R.string.photo_original_clean_location)).performClick() }
        compose.onNodeWithText(app.getString(R.string.chat_send_cd)).performClick()
        compose.waitForIdle()
        assertEquals("the choice is closed after Send", null, state.picked)
        return sent ?: error("Send handed nothing to the send")
    }

    /** What the seal reads for [picked] sent with [strip]. */
    private fun sealed(picked: ByteArray, strip: Boolean): Pair<FileSendSource, ByteArray> {
        val file = java.io.File(tmp.newFolder(), "IMG_0001.jpg").apply { writeBytes(picked) }
        val source = runBlocking { fileSendSource(strip) { file.inputStream() } }
        val copy = (source as? FileSendSource.Cleaned)?.let { OutgoingCopy(tmp.newFolder(), it.bytes) }
        val pfd = sealSource(copy) { ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY) }
        val bytes = ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes() }
        copy?.deleteWhenDone(null)
        return source to bytes
    }

    @Test
    fun file_attachment_goes_byte_for_byte() {
        // The retired setting left on by an earlier version changes nothing.
        app.prefs.edit().putBoolean(MinApp.KEY_STRIP_PHOTO_METADATA, true).commit()
        TestExif.assertHasLocation(photo)
        val (_, strip) = choose(toggle = 0)
        assertEquals("the flag is off unless asked", false, strip)
        val (source, out) = sealed(photo, strip)
        assertEquals(FileSendSource.AsPicked, source)
        assertArrayEquals("byte for byte", photo, out)
    }

    @Test
    fun file_with_strip_flag_has_no_metadata() {
        val (_, strip) = choose(toggle = 1)
        assertEquals("the flag reaches the send", true, strip)
        val (source, out) = sealed(photo, strip)
        assertTrue("cleaned, $source", source is FileSendSource.Cleaned)
        TestExif.assertNoMetadataSamePixels(photo, out, TestExif.app1().size)
        // What cannot be cleaned does not go, as before (over the ceiling).
        val big = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()) + ByteArray(33 * 1024 * 1024)
        assertEquals(FileSendSource.Refused, runBlocking { fileSendSource(strip) { big.inputStream() } })
    }

    /** Only a photo asks; anything else goes at once, as before. Told by content, as the clean is. */
    @Test
    fun only_a_photo_asks() {
        assertTrue("a JPEG asks", runBlocking { isPhotoFile { photo.inputStream() } })
        val pdf = "%PDF-1.7\n".toByteArray() + ByteArray(4096)
        assertEquals("a PDF does not ask", false, runBlocking { isPhotoFile { pdf.inputStream() } })
        assertEquals("an unreadable file does not ask", false, runBlocking { isPhotoFile { null } })
    }
}
