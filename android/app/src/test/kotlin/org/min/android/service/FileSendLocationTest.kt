// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.graphics.Bitmap
import android.graphics.Color
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.min.android.media.PhotoMetadata
import org.min.android.media.TestContainer
import org.min.android.media.TestExif
import org.min.android.media.TestMetadata
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * TASK-715 (decision 2026-12-13): the paperclip's "File" goes byte for
 * byte; the "Remove metadata" flag (TASK-810: chosen on each send, off by
 * default; it was a Privacy setting) cleans a picture told by its content. What the seal reads is judged the way
 * `MessageActions.sendFile` wires it: the copy when there is one, else the
 * picked file.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class FileSendLocationTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun bitmap() = Bitmap.createBitmap(320, 240, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(40, 120, 200)) }

    /** A stream over [bytes] that counts what was read from it. */
    private class Counted(bytes: ByteArray) : InputStream() {
        private val inner = ByteArrayInputStream(bytes)
        var read = 0
        override fun read(): Int = inner.read().also { if (it >= 0) read++ }
        override fun read(b: ByteArray, off: Int, len: Int): Int = inner.read(b, off, len).also { if (it > 0) read += it }
    }

    /** What leaves for the file [picked] (named [name]) with the setting [on]. */
    private fun sent(picked: ByteArray, on: Boolean, name: String = "IMG_0001.jpg"): Pair<FileSendSource, ByteArray> {
        val file = java.io.File(tmp.newFolder(), name).apply { writeBytes(picked) }
        val source = runBlocking { fileSendSource(on) { file.inputStream() } }
        val dir = tmp.newFolder()
        val copy = (source as? FileSendSource.Cleaned)?.let { OutgoingCopy(dir, it.bytes) }
        val pfd = sealSource(copy) { ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY) }
        val bytes = ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes() }
        copy?.deleteWhenDone(null)
        assertEquals("the copy is gone after the send", 0, dir.listFiles()!!.size)
        return source to bytes
    }

    /** TASK-715 (rework 2026-12-14): all metadata, and PNG/WebP/HEIC as well as JPEG. */
    @Test
    fun a_file_send_strips_metadata_only_when_the_flag_is_on() {
        val photo = TestExif.photo(bitmap())
        TestExif.assertHasLocation(photo)

        // Off: the picked file, byte for byte, and not even opened for reading.
        val off = runBlocking { fileSendSource(false) { error("read with the setting off") } }
        assertEquals(FileSendSource.AsPicked, off)
        assertArrayEquals("off: byte for byte", photo, sent(photo, on = false).second)

        // On: the same picture without its metadata, the pixels the same.
        val (on, out) = sent(photo, on = true)
        assertTrue("on: cleaned, $on", on is FileSendSource.Cleaned)
        TestExif.assertNoMetadataSamePixels(photo, out, TestExif.app1().size)

        // On, told by content: a JPEG under another name is cleaned too.
        val (renamed, _) = sent(photo, on = true, name = "notes.bin")
        assertTrue("a JPEG named .bin is cleaned, $renamed", renamed is FileSendSource.Cleaned)

        // On, a motion photo keeps its video: every length kept (TASK-714's clean).
        val plain = ByteArrayOutputStream().also { bitmap().compress(Bitmap.CompressFormat.JPEG, 90, it) }.toByteArray()
        val motion = TestContainer.motionPhoto(plain)
        val (_, motionOut) = sent(motion, on = true, name = "PXL_MP.jpg")
        assertEquals("the clip stays", motion.size, motionOut.size)
        assertFalse("no location in the motion photo", TestExif.hasLatLong(TestExif.exif(motionOut)))

        // On, a PNG with Exif and text chunks: cleaned too, told by content.
        val png = ByteArrayOutputStream().also { bitmap().compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
        val tagged = TestMetadata.png(png, TestMetadata.xmpText())
        val (pngSource, pngOut) = sent(tagged, on = true, name = "IMG_0002.jpg")
        assertTrue("a PNG is cleaned, $pngSource", pngSource is FileSendSource.Cleaned)
        assertEquals("no metadata in the PNG", emptyList<String>(), TestMetadata.found(pngOut))

        // On, not a photo: read no further than its first bytes, sent as it is.
        val pdf = TestContainer.bytes("%PDF-1.7\n") + ByteArray(4096) { it.toByte() }
        val counted = Counted(pdf)
        assertEquals(FileSendSource.AsPicked, runBlocking { fileSendSource(true) { counted } })
        assertTrue("a PDF is not read into memory (${counted.read} B read)", counted.read <= PhotoMetadata.HEAD)
        assertArrayEquals("a PDF named .jpg goes as is", pdf, sent(pdf, on = true, name = "IMG_0003.jpg").second)
    }

    /**
     * Fail closed: a photo whose metadata the clean cannot remove is not
     * sent; a part it cannot clean is cut, unsaid after the send (the
     * setting's text says it, decision 2026-12-14).
     */
    @Test
    fun a_file_that_does_not_clean_is_not_sent_as_is() {
        val photo = TestExif.photo(bitmap())
        val (cut, out) = sent(photo + TestExif.app1(), on = true)
        assertTrue("a trailer that does not clean is cut, $cut", cut is FileSendSource.Cleaned)
        TestExif.assertNoMetadataSamePixels(photo, out, TestExif.app1().size)
        val big = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()) + ByteArray(33 * 1024 * 1024)
        assertEquals("over the ceiling: not sent", FileSendSource.Refused, runBlocking { fileSendSource(true) { big.inputStream() } })
    }
}
