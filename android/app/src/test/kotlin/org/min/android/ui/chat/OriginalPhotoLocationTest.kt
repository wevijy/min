// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import android.graphics.Color
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.min.android.media.ImageAttachment
import org.min.android.media.TestExif
import org.min.android.service.OutgoingCopy
import org.min.android.service.sealSource
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-713 (decision 2026-12-13): a photo sent from the chat leaves
 * without the place it was taken. TASK-708 measured that the file path
 * seals the picked photo byte for byte, its GPS with it
 * (`a_jpeg_imported_as_a_file_keeps_its_exif_gps` in min-ffi); the inline
 * path handed the picked bytes on unchanged as well.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OriginalPhotoLocationTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val noFileLimit: (Long) -> Boolean = { false }

    private fun picture(type: String, bytes: ByteArray, isSaved: Boolean, isOriginal: Boolean) =
        runBlocking { pictureSend(type, bytes, isSaved, isOriginal, noFileLimit) }

    private fun plain(w: Int, h: Int) =
        Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(40, 120, 200)) }

    private fun noise(edge: Int): Bitmap {
        val rnd = java.util.Random(713)
        val pixels = IntArray(edge * edge) { rnd.nextInt() or (0xFF shl 24) }
        return Bitmap.createBitmap(pixels, edge, edge, Bitmap.Config.ARGB_8888)
    }

    /** What the seal reads for the file route: the copy, never the picked file. */
    private fun sealed(send: PictureSend.File, dir: java.io.File): ByteArray {
        val copy = OutgoingCopy(dir, send.bytes)
        val pfd = sealSource(copy) { error("the picked file is read instead of the stripped copy") }
        val bytes = ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes() }
        copy.deleteWhenDone(null)
        return bytes
    }

    @Test
    fun an_original_photo_leaves_without_its_location() {
        val segment = TestExif.app1().size
        val small = TestExif.photo(plain(640, 480))
        val large = TestExif.photo(noise(1024), quality = 95)
        assertTrue("premise: ${small.size} B goes inline", small.size <= ImageAttachment.MAX_INLINE_BYTES)
        assertTrue("premise: ${large.size} B goes by reference", large.size > ImageAttachment.MAX_INLINE_BYTES)
        // Each route is judged on its own, so a red run names every route that leaks.
        val verdicts = mutableListOf<String>()
        for ((route, source) in listOf("INLINE" to small, "FILE" to large)) {
            TestExif.assertHasLocation(source)
            val dir = tmp.newFolder()
            val sent = when (val send = picture("jpg", source, isSaved = false, isOriginal = true)) {
                is PictureSend.Inline -> send.bytes.also { assertEquals("INLINE", route) }
                is PictureSend.File -> sealed(send, dir).also { assertEquals("FILE", route) }
                PictureSend.Refused -> error("refused")
            }
            verdicts += try {
                TestExif.assertNoLocationSamePixels(source, sent, segment)
                "$route ok"
            } catch (e: AssertionError) {
                "$route: ${e.message}"
            }
            assertEquals("the copy is gone after the send", 0, dir.listFiles()!!.size)
        }
        assertEquals(listOf("INLINE ok", "FILE ok"), verdicts)
    }

    /** "Saved" keeps a picture on the device, but a note there can be forwarded later. */
    @Test
    fun an_original_into_saved_leaves_without_its_location() {
        val source = TestExif.photo(plain(320, 240))
        val send = picture("jpg", source, isSaved = true, isOriginal = true)
        TestExif.assertNoLocationSamePixels(source, (send as PictureSend.Inline).bytes, TestExif.app1().size)
    }

    /**
     * The shrunk choice is a re-encode from pixels: it carries no metadata
     * on the host's encoder, location included. The device's encoder is not
     * measured here, so the stripper runs over it as well.
     */
    @Test
    fun a_shrunk_photo_carries_no_location() {
        val source = TestExif.photo(plain(1600, 1200))
        TestExif.assertHasLocation(source)
        val shrunk = ImageAttachment.recompress(source)
        assertNotNull(shrunk)
        assertTrue("premise: it was shrunk", shrunk!!.recompressed)
        for (bytes in listOf(
            shrunk.bytes,
            (picture(shrunk.type, shrunk.bytes, false, isOriginal = false) as PictureSend.Inline).bytes,
        )) {
            val exif = TestExif.exif(bytes)
            assertFalse("no latitude/longitude in the ${shrunk.type}", TestExif.hasLatLong(exif))
            assertFalse("no Exif segment at all", TestExif.indexOf(bytes, "Exif\u0000\u0000".toByteArray()) >= 0)
        }
    }

    /**
     * The paperclip's "File" sends the picked file as it is, whatever it is:
     * it is never read into the heap (TASK-334), and the person chose to send
     * the file, not a photo. A picture picked there keeps its location.
     */
    @Test
    fun a_picture_picked_as_a_file_goes_as_it_is() {
        val source = TestExif.photo(plain(320, 240))
        val file = tmp.newFile("IMG_0001.jpg").apply { writeBytes(source) }
        val pfd = sealSource(null) { ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY) }
        val sealed = ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes() }
        assertArrayEquals("the picked file, byte for byte", source, sealed)
        TestExif.assertHasLocation(sealed)
    }
}
