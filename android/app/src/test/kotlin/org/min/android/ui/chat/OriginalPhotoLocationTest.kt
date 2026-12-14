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
import org.min.android.media.PhotoLocation
import org.min.android.media.PhotoMetadata
import org.min.android.media.TestContainer
import org.min.android.media.TestExif
import org.min.android.service.OutgoingCopy
import org.min.android.service.sealSource
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream

/**
 * What a picked picture leaves with, by how it was chosen ([PhotoChoice]).
 *
 * - TASK-713: the file path seals the picked photo byte for byte, its GPS
 *   with it (`a_jpeg_imported_as_a_file_keeps_its_exif_gps` in min-ffi);
 *   the inline path hands the bytes on unchanged as well.
 * - TASK-716 (decision 2026-12-13): the original chosen by hand goes
 *   byte for byte, its location, the motion photo's video and the HDR layer
 *   with it. A picture the person did not choose as the original still
 *   leaves without its location.
 * - TASK-715: the clean at the original is on request; it keeps the video
 *   and the gain map ([PhotoLocation.clean]). Since 2026-12-14 it takes all
 *   metadata out, not only the place ([PhotoMetadata]).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OriginalPhotoLocationTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val noFileLimit: (Long) -> Boolean = { false }

    private fun picture(type: String, bytes: ByteArray, isSaved: Boolean, choice: PhotoChoice) =
        runBlocking { pictureSend(type, bytes, isSaved, choice, noFileLimit) }

    private fun plain(w: Int, h: Int) =
        Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(40, 120, 200)) }

    private fun noise(edge: Int): Bitmap {
        val rnd = java.util.Random(713)
        val pixels = IntArray(edge * edge) { rnd.nextInt() or (0xFF shl 24) }
        return Bitmap.createBitmap(pixels, edge, edge, Bitmap.Config.ARGB_8888)
    }

    private fun jpeg(b: Bitmap, quality: Int = 90) =
        ByteArrayOutputStream().also { b.compress(Bitmap.CompressFormat.JPEG, quality, it) }.toByteArray()

    /** A small source that goes inline and a large one that goes by reference. */
    private fun routes(small: ByteArray, large: ByteArray): List<Pair<String, ByteArray>> {
        assertTrue("premise: ${small.size} B goes inline", small.size <= ImageAttachment.MAX_INLINE_BYTES)
        assertTrue("premise: ${large.size} B goes by reference", large.size > ImageAttachment.MAX_INLINE_BYTES)
        return listOf("INLINE" to small, "FILE" to large)
    }

    /**
     * What leaves for [send] of [picked]: the inline bytes, or what the seal
     * reads on the file route — the copy when there is one, else the picked
     * file itself, as `MessageActions.sendFile` wires it.
     */
    private fun sent(route: String, send: PictureSend, picked: ByteArray): ByteArray = when (send) {
        is PictureSend.Inline -> send.bytes.also { assertEquals("INLINE", route) }
        is PictureSend.File -> {
            assertEquals("FILE", route)
            val dir = tmp.newFolder()
            val file = tmp.newFile().apply { writeBytes(picked) }
            val copy = send.bytes?.let { OutgoingCopy(dir, it) }
            val pfd = sealSource(copy) {
                check(copy == null) { "the picked file is read instead of the copy" }
                ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
            }
            val bytes = ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes() }
            copy?.deleteWhenDone(null)
            assertEquals("the copy is gone after the send", 0, dir.listFiles()!!.size)
            bytes
        }
        PictureSend.Refused, PictureSend.Unclean -> error("not sent: $send")
    }

    /** Each route judged on its own, so a red run names every route that fails. */
    private fun eachRoute(sources: List<Pair<String, ByteArray>>, check: (route: String, source: ByteArray) -> Unit) {
        val verdicts = sources.map { (route, source) ->
            try {
                check(route, source)
                "$route ok"
            } catch (e: AssertionError) {
                "$route: ${e.message}"
            }
        }
        assertEquals(sources.map { "${it.first} ok" }, verdicts)
    }

    /**
     * TASK-716 AC#1: the original chosen by hand is the picked file byte for
     * byte — its GPS and what follows the image (a motion photo's clip) too.
     */
    @Test
    fun an_original_chosen_by_hand_leaves_byte_for_byte() {
        val sources = routes(
            TestContainer.motionPhoto(jpeg(plain(640, 480))),
            TestContainer.motionPhoto(jpeg(noise(1024), quality = 95)),
        )
        eachRoute(sources) { route, source ->
            TestExif.assertHasLocation(source)
            val out = sent(route, picture("jpg", source, isSaved = false, PhotoChoice.ORIGINAL), source)
            assertArrayEquals("the picked file, byte for byte", source, out)
        }
    }

    /**
     * TASK-716 AC#2: a picture that was not chosen as the original — the one
     * version left when shrinking did not make it smaller, no choice shown —
     * leaves without its location on either route.
     */
    @Test
    fun a_picture_not_chosen_as_original_leaves_without_its_location() {
        val sources = routes(TestExif.photo(plain(640, 480)), TestExif.photo(noise(1024), quality = 95))
        eachRoute(sources) { route, source ->
            TestExif.assertHasLocation(source)
            val out = sent(route, picture("jpg", source, isSaved = false, PhotoChoice.ONLY), source)
            TestExif.assertNoLocationSamePixels(source, out, TestExif.app1().size)
        }
    }

    /**
     * TASK-713, after TASK-715: an original sent with its metadata removed on
     * request leaves without its location on either route, its pixels the same.
     */
    @Test
    fun an_original_photo_leaves_without_its_location() {
        val sources = routes(TestExif.photo(plain(640, 480)), TestExif.photo(noise(1024), quality = 95))
        eachRoute(sources) { route, source ->
            TestExif.assertHasLocation(source)
            val out = sent(route, picture("jpg", source, isSaved = false, PhotoChoice.ORIGINAL_CLEANED), source)
            TestExif.assertNoMetadataSamePixels(source, out, TestExif.app1().size)
        }
    }

    /**
     * TASK-715 AC#3: at the original, the clean is on request. Asked — the
     * location goes and the motion clip and the gain map stay where their
     * pointers say ([PhotoLocation.clean], every length kept); not asked —
     * byte for byte.
     */
    @Test
    fun an_original_strips_metadata_only_on_request() {
        val gain = jpeg(plain(16, 12))
        val (hdr, mpfAt) = TestContainer.ultraHdr(jpeg(plain(64, 48)), gain)
        val motion = TestContainer.motionPhoto(jpeg(plain(64, 48)))
        val clip = TestContainer.motionClip()
        val verdicts = listOf("motion photo" to motion, "Ultra HDR" to hdr).map { (name, source) ->
            try {
                TestExif.assertHasLocation(source)
                val kept = (picture("jpg", source, false, PhotoChoice.ORIGINAL) as PictureSend.Inline)
                assertArrayEquals("not asked: byte for byte", source, kept.bytes)
                val send = picture("jpg", source, false, PhotoChoice.ORIGINAL_CLEANED) as PictureSend.Inline
                val out = send.bytes
                assertTrue("asked: nothing is cut", runBlocking { PhotoMetadata.cleanOrCut(source) } is PhotoLocation.Scrubbed.Whole)
                assertEquals("asked: every length kept", source.size, out.size)
                assertFalse("asked: a latitude/longitude is still readable", TestExif.hasLatLong(TestExif.exif(out)))
                for (raw in listOf(TestExif.rationals(TestExif.LATITUDE, false), TestContainer.bytes(TestContainer.XMP_LATITUDE))) {
                    assertFalse("asked: the coordinates are still in the bytes", TestExif.indexOf(out, raw) >= 0)
                }
                if (source === motion) {
                    // Since 2026-12-14 the clip loses all its metadata boxes, not only the location ones.
                    val samples = 64 + 8
                    assertArrayEquals(
                        "the clip is in place: its samples where they were",
                        clip.copyOfRange(clip.size - samples, clip.size),
                        out.copyOfRange(out.size - samples, out.size),
                    )
                    assertFalse("the clip's location is gone", TestExif.indexOf(out, TestContainer.bytes(TestContainer.ISO6709)) >= 0)
                } else {
                    val (at, size) = TestContainer.mpfSecondImage(out, mpfAt)
                    val outGain = out.copyOfRange(at, at + size)
                    assertEquals("the gain map starts where MPF says", 0xD8, outGain[1].toInt() and 0xFF)
                    assertFalse("the gain map: no location", TestExif.hasLatLong(TestExif.exif(outGain)))
                    assertNotNull("the gain map decodes", android.graphics.BitmapFactory.decodeByteArray(outGain, 0, size))
                }
                "$name ok"
            } catch (e: AssertionError) {
                "$name: ${e.message}"
            }
        }
        assertEquals(listOf("motion photo ok", "Ultra HDR ok"), verdicts)
    }

    /**
     * TASK-715, fail closed as TASK-714: a part the clean cannot read is cut
     * (the preview says so before the send, `PhotoCutNoticeTest`); a picture
     * it cannot clean at all is not sent.
     */
    @Test
    fun an_original_that_does_not_clean_is_cut_or_not_sent() {
        val photo = TestExif.photo(plain(320, 240))
        val odd = photo + TestExif.app1()
        assertTrue("premise: the clean refuses it", PhotoMetadata.clean(odd) is PhotoLocation.Clean.Refused)
        assertTrue("the cut is known before the send", runBlocking { PhotoMetadata.cleanOrCut(odd) } is PhotoLocation.Scrubbed.Cut)
        val send = picture("jpg", odd, false, PhotoChoice.ORIGINAL_CLEANED) as PictureSend.Inline
        TestExif.assertNoMetadataSamePixels(photo, send.bytes, TestExif.app1().size)

        // A GIF: not a format the clean reads (JPEG, PNG, WebP, HEIC).
        val gif = TestContainer.bytes("GIF89a") + ByteArray(32)
        assertEquals("not a format it reads: not sent", PictureSend.Unclean, picture("gif", gif, false, PhotoChoice.ORIGINAL_CLEANED))
        assertTrue("live control: the same GIF as is", picture("gif", gif, false, PhotoChoice.ORIGINAL) is PictureSend.Inline)
    }

    /**
     * TASK-715, review of `683cf157`: the cut after a refused clean is
     * accepted only if what remains holds no location. Two shapes where the
     * strip leaves one: a second Exif APP1 whose GPS IFD hangs off IFD1
     * (where the scrubber does not look), and a segment that does not parse,
     * so the strip copies the rest — a motion clip with its location — as it
     * is. Either the send is refused, or no planted location is in its bytes.
     */
    @Test
    fun an_original_cut_after_a_refused_clean_carries_no_location() {
        val plain = jpeg(plain(320, 240))
        val latitude = TestExif.rationals(TestExif.LATITUDE, false)
        val secondExif = TestExif.insert(TestExif.insert(plain, TestContainer.exifWithGpsInIfd1()), TestExif.app1()) +
            TestExif.app1()
        val photo = TestExif.photo(plain(320, 240))
        val eoi = photo.size - 2
        val broken = photo.copyOfRange(0, eoi) + byteArrayOf(0xFF.toByte(), 0xC4.toByte(), 0xFF.toByte(), 0xFF.toByte()) +
            photo.copyOfRange(eoi, photo.size) + TestContainer.motionClip()
        val verdicts = listOf(
            Triple("a second Exif with GPS off IFD1", secondExif, listOf(latitude)),
            Triple("a segment that does not parse, a clip behind it", broken, listOf(TestContainer.bytes(TestContainer.ISO6709))),
        ).map { (name, source, planted) ->
            try {
                assertTrue("$name: premise, the clean refuses it", PhotoMetadata.clean(source) is PhotoLocation.Clean.Refused)
                for (needle in planted) assertTrue("$name: premise, planted", TestExif.indexOf(source, needle) >= 0)
                val send = picture("jpg", source, false, PhotoChoice.ORIGINAL_CLEANED)
                // Execution proof: which way each shape went, in the report's stdout.
                println("$name: ${if (send is PictureSend.Inline) "sent" else send.toString()}")
                when (send) {
                    PictureSend.Unclean -> Unit
                    is PictureSend.Inline -> for (needle in planted) {
                        assertFalse("$name: sent with its location", TestExif.indexOf(send.bytes, needle) >= 0)
                    }
                    else -> error("$name: $send")
                }
                "$name ok"
            } catch (e: AssertionError) {
                "${e.message}"
            }
        }
        assertEquals(
            listOf("a second Exif with GPS off IFD1 ok", "a segment that does not parse, a clip behind it ok"),
            verdicts,
        )
    }

    /** "Saved" keeps a picture on the device, but a note there can be forwarded later. */
    @Test
    fun an_original_into_saved_leaves_without_its_location() {
        val source = TestExif.photo(plain(320, 240))
        val send = picture("jpg", source, isSaved = true, PhotoChoice.ONLY)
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
            (picture(shrunk.type, shrunk.bytes, false, PhotoChoice.SHRUNK) as PictureSend.Inline).bytes,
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
