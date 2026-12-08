// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.graphics.drawable.AnimatedImageDrawable
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.chat.BubblePicture
import org.min.android.ui.chat.decodeBubblePicture
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

/**
 * TASK-671: "the GIF does not work like in Telegram". Robolectric NATIVE
 * runs Skia's real codecs, so what the send path makes of a GIF here is
 * what the phone makes of it.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class AnimatedGifTest {

    private val red = 0xD03030
    private val blue = 0x3050D0

    /** 160×120 px, two frames (29 KB: the fixture's LZW does not compress). */
    private val gif = loopingGif(160, 120, listOf(red, blue))

    @Test
    fun the_fixture_is_an_animation_to_the_platform_decoder() {
        val drawable = ImageDecoder.decodeDrawable(ImageDecoder.createSource(ByteBuffer.wrap(gif)))
        assertTrue("premise: ${drawable.javaClass.simpleName}", drawable is AnimatedImageDrawable)
    }

    @Test
    fun a_sent_gif_keeps_its_frames() {
        val encoded = ImageAttachment.recompress(gif)
        assertNotNull(encoded)
        // The measurement of the send side: the type and size that leave.
        assertEquals(
            "a ${gif.size} B gif left as ${encoded!!.type} ${encoded.bytes.size} B",
            "gif",
            encoded.type,
        )
        assertArrayEquals(gif, encoded.bytes)
        assertEquals(false, encoded.recompressed)
        // What the bubble draws of the bytes that left: an animation, looping.
        val drawn = decodeBubblePicture(encoded.bytes)
        assertTrue("the bubble drew ${drawn?.javaClass?.simpleName}", drawn is BubblePicture.Moving)
        val drawable = (drawn as BubblePicture.Moving).drawable
        assertEquals(AnimatedImageDrawable.REPEAT_INFINITE, drawable.repeatCount)
        assertEquals(160, drawable.intrinsicWidth)
        // And the full-screen viewer plays it too.
        assertTrue(AnimatedImage.decodeForViewer(encoded.bytes) is AnimatedPicture)
    }

    @Test
    fun a_still_gif_is_shrunk_like_any_picture() {
        // Control of the same form: one frame is not an animation.
        val still = loopingGif(160, 120, listOf(red))
        assertNull(AnimatedImage.decode(still))
        val encoded = ImageAttachment.recompress(still)
        assertNotNull(encoded)
        assertTrue("a ${still.size} B still gif left as ${encoded!!.type}", encoded.recompressed)
        assertTrue(decodeBubblePicture(encoded.bytes) is BubblePicture.Still)
    }

    @Test
    fun a_photo_stays_a_still_in_the_bubble_and_the_viewer() {
        val bitmap = Bitmap.createBitmap(64, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(0xFF336699.toInt()) }
        val png = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
        assertTrue(decodeBubblePicture(png) is BubblePicture.Still)
        assertTrue(AnimatedImage.decodeForViewer(png) is BitmapPicture)
    }

    @Test
    fun a_gif_is_named_gif() {
        assertEquals("gif", ImageAttachment.typeOf(gif))
    }

    @Test
    fun a_header_naming_a_huge_screen_is_not_played() {
        // Security review of f9b0aa68: the header of an untrusted GIF names
        // a 65535×65535 screen over 1×1 frames. Above the declared-area
        // ceiling no path decodes it as an animation; the bubble and the
        // viewer fall back to the still decoders, which sample by their caps.
        for (frames in listOf(2, 2000)) {
            val bomb = headerBombGif(65535, 65535, frames)
            val label = "${bomb.size} B, $frames frames"
            val decoded = AnimatedImage.decode(bomb)
            val animated = AnimatedImage.isAnimated(bomb)
            val drawn = decodeBubblePicture(bomb)
            val viewed = AnimatedImage.decodeForViewer(bomb)
            // The measurement, red or green: what each path made of it.
            println(
                "bomb $label: decode=${decoded?.let { "${it.intrinsicWidth}x${it.intrinsicHeight}" }} " +
                    "isAnimated=$animated bubble=${drawn?.javaClass?.simpleName} " +
                    "viewer=${viewed?.let { "${it.javaClass.simpleName} ${it.sourceWidth}x${it.sourceHeight}" }}",
            )
            assertNull("bubble animation of $label", decoded)
            assertFalse("send path took $label for an animation", animated)
            assertFalse("bubble of $label: ${drawn?.javaClass?.simpleName}", drawn is BubblePicture.Moving)
            (drawn as? BubblePicture.Still)?.let {
                assertTrue("bubble still of $label", maxOf(it.bitmap.width, it.bitmap.height) <= ImageAttachment.MAX_INBOUND_EDGE)
            }
            assertFalse("viewer of $label: ${viewed?.javaClass?.simpleName}", viewed is AnimatedPicture)
            (viewed as? BitmapPicture)?.let {
                assertTrue("viewer still of $label", it.bitmap.width.toLong() * it.bitmap.height <= ImageAttachment.MAX_VIEWER_PIXELS)
            }
        }
        // Live control of the same form: a screen at the ceiling still plays.
        val atCeiling = headerBombGif(4096, 4096)
        assertTrue(4096L * 4096L <= ImageAttachment.MAX_ANIMATION_PIXELS)
        val played = AnimatedImage.decode(atCeiling)
        assertNotNull("a 4096x4096 screen is an animation", played)
        assertTrue(maxOf(played!!.intrinsicWidth, played.intrinsicHeight) <= ImageAttachment.MAX_INBOUND_EDGE)
    }

    @Test
    fun a_huge_header_is_sampled_down_in_the_bubble() {
        // The bubble's ceiling holds for an animation as for a still.
        val big = loopingGif(2100, 40, listOf(red, blue))
        val drawable = AnimatedImage.decode(big)
        assertNotNull(drawable)
        assertTrue("width ${drawable!!.intrinsicWidth}", drawable.intrinsicWidth <= ImageAttachment.MAX_INBOUND_EDGE)
    }
}
