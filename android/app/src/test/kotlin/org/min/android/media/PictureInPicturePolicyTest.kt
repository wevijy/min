// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-664: when the video goes to the picture-in-picture window and what the window shows. */
class PictureInPicturePolicyTest {

    @Test
    fun leaving_while_playing_enters_picture_in_picture() {
        assertTrue(PictureInPicturePolicy.entersOnLeave(videoOpen = true, playing = true, locked = false))
        assertFalse("paused stays in Min", PictureInPicturePolicy.entersOnLeave(videoOpen = true, playing = false, locked = false))
        assertFalse("no video, no window", PictureInPicturePolicy.entersOnLeave(videoOpen = false, playing = false, locked = false))
        assertFalse("not from behind the lock", PictureInPicturePolicy.entersOnLeave(videoOpen = true, playing = true, locked = true))
    }

    @Test
    fun a_locked_min_shows_no_picture_in_the_window() {
        assertTrue("control: open and unlocked", PictureInPicturePolicy.showsPicture(videoOpen = true, locked = false))
        assertFalse(PictureInPicturePolicy.showsPicture(videoOpen = true, locked = true))
        assertFalse("purged: the video is gone", PictureInPicturePolicy.showsPicture(videoOpen = false, locked = true))
        assertFalse(PictureInPicturePolicy.showsPicture(videoOpen = false, locked = false))
    }

    @Test
    fun the_window_keeps_the_video_shape_inside_android_limits() {
        assertEquals(1920 to 1080, PictureInPicturePolicy.aspect(1920, 1080))
        assertEquals(720 to 1280, PictureInPicturePolicy.aspect(720, 1280))
        assertEquals("too wide", 238 to 100, PictureInPicturePolicy.aspect(3000, 1000))
        assertEquals("too tall", 100 to 238, PictureInPicturePolicy.aspect(100, 1000))
        assertNull("unknown size", PictureInPicturePolicy.aspect(0, 0))
        for ((w, h) in listOf(1 to 10_000, 10_000 to 1, 239 to 100, 100 to 239, 1 to 1)) {
            val (aw, ah) = PictureInPicturePolicy.aspect(w, h)!!
            val ratio = aw.toDouble() / ah
            assertTrue("$w x $h -> $ratio", ratio <= 2.39 && ratio >= 1 / 2.39)
        }
    }
}
