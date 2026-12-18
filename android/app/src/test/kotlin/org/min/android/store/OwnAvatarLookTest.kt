// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.graphics.Bitmap
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-833 (Pixel 6a, 2026-12-18): one's own avatar in Settings (56 dp)
 * and on the profile (88 dp) was drawn from the micro-avatar, at most
 * 24 px, stretched to 150–230 px: «в виде пикселей». The avatar takes the
 * smallest version whose side reaches the size shown, the largest when
 * none does. Sides are read from the real encoded headers (native decoder).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OwnAvatarLookTest {

    private fun png(side: Int): ByteArray {
        val out = ByteArrayOutputStream()
        Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    private val micro = png(24)
    private val full = png(256)
    private val large = png(1024)

    @Test
    fun own_avatar_draws_from_a_version_no_smaller_than_shown() {
        val all = OwnAvatarLook(micro, null, null, full, large)
        // Pixel 6a: 56 dp = 147 px (Settings), 88 dp = 231 px (profile).
        assertSame("Settings on a Pixel 6a", full, all.photoFor(147))
        assertSame("the profile on a Pixel 6a", full, all.photoFor(231))
        assertSame("the profile at 3.5x", large, all.photoFor(308))
        assertSame("a chat-list size", micro, all.photoFor(20))
        assertSame("over every version: the largest", large, all.photoFor(2000))
        val before402 = OwnAvatarLook(micro, null, null)
        assertSame("only the micro-avatar: it is all there is", micro, before402.photoFor(231))
        val noLarge = OwnAvatarLook(micro, null, null, full, null)
        assertSame("no large photo: the full one", full, noLarge.photoFor(308))
        assertNull("no photo at all", OwnAvatarLook(null, null, null).photoFor(147))
    }
}
