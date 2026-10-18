// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.store.OwnAvatarLook
import org.min.android.ui.components.AvatarColor
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-394 (A), field report 2026-10-18: the avatar colour picked in Account did not
 * show in the Settings header — the header drew `Avatar(name, photo)` and so always
 * the name-derived gradient. The header now draws the whole own-avatar spec.
 *
 * Measured by pixels: a saturated red pick against the auto gradient (saturation 30 %),
 * whose channels never spread by more than about 50 of 255.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SettingsHeaderAvatarTest {

    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    /** Channel spread (max − min) of a pixel in the upper part of the avatar, off the initial. */
    private fun avatarSpread(own: OwnAvatarLook?): Int {
        compose.setContent {
            MinTheme(useDarkTheme = true) {
                SettingsProfileHeader(name = "Alice", own = own, onClick = {})
            }
        }
        compose.waitForIdle()
        // `captureToImage` needs PixelCopy, which fails under Robolectric here;
        // drawing the window into a software bitmap is the same pixels.
        val bounds = compose.onNodeWithTag(OWN_AVATAR_TAG, useUnmergedTree = true).fetchSemanticsNode().boundsInWindow
        assertTrue("avatar not laid out", bounds.width > 0f && bounds.height > 0f)
        val root = compose.activity.window.decorView
        val bitmap = Bitmap.createBitmap(root.width, root.height, Bitmap.Config.ARGB_8888)
        compose.runOnUiThread { root.draw(Canvas(bitmap)) }
        val argb = bitmap.getPixel(bounds.center.x.toInt(), (bounds.top + bounds.height / 6).toInt())
        assertEquals("pixel is opaque (inside the circle)", 0xFF, argb ushr 24)
        val channels = listOf((argb shr 16) and 0xFF, (argb shr 8) and 0xFF, argb and 0xFF)
        return channels.max() - channels.min()
    }

    @Test
    fun picked_colour_reaches_the_header() {
        val spread = avatarSpread(OwnAvatarLook(photo = null, hueOverride = null, color = AvatarColor(0, 90, 50)))
        assertTrue("picked red not drawn, channel spread $spread", spread > 150)
    }

    @Test
    fun control_auto_colour_is_unsaturated() {
        val spread = avatarSpread(null)
        assertTrue("auto gradient expected to be muted, channel spread $spread", spread < 80)
    }
}
