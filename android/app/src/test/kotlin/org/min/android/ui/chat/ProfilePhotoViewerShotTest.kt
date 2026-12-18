// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Shader
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onRoot
import com.github.takahirom.roborazzi.captureRoboImage
import java.io.ByteArrayOutputStream
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.WithFontScale
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-830: a profile photo full screen, a contact's and one's own (with
 * «Изменить фото»), in both themes at font 1.0 and 1.3 on a 360 dp phone,
 * over a drawn square (no photo in the tree). For the agent's eyes
 * (`build/outputs/roborazzi/830/`); not a golden.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "ru-w360dp-h800dp")
class ProfilePhotoViewerShotTest(private val dark: Boolean, private val fontScale: Float) {

    @get:Rule
    val compose = createComposeRule()

    /** A square "photo": a gradient wall, a head and shoulders. */
    private fun photo(side: Int): ByteArray {
        val bitmap = Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        val paint = Paint(Paint.ANTI_ALIAS_FLAG)
        val s = side.toFloat()
        paint.shader = LinearGradient(0f, 0f, s, s, 0xFF3E7C8A.toInt(), 0xFFE8944A.toInt(), Shader.TileMode.CLAMP)
        canvas.drawRect(0f, 0f, s, s, paint)
        paint.shader = null
        paint.color = 0xFF5B4A3E.toInt()
        canvas.drawCircle(s / 2, s * 0.42f, s * 0.2f, paint)
        canvas.drawRect(s * 0.22f, s * 0.68f, s * 0.78f, s, paint)
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    private val id get() = (if (dark) "dark" else "light") + "_font$fontScale"

    @Test
    fun contact_photo() {
        val full = photo(256)
        compose.setContent {
            WithFontScale(fontScale) { MinTheme(useDarkTheme = dark) { ProfilePhotoViewerContent("Екатерина Константиновна", full, large = null, onClose = {}) } }
        }
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/830/contact_$id.png")
    }

    @Test
    fun own_photo_large() {
        val full = photo(256)
        val large = photo(1024)
        compose.setContent {
            WithFontScale(fontScale) { MinTheme(useDarkTheme = dark) { ProfilePhotoViewerContent("Аня", full, large, onClose = {}, onChange = {}) } }
        }
        // The large photo decodes off the main thread; the shot is of it, not of the 256 one.
        compose.waitUntil(5_000) { compose.onAllNodesWithText("1024 × 1024", substring = true).fetchSemanticsNodes().isNotEmpty() }
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/830/own_$id.png")
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "dark={0} font={1}")
        fun variants(): List<Array<Any>> = listOf(false, true).flatMap { dark -> listOf(1f, 1.3f).map { arrayOf<Any>(dark, it) } }
    }
}
