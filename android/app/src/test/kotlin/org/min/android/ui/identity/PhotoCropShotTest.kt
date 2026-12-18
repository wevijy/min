// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Shader
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import com.github.takahirom.roborazzi.captureRoboImage
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.WithFontScale
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-402: the crop screen of the profile photo in both themes at font 1.0
 * and 1.3 on a 360 dp phone, over a drawn picture (no photo in the tree).
 * For the agent's eyes (`build/outputs/roborazzi/402/`); not a golden.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "ru-w360dp-h800dp")
class PhotoCropShotTest(private val dark: Boolean, private val fontScale: Float) {

    @get:Rule
    val compose = createComposeRule()

    /** A portrait picture with a gradient and a few shapes, so framing shows. */
    private fun picture(): Bitmap {
        val bitmap = Bitmap.createBitmap(825, 1150, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        val paint = Paint(Paint.ANTI_ALIAS_FLAG)
        paint.shader = LinearGradient(0f, 0f, 825f, 1150f, 0xFF3E7C8A.toInt(), 0xFFE8944A.toInt(), Shader.TileMode.CLAMP)
        canvas.drawRect(0f, 0f, 825f, 1150f, paint)
        paint.shader = null
        paint.color = 0xFF5B4A3E.toInt()
        canvas.drawCircle(412f, 470f, 170f, paint)
        canvas.drawRect(180f, 700f, 645f, 1150f, paint)
        return bitmap
    }

    @Test
    fun crop_screen() {
        val bitmap = picture()
        compose.setContent { WithFontScale(fontScale) { MinTheme(useDarkTheme = dark) { PhotoCropContent(bitmap, {}, {}) } } }
        compose.waitForIdle()
        val id = (if (dark) "dark" else "light") + "_font$fontScale"
        compose.onRoot().captureRoboImage("build/outputs/roborazzi/402/crop_$id.png")
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "dark={0} font={1}")
        fun variants(): List<Array<Any>> = listOf(false, true).flatMap { dark -> listOf(1f, 1.3f).map { arrayOf<Any>(dark, it) } }
    }
}
