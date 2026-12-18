// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import android.graphics.Bitmap
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-402: the crop screen hands back what the person framed: «Готово»
 * gives the centre square at first, a turn swaps the picture's sides, and
 * «Отмена» gives nothing.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w360dp-h800dp")
class PhotoCropScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    private val picture = Bitmap.createBitmap(1160, 868, Bitmap.Config.ARGB_8888)

    private fun show(done: MutableList<PhotoFraming>, cancelled: MutableList<Unit>) {
        compose.setContent {
            MinTheme(useDarkTheme = false) { PhotoCropContent(picture, onDone = { done += it }, onCancel = { cancelled += Unit }) }
        }
    }

    @Test
    fun done_gives_the_centre_square_then_the_turned_one() {
        val done = mutableListOf<PhotoFraming>()
        show(done, mutableListOf())

        compose.onNodeWithTag(CROP_DONE_TAG).performClick()
        compose.onNodeWithContentDescription(app.getString(R.string.photo_crop_rotate)).performClick()
        compose.onNodeWithTag(CROP_DONE_TAG).performClick()

        assertEquals(2, done.size)
        assertEquals(0, done[0].quarterTurns)
        assertEquals(146f, done[0].square.left, 0.5f)
        assertEquals(868f, done[0].square.side, 0.5f)
        assertEquals(-1, done[1].quarterTurns)
        assertEquals("turned: the square sits across the long side", 146f, done[1].square.top, 0.5f)
    }

    @Test
    fun cancel_gives_nothing() {
        val done = mutableListOf<PhotoFraming>()
        val cancelled = mutableListOf<Unit>()
        show(done, cancelled)

        compose.onNodeWithText(app.getString(R.string.cancel)).performClick()

        assertEquals(1, cancelled.size)
        assertEquals(0, done.size)
    }
}
