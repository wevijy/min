// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.Composable
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.ImageAttachment
import org.min.android.media.TestExif
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-727: on the emulator a theme switch recreated the activity, and the
 * photo preview vanished with the picked photo — it lived in a plain
 * `remember`. The preview is hosted here the way the chat screen hosts it
 * ([rememberPendingPhoto] + [PhotoSendPreview]); the activity is recreated
 * for real (`ActivityScenario.recreate`), and the same photo, the original
 * chosen and the "Remove metadata" switch must be back on screen.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PendingPhotoTest {

    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private var state: PendingPhoto? = null

    private val host: @Composable () -> Unit = {
        MinTheme {
            val pending = rememberPendingPhoto("peer-727")
            state = pending
            if (pending.picked != null) {
                PhotoSendPreview(
                    state = pending, caption = "", onCaption = {}, originalRefused = false, limitText = "",
                    onSend = { _, _, _ -> }, onDismiss = { pending.clear() },
                )
            }
        }
    }

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun a_picked_photo_survives_recreation() {
        val photo = TestExif.photo(Bitmap.createBitmap(1600, 1200, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(40, 120, 200)) })
        val encoded = ImageAttachment.recompress(photo)
        assertNotNull(encoded)
        assertTrue("premise: shrunk, so the original is a choice", encoded!!.recompressed)
        val picked = PendingPhoto.Picked(photo, encoded, Uri.parse("content://media/picker/0/727"))

        compose.setContent(host)
        compose.runOnIdle {
            state!!.show(picked)
            state!!.originalChosen = true
            state!!.cleanOriginal = true
        }
        compose.onNodeWithTag("chat:${ChatElement.PHOTO_CLEAN_LOCATION.name}").assertIsOn()

        compose.activityRule.scenario.recreate()
        compose.activityRule.scenario.onActivity { it.setContent(content = host) }
        compose.waitForIdle()

        compose.runOnIdle {
            val after = state!!
            assertSame("the picked photo, the same bytes", photo, after.picked?.original)
            assertEquals("the original still chosen, the switch still on", true to true, after.originalChosen to after.cleanOriginal)
        }
        compose.onNodeWithTag("chat:${ChatElement.PHOTO_CLEAN_LOCATION.name}").assertIsOn()
        val banner = androidx.compose.ui.test.hasTestTag("chat:${ChatElement.PHOTO_COST.name}")
        compose.waitUntil(10_000) { compose.onAllNodes(banner).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("chat:${ChatElement.PHOTO_ORIGINAL_NOTE.name}", useUnmergedTree = true).let {
            compose.waitUntil(10_000) {
                compose.onAllNodes(androidx.compose.ui.test.hasText(str(R.string.photo_original_cleaned)), useUnmergedTree = true)
                    .fetchSemanticsNodes().isNotEmpty()
            }
            it.assertTextEquals(str(R.string.photo_original_cleaned))
        }
    }
}
