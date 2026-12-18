// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.chat.ProfilePhotoViewerContent
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/**
 * TASK-830 AC #1: a tap on a contact's avatar opens the photo full screen,
 * as in Telegram, and Back returns to the card. The full photo (256 px)
 * shows at once; the large one swaps in, in the same viewer, when it comes.
 *
 * The instrument is the viewer's own nodes (its «Close» and the picture),
 * counted before the tap, after it and after Back, plus the dialog windows
 * Robolectric holds; the picture is real (PNG through the native decoder),
 * so «failed» would read as a missing picture node.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class ContactPhotoViewerTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun photo(side: Int): ByteArray {
        val bitmap = Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888)
        bitmap.eraseColor(0xFF8A6A50.toInt())
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    private fun count(description: Int) =
        compose.onAllNodesWithContentDescription(app.getString(description)).fetchSemanticsNodes().size

    private fun shownDialogs() = ShadowDialog.getShownDialogs().filter { it.isShowing }

    private fun card(full: ByteArray?, onOpened: () -> Unit = {}) = compose.setContent {
        MinTheme {
            PeerCard(
                peerHashHex = "a3f91c278e40aa01a3f91c278e40aa01",
                peerName = "Аня",
                photo = full,
                where = "рядом · Bluetooth",
                verified = false,
                muted = false,
                onMuted = {},
                ttlSeconds = null,
                onTtl = {},
                onRename = {},
                onBlock = {},
                onDelete = {},
                checks = {},
                link = {},
                fullPhoto = full,
                largePhoto = null,
                onPhotoOpened = onOpened,
            )
        }
    }

    private val avatar get() = compose.onNodeWithTag("place:${ChatsPlace.PEER_AVATAR.name}")

    @Test
    fun contact_photo_opens_full_screen() {
        var opened = 0
        card(photo(256)) { opened++ }
        compose.waitForIdle()
        assertEquals("no viewer before the tap", 0, count(R.string.viewer_close))

        avatar.assertHasClickAction().performClick()
        compose.waitForIdle()
        assertEquals("the viewer opens on the tap", 1, count(R.string.viewer_close))
        assertEquals("the photo is drawn, not «failed»", 1, count(R.string.chat_image_attachment))
        assertEquals("one dialog window", 1, shownDialogs().size)
        assertEquals("the large photo is asked once", 1, opened)

        compose.runOnUiThread { shownDialogs().single().onBackPressed() }
        compose.waitForIdle()
        assertEquals("Back closes the viewer", 0, count(R.string.viewer_close))
        assertEquals("no dialog window left", 0, shownDialogs().size)
        assertTrue("the card is there again", compose.onAllNodesWithText("Аня").fetchSemanticsNodes().isNotEmpty())
    }

    /** The micro-avatar alone is a 12-px blur: it opens nothing. */
    @Test
    fun a_micro_avatar_alone_opens_nothing() {
        card(full = null)
        compose.waitForIdle()
        avatar.assertHasNoClickAction()
    }

    /**
     * The large photo takes the full photo's place in the open viewer; the
     * panel's size line is the instrument (256 × 256, then 1024 × 1024).
     */
    @Test
    fun the_large_photo_swaps_in_the_open_viewer() {
        var large by mutableStateOf<ByteArray?>(null)
        compose.setContent { MinTheme { ProfilePhotoViewerContent("Аня", photo(256), large, onClose = {}) } }
        compose.waitForIdle()
        fun sized(side: Int) = compose.onAllNodesWithText("$side × $side", substring = true).fetchSemanticsNodes().size
        assertEquals("the full photo at once", 1, sized(256))
        large = photo(1024)
        compose.waitUntil(timeoutMillis = 5_000) { sized(1024) == 1 }
        assertEquals("the full photo gave way", 0, sized(256))
        assertEquals("still one viewer", 1, count(R.string.viewer_close))
    }
}
