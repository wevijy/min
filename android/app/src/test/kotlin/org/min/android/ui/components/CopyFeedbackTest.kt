// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.security.SensitiveClipboard
import org.min.android.ui.nfc.NfcNotice
import org.min.android.ui.nfc.NfcNoticeRow
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowToast

/**
 * TASK-391: a copy of the phrase or of the intro link is confirmed on the
 * button that copied, for [COPIED_SHOWN_FOR], and announced politely. No
 * toast: from Android 13 the system overlay already says "copied", and a
 * popup of ours would be the duplicate.
 *
 * The 60 s clearing of the phrase is pinned by
 * `SensitiveClipboardTest.the_copied_secret_is_cleared_after_the_timeout`.
 */
@RunWith(RobolectricTestRunner::class)
class CopyFeedbackTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    private val politeLive = SemanticsMatcher.keyIsDefined(SemanticsProperties.LiveRegion)

    private fun assertConfirmsThenReverts(idle: String, done: String) {
        compose.mainClock.autoAdvance = false
        compose.onNodeWithText(idle).performClick()
        compose.mainClock.advanceTimeBy(100)
        compose.onAllNodesWithText(done).assertCountEquals(1)
        compose.onAllNodesWithText(idle).assertCountEquals(0)
        compose.onAllNodes(politeLive and androidx.compose.ui.test.hasText(done))
            .assertCountEquals(1)
        assertNull("a toast duplicates the system overlay", ShadowToast.getLatestToast())

        compose.mainClock.advanceTimeBy(COPIED_SHOWN_FOR.inWholeMilliseconds + 100)
        compose.onAllNodesWithText(idle).assertCountEquals(1)
        compose.onAllNodesWithText(done).assertCountEquals(0)
    }

    @Test
    fun phrase_copy_is_confirmed_on_the_button_and_reverts() {
        compose.setContent { MinTheme { SecretCopyButton(secret = "alpha beta") } }
        assertConfirmsThenReverts(app.getString(R.string.id_copy), app.getString(R.string.copied))
        val clip = cm.primaryClip!!
        assertEquals("alpha beta", clip.getItemAt(0).text.toString())
        assertTrue(clip.description.extras.getBoolean(SensitiveClipboard.EXTRA_IS_SENSITIVE))
    }

    @Test
    fun link_copy_is_confirmed_on_the_button_and_reverts() {
        val link = "min://intro/abc"
        compose.setContent {
            MinTheme { NfcNoticeRow(NfcNotice.LinkReady(link), onOpenChat = { _, _ -> }, onAddContact = {}) }
        }
        assertConfirmsThenReverts(
            app.getString(R.string.intro_link_copied),
            app.getString(R.string.intro_link_done),
        )
        assertEquals(link, cm.primaryClip!!.getItemAt(0).text.toString())
    }
}
