// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.identity.MnemonicUi
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-675 (3): on the recovery phrase's screen the text button «Check the
 * recovery phrase» stood further right than the line above it, by the text
 * button's own inner padding. A text action under a text starts where the
 * text starts.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // real text widths: legacy mode measures a label narrower than the button's minimum
class PhraseCheckAlignTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun the_check_action_starts_where_the_text_above_it_starts() {
        compose.setContent {
            MinTheme {
                PhraseCardBody(mnem = MnemonicUi.Hidden, checkPending = true, onShow = {}, onCheck = {}, labelled = false)
            }
        }
        fun left(id: Int) = compose.onNodeWithText(str(id), useUnmergedTree = true).fetchSemanticsNode().boundsInRoot.left
        assertEquals(left(R.string.phrase_check_reminder_sub), left(R.string.phrase_check_reminder), 0.5f)
    }
}
