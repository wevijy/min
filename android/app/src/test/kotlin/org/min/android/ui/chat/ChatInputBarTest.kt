// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.isPopup
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Decided 2026-10-31: the voice recorder is the mic button on the right of the
 * input bar, so the attach menu does not offer it a second time.
 */
@RunWith(RobolectricTestRunner::class)
class ChatInputBarTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun the_attach_menu_offers_image_and_file_only() {
        compose.setContent {
            MinTheme {
                ChatInputBar(
                    draft = "",
                    onDraftChange = {},
                    attachMenu = true,
                    onAttachMenu = {},
                    onPickImage = {},
                    onPickFile = {},
                    voice = rememberVoiceHold { _, _ -> },
                    onSend = {},
                    hint = "",
                )
            }
        }
        compose.onNodeWithText(str(R.string.attach_image)).assertIsDisplayed()
        compose.onNodeWithText(str(R.string.attach_file)).assertIsDisplayed()
        compose.onAllNodes(hasClickAction() and hasAnyAncestor(isPopup()))
            .assertCountEquals(2)
    }
}
