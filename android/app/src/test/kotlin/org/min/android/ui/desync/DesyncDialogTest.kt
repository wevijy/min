// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.desync

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/**
 * TASK-556: the desync prompt rises over any screen, so "this contact" says
 * nothing about whom it means; the prompt names the contact.
 */
@RunWith(RobolectricTestRunner::class)
class DesyncDialogTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun desyncDialogNamesPeer() {
        compose.setContent {
            MinTheme { DesyncContent(peerName = PEER, onReset = {}, onLater = {}) }
        }
        compose.waitForIdle()
        assertTrue(
            "the prompt names $PEER",
            compose.onAllNodesWithText(PEER, substring = true).fetchSemanticsNodes().isNotEmpty(),
        )
    }

    private companion object {
        const val PEER = "Konstantin"
    }
}
