// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-563: "Delete all data" sits at the bottom of the settings hub and
 * erases only after the confirmation; cancelling erases nothing.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class SettingsDeleteAllTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun s(id: Int) = app.getString(id)

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    @Test
    fun settingsDeleteAllDataErasesAfterConfirm() {
        var wipes = 0
        compose.setContent {
            MinTheme {
                SettingsScreen(
                    current = "settings", onTab = {}, onOpenIdentity = {}, onOpenNet = {},
                    onOpenPrivacy = {}, onOpenInterface = {}, onOpenData = {},
                    onOpenRecoveryBackup = {}, onOpenAbout = {},
                    wipeAll = {
                        wipes++
                        true
                    },
                )
            }
        }
        val row = compose.onNode(hasText(s(R.string.s_delete_all)) and hasClickAction())
        row.performScrollTo().performClick()
        compose.waitForIdle()
        assertTrue("it asks first", shown(s(R.string.wipe_all_title)))
        assertEquals("and erases nothing yet", 0, wipes)

        // Control: cancelling erases nothing.
        compose.onNode(hasText(app.getString(android.R.string.cancel)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals(0, wipes)

        row.performScrollTo().performClick()
        compose.waitForIdle()
        compose.onNode(hasText(s(R.string.wipe_all_confirm)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("the confirmation erases", 1, wipes)
    }
}
