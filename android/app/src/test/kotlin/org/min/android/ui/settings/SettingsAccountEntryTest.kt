// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * Decided 2026-12-07, phone: Settings had two entries doing one thing — the
 * name with the avatar and "Account & identity". One stays: the profile
 * header, which says what is behind it (as in Telegram).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SettingsAccountEntryTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication()

    @Test
    fun one_entry_opens_the_account() {
        var opened = 0
        compose.setContent {
            MinTheme {
                SettingsScreen(
                    onOpenIdentity = { opened++ }, onOpenNet = {},
                    onOpenPrivacy = {}, onOpenInterface = {}, onOpenData = {},
                    onOpenRecoveryBackup = {}, onOpenAbout = {},
                )
            }
        }
        compose.onAllNodesWithText(app.getString(R.string.s_account)).assertCountEquals(0)
        // Control: a sibling row of the same list is found by the same matcher.
        compose.onNodeWithText(app.getString(R.string.s_net)).assertExists()
        // The header says what it opens, and opens it.
        val header = compose.onNode(hasText(app.getString(R.string.s_account_sub)) and hasClickAction(), useUnmergedTree = false)
        header.performClick()
        assertEquals(1, opened)
    }
}
