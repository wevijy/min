// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.onboarding.BackupMadeFlag
import org.min.android.ui.onboarding.PhraseCheckFlag
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/** TASK-925: Settings remind of the backup file after the phrase is checked and until a copy is made. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class BackupReminderTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication()
    private val title get() = app.getString(R.string.backup_card_title)
    private var opened = 0

    private fun show(phrasePending: Boolean, backupMade: Boolean) {
        val prefs = MinApp.from(app).prefs
        PhraseCheckFlag(prefs).pending = phrasePending
        BackupMadeFlag(prefs).made = backupMade
        compose.setContent {
            MinTheme {
                SettingsScreen(
                    onOpenIdentity = {}, onOpenNet = {}, onOpenPrivacy = {}, onOpenInterface = {}, onOpenData = {},
                    onCheckPhrase = {}, onOpenAbout = {}, onOpenBackup = { opened++ },
                )
            }
        }
        // Control: the hub itself is on screen.
        compose.onNodeWithText(app.getString(R.string.s_net)).assertExists()
    }

    @Test
    fun a_checked_phrase_without_a_copy_reminds_of_the_backup() {
        show(phrasePending = false, backupMade = false)
        compose.onNodeWithText(title).assertExists()
        compose.onNodeWithText(app.getString(R.string.backup_make)).performClick()
        assertEquals(1, opened)
    }

    @Test
    fun an_unchecked_phrase_comes_first() {
        show(phrasePending = true, backupMade = false)
        compose.onNodeWithText(title).assertDoesNotExist()
    }

    @Test
    fun a_made_copy_ends_the_reminder() {
        show(phrasePending = false, backupMade = true)
        compose.onNodeWithText(title).assertDoesNotExist()
    }
}
