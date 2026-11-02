// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-553: a wrong recovery password or phrase is said in the dialog, which
 * stays open with both fields as typed. It used to close before the check,
 * and the user picked the file and typed 24 words again.
 */
@RunWith(RobolectricTestRunner::class)
class RestoreSecretTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private val words = List(24) { "word${it + 1}" }.joinToString(" ")
    private var opened: String? = null
    private var cancelled = false

    private fun show() {
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                RestoreSecretHost(
                    parse = { pass, _ -> if (pass == RIGHT) "backup" else error("wrong secret") },
                    onParsed = { opened = it },
                    onCancel = { cancelled = true },
                )
            }
        }
    }

    private fun submit(pass: String) {
        compose.onNodeWithText(s(R.string.recovery_pw_label)).performTextInput(pass)
        compose.onNodeWithText(s(R.string.backup_mnem_label)).performTextInput(words)
        compose.onNodeWithText(s(R.string.backup_open)).performClick()
        compose.waitForIdle()
    }

    @Test
    fun wrongRestoreSecretKeepsInput() {
        show()
        submit("wrong")
        compose.onNodeWithText(s(R.string.backup_bad)).assertIsDisplayed()
        compose.onNodeWithText(s(R.string.backup_mnem_label)).assertTextContains(words)
        assertEquals("nothing opened", null, opened)
        assertEquals("the dialog did not close", false, cancelled)
    }

    @Test
    fun the_right_secret_opens_the_backup() {
        show()
        submit(RIGHT)
        assertEquals("backup", opened)
    }

    @Test
    fun a_short_phrase_is_refused_in_place() {
        show()
        compose.onNodeWithText(s(R.string.recovery_pw_label)).performTextInput(RIGHT)
        compose.onNodeWithText(s(R.string.backup_mnem_label)).performTextInput("one two three")
        compose.onNodeWithText(s(R.string.backup_open)).performClick()
        compose.waitForIdle()
        compose.onNodeWithText(s(R.string.backup_phrase_24_only)).assertIsDisplayed()
        assertEquals(null, opened)
    }

    private companion object {
        const val RIGHT = "correct horse"
    }
}
