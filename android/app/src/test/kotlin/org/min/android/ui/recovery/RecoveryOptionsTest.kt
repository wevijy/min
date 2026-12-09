// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.recovery

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-549: with no recovery password yet, the screen says in plain words what
 * the password is for and puts "Set recovery password" in view as its one
 * action. It used to show a settings row whose subtitle and footer were about
 * "Log out", an action that does not exist before a password is set.
 */
@RunWith(RobolectricTestRunner::class)
class RecoveryOptionsTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun without_a_password_the_first_action_is_named_and_in_view() {
        var set = 0
        compose.setContent { MinTheme { RecoveryOptions(isSet = false, onSet = { set++ }) } }
        compose.onNodeWithText(str(R.string.recovery_intro_title)).assertIsDisplayed()
        compose.onNodeWithText(str(R.string.recovery_intro_body)).assertIsDisplayed()
        compose.onNodeWithText(str(R.string.recovery_set))
            .assertIsDisplayed()
            .assertHasClickAction()
            .performClick()
        assertEquals(1, set)
        // Nothing about logging out before there is a password to log out with.
        compose.onAllNodesWithText(str(R.string.recovery_logout)).assertCountEquals(0)
        compose.onAllNodesWithText(str(R.string.recovery_footer)).assertCountEquals(0)
    }

    @Test
    fun with_a_password_change_is_offered_and_log_out_lives_on_account() {
        var set = 0
        compose.setContent { MinTheme { RecoveryOptions(isSet = true, onSet = { set++ }) } }
        compose.onNodeWithText(str(R.string.recovery_change)).assertHasClickAction().performClick()
        assertEquals(1, set)
        // TASK-674 (1.1): "Log out" is one row, on Account; it opens this screen
        // with the confirmation up, so no second row repeats it here.
        compose.onAllNodesWithText(str(R.string.recovery_logout)).assertCountEquals(0)
        compose.onNodeWithText(str(R.string.recovery_footer)).assertIsDisplayed()
        compose.onAllNodesWithText(str(R.string.recovery_intro_title)).assertCountEquals(0)
    }

    /**
     * TASK-675 (1): the footer under "Change account password" began with
     * "«Log out» blocks access…", a button this screen no longer has.
     */
    @Test
    fun the_footer_names_no_log_out_button() = assertFooterNamesNoLogOut()

    @Test
    @Config(qualifiers = "ru")
    fun the_russian_footer_names_no_log_out_button() = assertFooterNamesNoLogOut()

    private fun assertFooterNamesNoLogOut() {
        val footer = str(R.string.recovery_footer)
        val button = str(R.string.recovery_logout_confirm)
        assertFalse("«$footer» names «$button»", footer.contains(button, ignoreCase = true))
    }
}
