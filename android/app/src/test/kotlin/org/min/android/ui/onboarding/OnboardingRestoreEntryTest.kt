// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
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
 * TASK-804 (decided 2026-12-16): "I already have an account" no longer throws
 * a person into the file manager — a screen first says what the file is,
 * where it usually lives and what opens it; and screen 2 asks nothing about
 * the internet until TASK-659 gives that answer something to do.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class OnboardingRestoreEntryTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun count(text: String): Int = compose.onAllNodes(hasText(text, substring = true)).fetchSemanticsNodes().size

    @Test
    fun have_account_opens_the_restore_explainer_first() {
        var restores = 0
        var starts = 0
        val steps = mutableListOf<Int>()
        compose.setContent {
            MinTheme {
                OnboardingContent(
                    step = OnboardingStep.NAME, name = "", ui = OnboardingState(),
                    onName = {}, onStart = { starts++ }, onSaved = {}, onConnect = {},
                    onRestore = { restores++ }, onStep = { steps += it },
                )
            }
        }
        compose.onNode(hasText(app.getString(R.string.onb_restore)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("no file manager yet", 0, restores)
        assertEquals("one step on, to the explainer", 1, steps.size)
        assertEquals("and no account is created", 0, starts)
    }

    @Test
    fun onboarding_has_no_internet_choice() {
        var connects = 0
        compose.setContent {
            MinTheme {
                OnboardingContent(
                    step = OnboardingStep.CONNECT, name = "Ann",
                    ui = OnboardingState(done = true, mnemonic = "w1 w2"),
                    onName = {}, onStart = {}, onSaved = {}, onConnect = { connects++ },
                )
            }
        }
        // Control: the probe reads screen 2 — its title is found.
        assertEquals(1, count(app.getString(R.string.onb_connect_title)))
        assertEquals("no «Nearby only»", 0, count("Nearby only"))
        // TASK-659: the screen tells of the internet, it does not ask about it.
        compose.onAllNodes(hasText("internet", substring = true) and hasClickAction()).assertCountEquals(0)
        compose.onAllNodes(hasText("internet", substring = true)).assertCountEquals(1)
        compose.onNode(hasText(app.getString(R.string.onb_connect_next)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("it goes on without an internet answer", 1, connects)
    }
}
