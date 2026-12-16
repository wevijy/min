// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.settings.PhraseCheckCard
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-561: the first screen leads to a restore without creating an
 * account; the phrase is checked by three words, and a check put off stays
 * as a reminder in Settings; Back on the phrase step goes back instead of
 * doing nothing.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class OnboardingFlowTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun s(id: Int, vararg args: Any) = app.getString(id, *args)

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    private val phrase = (1..24).joinToString(" ") { "word$it" }

    /** TASK-804: the explainer's "Choose the file" starts the restore; Back returns to the name. */
    @Test
    fun onboardingOffersRestoreFromBackup() {
        var restores = 0
        var starts = 0
        compose.setContent {
            MinTheme {
                OnboardingContent(
                    step = OnboardingStep.RESTORE, name = "", ui = OnboardingState(),
                    onName = {}, onStart = { starts++ }, onSaved = {}, onConnect = {},
                    onRestore = { restores++ },
                )
            }
        }
        assertTrue("it says what the file is", shown(s(R.string.onb_restore_file)))
        assertTrue("where it lives", shown(s(R.string.onb_restore_where)))
        assertTrue("and what opens it", shown(s(R.string.onb_restore_opens)))
        compose.onNode(hasText(s(R.string.onb_restore_pick)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("the restore starts", 1, restores)
        assertEquals("and no account is created", 0, starts)
        assertEquals(OnboardingStep.NAME, onboardingBackTarget(OnboardingStep.RESTORE))
    }

    @Test
    fun phraseCheckRejectsWrongWord() {
        val words = phrase.split(" ")
        val check = PhraseCheckState(words, positions = listOf(1, 7, 15))
        var passed = 0
        compose.setContent {
            MinTheme {
                OnboardingContent(
                    step = OnboardingStep.CHECK, name = "Ann",
                    ui = OnboardingState(done = true, mnemonic = phrase),
                    onName = {}, onStart = {}, onSaved = {}, onConnect = {},
                    check = check, onCheckPassed = { passed++ },
                )
            }
        }
        val fields = compose.onAllNodes(hasSetTextAction())
        fields[0].performTextInput("word2")
        fields[1].performTextInput("wrong")
        fields[2].performTextInput("Word16") // a capital from the keyboard is not a mistake
        val ok = compose.onNode(hasText(s(R.string.onb_check_ok)) and hasClickAction())
        ok.performClick()
        compose.waitForIdle()
        assertEquals("a wrong word does not pass", 0, passed)
        assertTrue("it says which word", shown(s(R.string.onb_check_wrong, 8)))
        assertFalse("and only that one", shown(s(R.string.onb_check_wrong, 2)))

        // Control: the right word passes.
        compose.runOnUiThread { check.answer(1, "word8") }
        ok.performClick()
        compose.waitForIdle()
        assertEquals(1, passed)
    }

    @Test
    fun deferredPhraseCheckShowsReminder() {
        // Set when the account is created (OnboardingScreen); "Check later" leaves it.
        val prefsFlag = PhraseCheckFlag(MinApp.from(app).prefs)
        prefsFlag.pending = true
        var later = 0
        val step = mutableIntStateOf(OnboardingStep.CHECK)
        compose.setContent {
            MinTheme {
                if (step.intValue == OnboardingStep.CHECK) {
                    OnboardingContent(
                        step = OnboardingStep.CHECK, name = "Ann",
                        ui = OnboardingState(done = true, mnemonic = phrase),
                        onName = {}, onStart = {}, onSaved = {}, onConnect = {},
                        check = PhraseCheckState.of(phrase),
                        onCheckLater = {
                            later++
                            step.intValue = OnboardingStep.CONNECT
                        },
                    )
                } else {
                    // TASK-720: the hub reads the flag as it enters composition
                    // and hands the card what it read.
                    val pending = remember { PhraseCheckFlag(MinApp.from(app).prefs).pending }
                    PhraseCheckCard(pending = pending, onOpen = {})
                }
            }
        }
        compose.onNode(hasText(s(R.string.onb_check_later)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals(1, later)
        assertTrue("put off: the reminder is in Settings", shown(s(R.string.phrase_check_reminder)))

        // Control: once a check passed, the reminder is gone.
        prefsFlag.pending = false
        step.intValue = OnboardingStep.CHECK
        compose.waitForIdle()
        step.intValue = OnboardingStep.CONNECT
        compose.waitForIdle()
        assertFalse(shown(s(R.string.phrase_check_reminder)))
    }

    @Test
    fun onboardingBackFromPhraseStep() {
        lateinit var dispatcher: OnBackPressedDispatcher
        var starts = 0
        compose.setContent {
            MinTheme {
                dispatcher = LocalOnBackPressedDispatcherOwner.current!!.onBackPressedDispatcher
                var step by remember { mutableIntStateOf(OnboardingStep.PHRASE) }
                OnboardingContent(
                    step = step, name = "Ann",
                    ui = OnboardingState(done = true, mnemonic = phrase),
                    onName = {}, onStart = { starts++; step = OnboardingStep.CONNECT }, onSaved = {}, onConnect = {},
                    onStep = { step = it },
                )
            }
        }
        compose.waitForIdle()
        assertTrue("on the phrase step", shown(s(R.string.onb_backup_title)))
        assertTrue("Back is taken by onboarding, not swallowed by nothing", dispatcher.hasEnabledCallbacks())
        // TASK-690: the phrase comes after screen 2, so Back leads there first.
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        assertTrue("back on screen 2", shown(s(R.string.onb_connect_title)))
        assertFalse("the phrase is gone from screen", shown(s(R.string.onb_backup_title)))
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
        assertTrue("back on the name step", shown(s(R.string.onb_name_fixed)))
        // The account exists: the button goes forward and creates nothing new.
        compose.onNode(hasText(s(R.string.onb_next)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertTrue(shown(s(R.string.onb_connect_title)))
        assertEquals(1, starts)
    }
}
