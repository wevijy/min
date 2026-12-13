// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import androidx.activity.ComponentDialog
import androidx.compose.material3.Text
import androidx.compose.material3.OutlinedTextField
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.applock.PinSetDialog
import org.min.android.ui.backup.SecretDialog
import org.min.android.ui.backup.WipeConfirmDialog
import org.min.android.ui.chat.EditMessageDialog
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.onboarding.OnboardingContent
import org.min.android.ui.onboarding.OnboardingState
import org.min.android.ui.recovery.RecoveryStep
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/**
 * TASK-558: a form says why it cannot go on, and says it is working. The
 * button stays live and the reason appears at the field after a press
 * (`ux-ui/references/forms.md`); a long save shows itself and takes no
 * second press; a dialog with something typed asks before a stray tap
 * throws it away.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class FormsTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun onboardingEmptyNameShowsFieldError() {
        var started = 0
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                var name by remember { mutableStateOf("") }
                OnboardingContent(
                    step = 0,
                    name = name,
                    ui = OnboardingState(),
                    onName = { name = it },
                    onStart = { started++ },
                    onSaved = {},
                    onConnect = {},
                )
            }
        }
        val start = compose.onNode(hasText(s(R.string.onb_start)) and hasClickAction())
        start.assertIsEnabled()
        assertTrue(
            "no error before the press",
            compose.onAllNodesWithText(s(R.string.onb_name_required)).fetchSemanticsNodes().isEmpty(),
        )
        start.performClick()
        compose.waitForIdle()
        assertEquals("an empty name does not start", 0, started)
        assertTrue(
            "the reason is at the field",
            compose.onAllNodesWithText(s(R.string.onb_name_required)).fetchSemanticsNodes().isNotEmpty(),
        )
        // Control: a name goes through, and the reason leaves with the input.
        compose.onNode(hasSetTextAction()).performTextInput("Ann")
        compose.waitForIdle()
        assertTrue(compose.onAllNodesWithText(s(R.string.onb_name_required)).fetchSemanticsNodes().isEmpty())
        start.performClick()
        compose.waitForIdle()
        assertEquals(1, started)
    }

    @Test
    fun pinSaveShowsBusyState() {
        val gate = CompletableDeferred<RecoveryStep>()
        var saves = 0
        var saved = 0
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                PinSetDialog(
                    title = "Set PIN",
                    save = {
                        saves++
                        gate.await()
                    },
                    onSaved = { saved++ },
                    onDismiss = {},
                )
            }
        }
        compose.waitForIdle()
        val fields = compose.onAllNodes(hasSetTextAction()).fetchSemanticsNodes()
        assertEquals("new PIN and its confirmation", 2, fields.size)
        compose.onAllNodes(hasSetTextAction())[0].performTextInput("4826")
        compose.onAllNodes(hasSetTextAction())[1].performTextInput("4826")
        val save = compose.onNode(hasText(s(R.string.applock_save)) and hasClickAction())
        save.performClick()
        compose.waitForIdle()

        assertEquals("the save started", 1, saves)
        assertTrue(
            "the dialog says it is working",
            compose.onAllNodesWithText(s(R.string.form_saving)).fetchSemanticsNodes().isNotEmpty(),
        )
        compose.onNode(hasText(s(R.string.form_saving)) and hasClickAction()).assertIsNotEnabled()
        compose.onNode(hasText(s(R.string.form_saving)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("no second save while the first runs", 1, saves)

        gate.complete(RecoveryStep.Done)
        compose.waitForIdle()
        assertEquals(1, saved)
    }

    @Test
    fun dirtyDialogAsksBeforeDismiss() {
        var dismissed = 0
        val open = mutableStateOf(true)
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                if (!open.value) return@MinTheme
                var text by remember { mutableStateOf("") }
                MinDialog(
                    onDismissRequest = {
                        dismissed++
                        open.value = false
                    },
                    discardGuard = text.isNotEmpty(),
                    title = { Text("Name") },
                    text = { OutlinedTextField(value = text, onValueChange = { text = it }) },
                    confirmButton = { DialogPrimaryButton(onClick = {}) { Text("Create") } },
                    dismissButton = { DialogGhostButton(onClick = { dismissed++ }) { Text("Cancel") } },
                )
            }
        }
        compose.waitForIdle()

        // Control: an empty dialog closes at once.
        systemBack()
        assertEquals("an empty dialog closes on Back", 1, dismissed)
        dismissed = 0
        open.value = true
        compose.waitForIdle()

        compose.onNode(hasSetTextAction()).performTextInput("Hiking club")
        compose.waitForIdle()
        systemBack()
        assertEquals("typed text is not thrown away on Back", 0, dismissed)
        compose.onNodeWithText(s(R.string.form_discard_title)).assertExists()

        compose.onNode(hasText(s(R.string.form_keep_editing)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals(0, dismissed)
        assertTrue(compose.onAllNodesWithText("Hiking club").fetchSemanticsNodes().isNotEmpty())

        systemBack()
        compose.onNode(hasText(s(R.string.form_discard)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("Discard closes it", 1, dismissed)
    }

    /**
     * TASK-719 (design audit №3, №4): two dialogs threw typed input away on
     * a swipe, a tap outside or Back — the password and 24 words of a backup
     * restore, and the edit of a message. Each now asks first; each closes
     * at once while nothing is typed or changed (the live control).
     */
    @Test
    fun design_audit_p1_inputs_survive_dismiss() {
        var dismissed = 0
        val which = mutableStateOf<String?>("secret")
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                when (which.value) {
                    "secret" -> SecretDialog(
                        error = null,
                        checking = false,
                        onSubmit = { _, _ -> },
                        onDismiss = {
                            dismissed++
                            which.value = null
                        },
                    )
                    "edit" -> {
                        var text by remember { mutableStateOf("meet at noon") }
                        EditMessageDialog(
                            original = "meet at noon",
                            text = text,
                            onText = { text = it },
                            onSave = {},
                            onDismiss = {
                                dismissed++
                                which.value = null
                            },
                        )
                    }
                }
            }
        }
        compose.waitForIdle()

        // №3, control: the restore dialog with nothing typed closes on Back.
        systemBack()
        assertEquals("an empty restore dialog closes on Back", 1, dismissed)
        dismissed = 0
        which.value = "secret"
        compose.waitForIdle()
        compose.onAllNodes(hasSetTextAction())[0].performTextInput("correct horse")
        compose.waitForIdle()
        systemBack()
        assertEquals("the typed password is not thrown away on Back", 0, dismissed)
        compose.onNodeWithText(s(R.string.form_discard_title)).assertExists()
        compose.onNode(hasText(s(R.string.form_discard)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("Discard closes it", 1, dismissed)

        // №4, control: the edit dialog with the text unchanged closes on Back.
        dismissed = 0
        which.value = "edit"
        compose.waitForIdle()
        systemBack()
        assertEquals("an unchanged edit closes on Back", 1, dismissed)
        dismissed = 0
        which.value = "edit"
        compose.waitForIdle()
        compose.onNode(hasSetTextAction()).performTextInput(" sharp")
        compose.waitForIdle()
        systemBack()
        assertEquals("the changed edit is not thrown away on Back", 0, dismissed)
        compose.onNodeWithText(s(R.string.form_discard_title)).assertExists()
    }

    /**
     * TASK-719 (design audit №14): the word that confirms the wipe counts
     * in any case; typed in lower case it left a grey button and no reason.
     */
    @Test
    fun design_audit_wipe_word_counts_in_any_case() {
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                WipeConfirmDialog(onConfirm = {}, onDismiss = {})
            }
        }
        compose.waitForIdle()
        val confirm = compose.onNode(hasText(s(R.string.backup_wipe_confirm)) and hasClickAction())
        confirm.assertIsNotEnabled()
        compose.onNode(hasSetTextAction()).performTextInput(s(R.string.backup_wipe_token).lowercase())
        compose.waitForIdle()
        confirm.assertIsEnabled()
    }

    /** Back in the topmost sheet window: the sheet has its own dispatcher. */
    private fun systemBack() {
        val shown = ShadowDialog.getShownDialogs().filter { it.isShowing }
        assertTrue("a sheet window is on screen", shown.isNotEmpty())
        compose.runOnUiThread { (shown.last() as ComponentDialog).onBackPressedDispatcher.onBackPressed() }
        compose.waitForIdle()
    }
}
