// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.onboarding.OnboardingContent
import org.min.android.ui.onboarding.OnboardingState
import org.min.android.ui.onboarding.OnboardingStep
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.NameRefusal

/**
 * TASK-731 AC#1: the core refuses names like «x-files» or «my-journal»
 * (`identity_name_refusal`, the rule `identity_create` and
 * `identity_rename` apply). Onboarding and the rename dialog say why while
 * the name is typed, before «Create» or «Save»; a press on a refused name
 * does nothing. The JVM has no `libmin_ffi`, so the rule is a stand-in that
 * answers as the core does for these names; the core's own answers are
 * `a_refused_name_is_given_its_reason` in `min-ffi`. A plain name is the
 * control: no reason, and the press goes through.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class NameRefusalTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication()

    private val core = mapOf<String, NameRefusal>(
        "x-files" to NameRefusal.ReservedEnding("-files"),
        "my-journal" to NameRefusal.ReservedEnding("-journal"),
        "logs" to NameRefusal.AppFile,
    )
    private val asked = mutableListOf<String>()
    private val rule: (String) -> NameRefusal? = { name -> synchronized(asked) { asked += name }; core[name] }

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    private fun waitShown(text: String) = compose.waitUntil(timeoutMillis = 5_000) { shown(text) }

    private fun retype(text: String) {
        val field = compose.onNode(hasSetTextAction())
        field.performTextClearance()
        field.performTextInput(text)
    }

    @Test
    fun a_refused_name_says_why() {
        var surface by mutableStateOf(ONBOARDING)
        var started = 0
        val saved = mutableListOf<String>()
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                if (surface == ONBOARDING) {
                    var name by remember { mutableStateOf("") }
                    OnboardingContent(
                        step = OnboardingStep.NAME,
                        name = name,
                        ui = OnboardingState(),
                        onName = { name = it },
                        onStart = { started++ },
                        onSaved = {},
                        onConnect = {},
                        nameRule = rule,
                    )
                } else {
                    EditNameDialog(
                        currentName = "Ann",
                        renameState = RenameUi.Idle,
                        onSave = { saved += it },
                        onDismiss = {},
                        nameRule = rule,
                    )
                }
            }
        }
        val files = app.getString(R.string.name_refused_ending, "-files")
        val journal = app.getString(R.string.name_refused_ending, "-journal")
        val appFile = app.getString(R.string.name_refused_app_file)

        // Onboarding: the reason is at the field before any press.
        retype("x-files")
        waitShown(files)
        val start = compose.onNode(hasText(app.getString(R.string.onb_start)) and hasClickAction())
        start.performClick()
        compose.waitForIdle()
        assertEquals("a refused name does not start", 0, started)
        retype(" logs ")
        waitShown(appFile)
        assertEquals("the rule is asked the trimmed name", "logs", synchronized(asked) { asked.last() })
        // Control: a plain name has no reason and goes through.
        retype("Ann")
        compose.waitUntil(timeoutMillis = 5_000) { !shown(appFile) && !shown(files) }
        start.performClick()
        compose.waitForIdle()
        assertEquals("a plain name starts", 1, started)

        // Rename: the same, in the dialog.
        surface = RENAME
        compose.waitForIdle()
        retype("my-journal")
        waitShown(journal)
        val save = compose.onNode(hasText(app.getString(R.string.id_save)) and hasClickAction())
        save.performClick()
        compose.waitForIdle()
        assertEquals("a refused new name is not saved", emptyList<String>(), saved)
        retype("Ann B")
        compose.waitUntil(timeoutMillis = 5_000) { !shown(journal) }
        save.performClick()
        compose.waitForIdle()
        assertEquals("control: a plain new name is saved", listOf("Ann B"), saved)
    }

    private companion object {
        const val ONBOARDING = 0
        const val RENAME = 1
    }
}
