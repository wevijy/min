// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-435, decided 2026-12-07: the onboarding step "you help the network" — a
 * statement with one "Got it", no opt-out (relay has limits in Settings →
 * Network, not a full off). "Got it" ends onboarding and leaves relay on.
 *
 * Not covered here: reaching the step through a real identity creation (no
 * native library on the JVM) — the emulator smoke covers it.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OnboardingRelayTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    @Test
    fun got_it_ends_onboarding_with_relay_on() {
        val vm = OnboardingViewModel(app)
        assertFalse(vm.state.value.relayAnswered)
        vm.acknowledgeRelay()
        assertTrue(vm.state.value.relayAnswered)
        assertTrue(app.relayForwarding)
    }

    @Test
    fun the_step_has_one_button_and_no_opt_out() {
        var taps = 0
        compose.setContent {
            MinTheme {
                androidx.compose.foundation.layout.Column {
                    OnboardingRelayStep()
                    OnboardingRelayButtons(onContinue = { taps++ })
                }
            }
        }
        compose.onNodeWithText(app.getString(R.string.onb_relay_title)).assertExists()
        compose.onNodeWithText(app.getString(R.string.onb_relay_hint)).assertExists()
        // Control for the absence below: the old opt-out text, by its words.
        compose.onNodeWithText("Not now").assertDoesNotExist()
        compose.onNodeWithText(app.getString(R.string.onb_relay_ok)).performClick()
        assertEquals(1, taps)
    }

    /** The screen names the default conditions the user agrees to. */
    @Test
    fun the_question_states_the_conditions() {
        compose.setContent { MinTheme { OnboardingRelayStep() } }
        compose.onNodeWithText(app.getString(R.string.onb_relay_cost, 20)).assertExists()
        compose.onNodeWithText(app.getString(R.string.onb_relay_private)).assertExists()
    }
}
