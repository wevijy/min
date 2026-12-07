// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import android.os.Looper
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.node.NodeConfig
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-435: the onboarding question "help the network?" — each button gives
 * its own answer, and the answer lands in the relay toggle of Settings →
 * Network and in the `config.toml` the node's first start reads.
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

    private fun answer(vm: OnboardingViewModel, want: Boolean) {
        vm.answerRelay(want)
        val deadline = System.currentTimeMillis() + 5_000
        while (!vm.state.value.relayAnswered && System.currentTimeMillis() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(10)
        }
        assertTrue("answer never landed: ${vm.state.value}", vm.state.value.relayAnswered)
    }

    private fun configToml(): String = File(app.filesDir, NodeConfig.FILE_NAME).readText()

    @Test
    fun yes_turns_relay_on_and_writes_it_for_the_node() {
        // Control: start from "off" (TASK-579 made "on" the default), so an on
        // below is the answer, not the default.
        app.relayForwarding = false
        assertEquals("", configToml())
        answer(OnboardingViewModel(app), want = true)
        assertTrue(app.relayForwarding)
        assertEquals("[transport]\nmode = \"on\"\n", configToml())
    }

    @Test
    fun not_now_keeps_relay_off() {
        // Control: start from "on", so an off below is the answer, not the default.
        app.relayForwarding = true
        assertEquals("[transport]\nmode = \"on\"\n", configToml())
        answer(OnboardingViewModel(app), want = false)
        assertFalse(app.relayForwarding)
        assertEquals("", configToml())
    }

    @Test
    fun each_button_gives_its_own_answer() {
        val answers = mutableListOf<Boolean>()
        compose.setContent {
            MinTheme {
                androidx.compose.foundation.layout.Column {
                    OnboardingRelayStep()
                    OnboardingRelayButtons(onAnswer = { answers += it })
                }
            }
        }
        compose.onNodeWithText(app.getString(R.string.onb_relay_title)).assertExists()
        compose.onNodeWithText(app.getString(R.string.onb_relay_yes)).performClick()
        compose.onNodeWithText(app.getString(R.string.onb_relay_no)).performClick()
        assertEquals(listOf(true, false), answers)
    }

    /** The screen names the default conditions the user agrees to. */
    @Test
    fun the_question_states_the_conditions() {
        compose.setContent { MinTheme { OnboardingRelayStep() } }
        compose.onNodeWithText(app.getString(R.string.onb_relay_cost, 20)).assertExists()
        compose.onNodeWithText(app.getString(R.string.onb_relay_private)).assertExists()
    }
}
