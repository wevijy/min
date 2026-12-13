// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.navigation.NavHostController
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-721: the account exists from the name step on (`isOnboarded` turns
 * true there), while onboarding goes on — the network question, the
 * permissions, the phrase. Field (emulator, API 35): back from the system
 * permission dialog the graph was rebuilt with "Chats" as its start, the
 * back stack reset there, and onboarding's own end — the one that starts
 * `MinService` — never ran: no service, no phrase step.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class OnboardingStaysOnScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val onboarded = mutableStateOf(false)
    private val locked = mutableStateOf(false)
    private var onboardedCalls = 0
    private lateinit var nav: NavHostController

    private fun show() {
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                GatedApp(gate = if (locked.value) ({}) else null) { controller ->
                    nav = controller
                    MinNavGraph(
                        isOnboarded = onboarded.value,
                        onOnboarded = { onboardedCalls++ },
                        navController = controller,
                    )
                }
            }
        }
        compose.waitForIdle()
    }

    private fun route() = nav.currentDestination?.route

    @Test
    fun the_account_created_mid_onboarding_keeps_the_onboarding_on_screen() {
        show()
        assertEquals(Routes.ONBOARDING, route())

        // The name step created the account; the screen recomposes after a dialog.
        compose.runOnUiThread { onboarded.value = true }
        compose.waitForIdle()

        assertEquals("only onboarding's own end leaves it", Routes.ONBOARDING, route())
        assertEquals("and nothing claimed that end", 0, onboardedCalls)
    }

    @Test
    fun a_gate_over_the_onboarding_brings_it_back_as_it_was() {
        show()
        compose.runOnUiThread {
            onboarded.value = true
            locked.value = true
        }
        compose.waitForIdle()
        compose.runOnUiThread { locked.value = false }
        compose.waitForIdle()

        assertEquals(Routes.ONBOARDING, route())
    }
}
