// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.input.pointer.PointerKeyboardModifiers
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.WindowInfo
import androidx.compose.ui.test.junit4.v2.createComposeRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * TASK-578: back from the system's battery question, the row said the old
 * state until the next tap. The question is a dialog over Min: it can close
 * with Min never paused, and then only the window's focus says it is gone.
 */
@RunWith(RobolectricTestRunner::class)
class BatteryRowRereadTest {

    @get:Rule
    val compose = createComposeRule()

    private class Window : WindowInfo {
        var focus by mutableStateOf(true)
        override val isWindowFocused: Boolean get() = focus
        override val keyboardModifiers: PointerKeyboardModifiers get() = PointerKeyboardModifiers(0)
    }

    @Test
    fun battery_row_refreshes_on_resume() {
        val window = Window()
        var system = false
        var shown: Boolean? = null
        compose.setContent {
            CompositionLocalProvider(LocalWindowInfo provides window) {
                shown = rememberReread { system }
            }
        }
        compose.waitForIdle()
        assertEquals("control: the first read", false, shown)

        window.focus = false // the system question opens over Min
        compose.waitForIdle()
        system = true // "Allow"
        window.focus = true // the question closes; Min was never paused
        compose.waitForIdle()
        assertEquals("the row is read again when the question closes", true, shown)
    }
}
