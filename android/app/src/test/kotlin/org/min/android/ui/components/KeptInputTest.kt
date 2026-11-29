// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createComposeRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * TASK-633 п.9: a rotation closed "Add node" and "Edit message" with what
 * was typed in them — both lived in `remember`, which a recreated activity
 * starts afresh. The restore here rebuilds the composition the same way;
 * the plain `remember` beside it is the live control that loses its value.
 */
@RunWith(RobolectricTestRunner::class)
class KeptInputTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun a_dialog_and_its_text_outlive_a_rotation() {
        val restore = StateRestorationTester(compose)
        lateinit var kept: KeptInput
        var plain: (() -> String)? = null
        var setPlain: ((String) -> Unit)? = null
        restore.setContent {
            kept = rememberKeptInput("add-node")
            var p by remember { mutableStateOf("") }
            plain = { p }
            setPlain = { p = it }
        }
        compose.runOnIdle {
            kept.open = true
            kept.text = "node.example.org:4242"
            kept.target = "m1"
            setPlain!!("node.example.org:4242")
        }

        restore.emulateSavedInstanceStateRestore()

        compose.runOnIdle {
            assertEquals("control: a plain remember starts afresh", "", plain!!())
            assertEquals(Triple(true, "node.example.org:4242", "m1"), Triple(kept.open, kept.text, kept.target))
            kept.clear()
            assertEquals(Triple(false, null, null), Triple(kept.open, kept.text, kept.target))
        }
    }
}
