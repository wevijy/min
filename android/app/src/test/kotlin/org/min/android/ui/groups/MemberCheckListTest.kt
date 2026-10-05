// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.groups

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import androidx.compose.ui.unit.dp
import org.robolectric.RobolectricTestRunner

/**
 * TASK-213: the three group dialogs share one checkbox list now. A tap on
 * a name toggles that person and no one else; a second tap clears it.
 */
@RunWith(RobolectricTestRunner::class)
class MemberCheckListTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun toggled_flips_only_the_given_hash() {
        assertEquals(setOf("a", "b"), setOf("a").toggled("b"))
        assertEquals(setOf("a"), setOf("a", "b").toggled("b"))
    }

    @Test
    fun a_tap_on_a_name_toggles_that_person() {
        var last: Set<String> = emptySet()
        compose.setContent {
            MinTheme {
                var selected by remember { mutableStateOf(setOf<String>()) }
                MemberCheckList(
                    people = listOf("aa" to "Alice", "bb" to "Bob"),
                    selected = selected,
                    onToggle = { selected = selected.toggled(it); last = selected },
                    maxHeight = 280.dp,
                )
            }
        }
        compose.onNodeWithText("Bob").performClick()
        compose.waitForIdle()
        assertEquals(setOf("bb"), last)
        compose.onAllNodes(isToggleable())[0].assertIsOff()
        compose.onAllNodes(isToggleable())[1].assertIsOn()

        compose.onNodeWithText("Bob").performClick()
        compose.waitForIdle()
        assertEquals(emptySet<String>(), last)
    }
}
