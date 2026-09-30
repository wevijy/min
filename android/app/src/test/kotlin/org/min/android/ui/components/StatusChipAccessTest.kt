// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.click
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-190: the network chip under "Chats" is a button about 22 dp tall,
 * and its "Local" label was accent on a faint accent wash, 3.0:1 in the
 * light theme. It is announced as a button, takes a tap within the 48 dp
 * target, and its label reads at AA contrast in every state and theme.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // real font metrics: legacy mode makes the chip 41 dp tall
class StatusChipAccessTest {

    @get:Rule
    val compose = createComposeRule()

    private fun contrast(a: Color, b: Color): Float {
        val (hi, lo) = listOf(a.luminance(), b.luminance()).sortedDescending()
        return (hi + 0.05f) / (lo + 0.05f)
    }

    @Test
    fun label_reads_at_aa_contrast() {
        val seen = mutableListOf<Triple<String, Color, Color>>()
        compose.setContent {
            for (dark in listOf(false, true)) {
                MinTheme(useDarkTheme = dark) {
                    for (state in NetState.entries) {
                        val colors = statusChipColors(state)
                        seen += Triple("$state dark=$dark", colors.label, colors.background)
                    }
                }
            }
        }
        compose.waitForIdle()
        assertEquals(6, seen.size)
        for ((name, label, background) in seen) {
            val ratio = contrast(label, background)
            assertTrue("$name: $ratio", ratio >= 4.5f)
        }
    }

    @Test
    fun chip_is_a_button_with_a_48dp_target() {
        var taps = 0
        compose.setContent {
            MinTheme {
                Box(Modifier.padding(40.dp)) { StatusChip(peerCount = 2, onClick = { taps++ }) }
            }
        }
        compose.onAllNodes(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
            .assertCountEquals(1)
        val label = RuntimeEnvironment.getApplication().getString(R.string.status_local, 2)
        val chip = compose.onNodeWithText(label).getUnclippedBoundsInRoot()
        assertTrue("premise: the chip is under 48 dp tall (${chip.bottom - chip.top})", chip.bottom - chip.top < 40.dp)
        // A tap 8 dp above the visible chip, still inside the 48 dp target.
        val x = with(compose.density) { ((chip.left + chip.right) / 2).toPx() }
        val y = with(compose.density) { (chip.top - 8.dp).toPx() }
        compose.onRoot().performTouchInput { click(Offset(x, y)) }
        assertEquals(1, taps)
    }
}
