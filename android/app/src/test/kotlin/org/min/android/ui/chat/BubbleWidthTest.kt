// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.width
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-190: every bubble was 78 % of the screen wide, so "OK" took as much
 * room as a paragraph. A bubble is as wide as its content, up to 78 %.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class BubbleWidthTest {

    @get:Rule
    val compose = createComposeRule()

    // Under the 320 dp Robolectric default screen, so the Box really is this wide.
    private val screen = 300.dp

    /** Width of the bubble holding [text]; the menu click merges the bubble into one node. */
    private fun bubbleWidth(text: String): Dp {
        compose.setContent {
            MinTheme {
                Box(Modifier.width(screen)) {
                    Bubble(ChatMsg("1", mine = true, text = text, timeMs = 0L), onReply = {})
                }
            }
        }
        return compose.onNodeWithText(text).getUnclippedBoundsInRoot().width
    }

    @Test
    fun short_message_gets_a_short_bubble() {
        val width = bubbleWidth("Ок")
        assertTrue("bubble is $width of $screen", width < screen / 2)
    }

    @Test
    fun long_message_stays_within_the_cap() {
        val width = bubbleWidth("Да, в соседнем подъезде. Сообщение дойдёт даже без интернета — через соседние телефоны.")
        // 16 dp row padding on each side, then 78 % of what is left.
        val cap = (screen - 32.dp) * 0.78f
        assertTrue("bubble is $width, cap $cap", width <= cap + 1.dp && width > cap / 2)
    }
}
