// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.ComposeContentTestRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

/**
 * TASK-453: text checks for a narrow screen with a large font. Not
 * `hasVisualOverflow`: for a line narrower than its constraint it compares the
 * text's own width with the paragraph's and reads true.
 */

/** The large font of TASK-453 AC#2. */
const val LARGE_FONT_SCALE = 1.3f

/** [content] under the system font scale [fontScale]. */
@Composable
fun WithFontScale(fontScale: Float, content: @Composable () -> Unit) {
    val base = LocalDensity.current
    CompositionLocalProvider(LocalDensity provides Density(base.density, fontScale), content = content)
}

/** The layout of [text]; [within] picks the one inside a node when a screen shows the words twice. */
fun ComposeContentTestRule.layoutOf(text: String, within: SemanticsMatcher? = null): TextLayoutResult {
    val found = if (within == null) {
        onNodeWithText(text, useUnmergedTree = true)
    } else {
        onNode(hasText(text) and hasAnyAncestor(within), useUnmergedTree = true)
    }
    val node = found.fetchSemanticsNode()
    val results = mutableListOf<TextLayoutResult>()
    node.config.getOrNull(SemanticsActions.GetTextLayoutResult)?.action?.invoke(results)
    return results.single()
}

/** All of [text] is laid out, none of it ellipsized, and no word is split across lines. */
fun ComposeContentTestRule.assertWholeText(text: String, within: SemanticsMatcher? = null) {
    val layout = layoutOf(text, within)
    val last = layout.lineCount - 1
    assertEquals("«$text» is cut", text.length, layout.getLineEnd(last))
    assertFalse("«$text» is ellipsized", layout.isLineEllipsized(last))
    for (line in 1..last) {
        val start = layout.getLineStart(line)
        assertTrue(
            "line $line of «$text» starts inside a word at $start (${layout.lineCount} lines)",
            text[start - 1].isWhitespace(),
        )
    }
}
