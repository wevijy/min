// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-453: settings rows cut both lines to one with an ellipsis, so the
 * explanation under a setting could not be read. The subtitle and the title
 * now wrap, and a row that needs one line by meaning
 * (a hash) asks for it explicitly.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // real font metrics: legacy mode never breaks a line
class MinRowWrapTest {

    @get:Rule
    val compose = createComposeRule()

    private val longTitle = "A settings title that is far too long for one line on a narrow screen " +
        "and keeps going well past a second line as well"
    private val longSub = "An explanation under a setting that is far too long for one line " +
        "on a narrow screen and has to wrap so it can be read in full"

    private fun layoutOf(text: String): TextLayoutResult {
        val node = compose.onNodeWithText(text, useUnmergedTree = true).fetchSemanticsNode()
        val results = mutableListOf<TextLayoutResult>()
        node.config.getOrNull(SemanticsActions.GetTextLayoutResult)?.action?.invoke(results)
        return results.single()
    }

    private fun row(subtitleMaxLines: Int? = null) {
        compose.setContent {
            MinTheme {
                Box(Modifier.width(240.dp)) {
                    if (subtitleMaxLines == null) {
                        MinRow(title = longTitle, subtitle = longSub)
                    } else {
                        MinRow(title = longTitle, subtitle = longSub, subtitleMaxLines = subtitleMaxLines)
                    }
                }
            }
        }
    }

    @Test
    fun a_long_subtitle_wraps_and_is_not_cut() {
        row()
        val sub = layoutOf(longSub)
        assertTrue("subtitle took ${sub.lineCount} line(s)", sub.lineCount > 1)
        assertFalse("subtitle is cut", sub.hasVisualOverflow)
    }

    @Test
    fun a_long_title_wraps_and_is_not_cut() {
        row()
        val title = layoutOf(longTitle)
        assertTrue("title took ${title.lineCount} line(s)", title.lineCount > 2)
        assertFalse("title is ellipsized", title.isLineEllipsized(title.lineCount - 1))
    }

    @Test
    fun a_one_line_subtitle_is_asked_for_explicitly() {
        row(subtitleMaxLines = 1)
        assertEquals(1, layoutOf(longSub).lineCount)
    }

    @Test
    fun a_foreign_name_stays_within_its_lines() {
        // A contact or channel name is up to 256 bytes and may hold line breaks.
        val name = "Name\n".repeat(6) + longTitle
        compose.setContent {
            MinTheme {
                Box(Modifier.width(240.dp)) {
                    MinRow(title = name, titleMaxLines = FOREIGN_NAME_MAX_LINES, subtitle = longSub)
                }
            }
        }
        val title = layoutOf(name)
        assertEquals(FOREIGN_NAME_MAX_LINES, title.lineCount)
        assertTrue("a cut name shows no ellipsis", title.isLineEllipsized(title.lineCount - 1))
    }
}
