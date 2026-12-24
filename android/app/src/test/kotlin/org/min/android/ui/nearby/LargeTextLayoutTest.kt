// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.RequestRow
import org.min.android.ui.contacts.CardShowPane
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Phone run 2026-12-25 (Pixel 6a, Russian, 375 dp wide, text at 1.3): "Block"
 * of a request stood as a column of letters, and "One-time link" broke in the
 * middle of a word. No word of these buttons may break.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "ru-w375dp-h800dp")
class LargeTextLayoutTest {

    @get:Rule
    val compose = createComposeRule()

    private val res get() = RuntimeEnvironment.getApplication().resources

    private fun show(content: @Composable () -> Unit) = compose.setContent {
        val base = LocalDensity.current
        CompositionLocalProvider(LocalDensity provides Density(base.density, fontScale = 1.3f)) {
            MinTheme { content() }
        }
    }

    /** [text] itself, or [text] with the places where a line ends inside a word. */
    private fun drawn(text: String): String {
        val results = mutableListOf<TextLayoutResult>()
        val node = compose.onNodeWithText(text, useUnmergedTree = true).fetchSemanticsNode()
        node.config[SemanticsActions.GetTextLayoutResult].action!!(results)
        val layout = results.single()
        val breaks = (0 until layout.lineCount - 1).map { layout.getLineEnd(it) }
            .filter { text[it - 1].isLetter() && text[it].isLetter() }
        return if (breaks.isEmpty()) text else "$text, broken at $breaks"
    }

    @Test
    fun request_buttons_keep_their_words_whole() {
        show {
            RequestsSection(
                rows = listOf(RequestRow("b0b0".repeat(12), "Mn", "")),
                onAccept = {},
                onDecline = {},
                onBlock = {},
                undoHost = remember { SnackbarHostState() },
            )
        }
        for (id in listOf(R.string.request_accept, R.string.request_decline, R.string.request_block)) {
            assertEquals(res.getString(id), drawn(res.getString(id)))
        }
    }

    @Test
    fun card_buttons_keep_their_words_whole() {
        // 20 dp: the margins of the card sheet on each side.
        show { Column(Modifier.padding(horizontal = 20.dp)) { CardShowPane(frames = null, me = null, notice = null, onTap = {}, onLink = {}) } }
        for (id in listOf(R.string.card_tap, R.string.card_link, R.string.card_link_detail)) {
            assertEquals(res.getString(id), drawn(res.getString(id)))
        }
    }
}
