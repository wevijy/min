// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.DpRect
import androidx.compose.ui.unit.dp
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
 * TASK-190: the status line and the reactions sit next to the message text,
 * never on top of it — including a failed message at font scale 1.3.
 *
 * Bounds are the text's layout box, so this is the conservative form of the
 * check: disjoint boxes cannot draw over each other. Native graphics, so the
 * text is measured with a real font rather than the legacy stub.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class BubbleOverlapTest {

    @get:Rule
    val compose = createComposeRule()

    private val text = "Да, в соседнем подъезде. Сообщение дойдёт даже без интернета — через соседние телефоны."

    private fun DpRect.intersects(other: DpRect): Boolean =
        left < other.right && other.left < right && top < other.bottom && other.top < bottom

    private fun bounds(label: String): DpRect =
        compose.onNodeWithText(label, useUnmergedTree = true).getUnclippedBoundsInRoot()

    @Test
    fun failed_status_and_reactions_do_not_cover_the_text() {
        val failed = RuntimeEnvironment.getApplication().getString(R.string.msg_status_failed)
        compose.setContent {
            val base = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(base.density, fontScale = 1.3f)) {
                MinTheme {
                    Box(Modifier.width(360.dp)) {
                    Bubble(
                        ChatMsg(
                            "1",
                            mine = true,
                            text = text,
                            timeMs = 0L,
                            status = MsgStatus.FAILED,
                            reactionMineEmoji = "👍",
                            reactionTheirsEmoji = "🔥",
                        ),
                        onRetry = {},
                    )
                    }
                }
            }
        }
        val body = bounds(text)
        val overlaps = listOf(failed, "👍", "🔥").map { it to bounds(it) }
            .filter { (_, other) -> body.intersects(other) }
        assertTrue("over the text $body: $overlaps", overlaps.isEmpty())
    }
}
