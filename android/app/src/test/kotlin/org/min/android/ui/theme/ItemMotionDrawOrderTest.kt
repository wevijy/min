// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-735: a chat lifted to the top by a new message slid under the rows it
 * passed — hidden most of the way, it surfaced only near the top. A lazy
 * list draws its rows in their new order, so the lifted row, now first, was
 * drawn first and every neighbour went over it.
 *
 * The scene: four solid rows, the last one lifted to the top. The three
 * others move down together as one block, and for most of the move the
 * lifted row is inside it: drawn under, none of it shows (field frames of
 * TASK-605's emulator run, the same here frame by frame).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp-mdpi")
class ItemMotionDrawOrderTest {

    @get:Rule
    val compose = createComposeRule()

    private val rows = mutableStateOf(emptyList<Color>())

    private fun show() {
        compose.setContent {
            LazyColumn {
                itemsIndexed(rows.value, key = { _, it -> it.value.toLong() }) { index, color ->
                    Box(minItemMotion(index)) {
                        Box(Modifier.fillMaxWidth().height(ROW_DP.dp).background(color))
                    }
                }
            }
        }
        compose.waitForIdle()
    }

    /** Rows of the moving colour's pixels in a frame, top first. */
    private fun movingRows(): List<Int> {
        val map = compose.onRoot().captureToImage().toPixelMap()
        return (0 until map.height).filter { y -> (0 until map.width).any { x -> map[x, y] == MOVING } }
    }

    /**
     * Shows [before], switches to [after] and watches the [MOVING] row frame
     * by frame through the whole move; fails unless the whole row shows in
     * every frame.
     */
    private fun assertMovesInSight(before: List<Color>, after: List<Color>) {
        rows.value = before
        show()
        val from = before.indexOf(MOVING) * ROW_DP
        val to = after.indexOf(MOVING) * ROW_DP
        assertEquals("premise: the moving row starts in its place", from, movingRows().first())

        compose.mainClock.autoAdvance = false
        compose.runOnUiThread { rows.value = after }
        // "top/visible pixel rows" of the moving row, per frame.
        val frames = List(FRAMES) {
            compose.mainClock.advanceTimeByFrame()
            movingRows().let { it.firstOrNull() to it.size }
        }
        compose.mainClock.autoAdvance = true
        compose.waitForIdle()
        val trace = frames.joinToString(" ") { (top, size) -> "$top/$size" }

        assertEquals("premise: the moving row ends in its new place", to, movingRows().first())
        val midway = frames.count { (top, _) -> top != null && top in minOf(from, to) + 1 until maxOf(from, to) }
        assertTrue("execution proof: frames caught the row mid-way: $trace", midway >= MIN_MIDWAY_FRAMES)
        assertTrue(
            "every frame shows the whole moving row, over its neighbours: $trace",
            frames.all { (_, size) -> size == ROW_DP },
        )
    }

    /** The field case: the last chat gets a message and rises to the top. */
    @Test
    fun the_lifted_row_is_drawn_over_the_rows_it_passes() {
        assertMovesInSight(
            before = listOf(Color.Red, Color.Green, Color.Blue, MOVING),
            after = listOf(MOVING, Color.Red, Color.Green, Color.Blue),
        )
    }

    /** The cure's other side: a row dropped down the list (a chat unpinned) stays over the rows it passes too. */
    @Test
    fun the_dropped_row_is_drawn_over_the_rows_it_passes() {
        assertMovesInSight(
            before = listOf(MOVING, Color.Red, Color.Green, Color.Blue),
            after = listOf(Color.Red, Color.Green, Color.Blue, MOVING),
        )
    }

    private companion object {
        /** Row height; at mdpi one dp is one pixel. */
        const val ROW_DP = 40
        val MOVING = Color.Magenta

        /** Frames of 16 ms to watch: the move ([MinMotion.STATE_MS]) and its start, with room. */
        const val FRAMES = 24

        /** A move of 180 ms spans about ten frames; fewer caught mid-way means it did not run. */
        const val MIN_MIDWAY_FRAMES = 5
    }
}
