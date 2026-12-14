// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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

    private fun show(viewDp: Int) {
        compose.setContent {
            val moves = rememberRowMoves(rows.value)
            LazyColumn(Modifier.height(viewDp.dp)) {
                items(rows.value, key = { it.value.toLong() }) { color ->
                    Box(minItemMotion(moves[color] ?: 0)) {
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
     * Shows [before] in a list [viewDp] high, switches to [after] and
     * watches the [MOVING] row frame by frame through the whole move. From
     * the frame it first shows in, every frame must show all of it that is
     * inside the list: nothing of it under a neighbour.
     */
    private fun assertMovesInSight(before: List<Color>, after: List<Color>, viewDp: Int = 4 * ROW_DP) {
        rows.value = before
        show(viewDp)
        val from = before.indexOf(MOVING) * ROW_DP
        val to = after.indexOf(MOVING) * ROW_DP
        assertEquals("premise: the moving row starts in its place", from.takeIf { it < viewDp }, movingRows().firstOrNull())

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
        val midway = frames.count { (top, _) -> top != null && top in minOf(from, to) + 1 until minOf(maxOf(from, to), viewDp) }
        assertTrue("execution proof: frames caught the row mid-way: $trace", midway >= MIN_MIDWAY_FRAMES)
        val shown = frames.dropWhile { (top, _) -> top == null }
        assertTrue(
            "every frame shows the whole moving row inside the list, over its neighbours: $trace",
            shown.all { (top, size) -> top != null && size == minOf(ROW_DP, viewDp - top) },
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

    /**
     * A longer list under a pinned chat: the chat lifted under the pin comes
     * from below the screen, so the list composes it anew as it moves in,
     * with no move of its own remembered there. (Without the pin the list
     * keeps its first row in place and the lifted one lands above the
     * screen, out of sight.)
     */
    @Test
    fun a_row_lifted_from_below_the_screen_is_drawn_over_the_rows_it_passes() {
        val pinned = Color.DarkGray
        val others = listOf(Color.Red, Color.Green, Color.Blue, Color.Yellow, Color.Cyan, Color.Black)
        assertMovesInSight(before = listOf(pinned) + others + MOVING, after = listOf(pinned, MOVING) + others)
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
