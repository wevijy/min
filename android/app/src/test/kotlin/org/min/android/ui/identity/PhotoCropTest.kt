// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * TASK-402: the crop's square stays inside the picture at any zoom, drag and
 * turn, and the first framing is the centre square of the short side.
 */
class PhotoCropTest {

    private val eps = 0.01f

    private fun assertInside(state: CropState, circle: Float, what: String) {
        val size = state.turned
        // The picture on screen covers the circle: no bare ground inside it.
        assertTrue("$what: picture ${size.minDimension * state.scale} covers circle $circle", size.minDimension * state.scale >= circle - eps)
        val sq = state.square()
        assertTrue("$what: side ${sq.side} > 0", sq.side > 0f)
        assertTrue("$what: side ${sq.side} within ${size.minDimension}", sq.side <= size.minDimension + eps)
        assertTrue("$what: left ${sq.left}", sq.left >= -eps)
        assertTrue("$what: top ${sq.top}", sq.top >= -eps)
        assertTrue("$what: right ${sq.left + sq.side} within ${size.width}", sq.left + sq.side <= size.width + eps)
        assertTrue("$what: bottom ${sq.top + sq.side} within ${size.height}", sq.top + sq.side <= size.height + eps)
    }

    private fun assertSquare(expected: CropSquare, actual: CropSquare, what: String = "") {
        assertEquals("$what left", expected.left, actual.left, eps)
        assertEquals("$what top", expected.top, actual.top, eps)
        assertEquals("$what side", expected.side, actual.side, eps)
    }

    @Test
    fun the_first_framing_is_the_centre_square() {
        val state = CropState(Size(1160f, 868f))
        state.layout(900f)
        assertSquare(CropSquare(146f, 0f, 868f), state.square())
    }

    @Test
    fun the_square_stays_inside_at_any_zoom_drag_and_turn() {
        val random = Random(402)
        var steps = 0
        for (picture in listOf(Size(825f, 1150f), Size(1160f, 868f), Size(300f, 300f), Size(2048f, 64f))) {
            val state = CropState(picture)
            var circle = 900f
            state.layout(circle)
            repeat(500) {
                when (random.nextInt(10)) {
                    0 -> state.turnLeft()
                    1 -> {
                        circle = 400f + random.nextFloat() * 800f
                        state.layout(circle)
                    }
                    else -> state.transform(
                        centroid = Offset(random.nextFloat() * 900f - 450f, random.nextFloat() * 900f - 450f),
                        pan = Offset(random.nextFloat() * 4000f - 2000f, random.nextFloat() * 4000f - 2000f),
                        zoom = 0.2f + random.nextFloat() * 3f,
                    )
                }
                assertInside(state, circle, "picture $picture step $it")
                steps++
            }
        }
        assertEquals("execution proof: every step was checked", 2000, steps)
    }

    @Test
    fun zoom_stops_at_its_ceiling_and_at_the_covering_scale() {
        val state = CropState(Size(1000f, 500f))
        state.layout(500f)
        repeat(20) { state.transform(Offset.Zero, Offset.Zero, 2f) }
        assertEquals("at most ${CROP_ZOOM_MAX}x: the square is a fifth of the short side", 100f, state.square().side, eps)
        repeat(20) { state.transform(Offset.Zero, Offset.Zero, 0.5f) }
        assertEquals("never smaller than the short side", 500f, state.square().side, eps)
        assertEquals("the picture still covers the circle: scale 1 here", 1f, state.scale, eps)
    }

    @Test
    fun a_drag_past_the_edge_stops_at_the_edge() {
        val state = CropState(Size(1000f, 500f))
        state.layout(500f)
        state.transform(Offset.Zero, Offset(-100_000f, 0f), 1f)
        assertSquare(CropSquare(500f, 0f, 500f), state.square(), "dragged left, at the right edge:")
        state.transform(Offset.Zero, Offset(100_000f, 0f), 1f)
        assertSquare(CropSquare(0f, 0f, 500f), state.square())
    }

    @Test
    fun a_turn_swaps_the_sides_and_frames_afresh() {
        val state = CropState(Size(1000f, 500f))
        state.layout(500f)
        state.transform(Offset.Zero, Offset(-100_000f, 0f), 3f)
        state.turnLeft()
        assertEquals(Size(500f, 1000f), state.turned)
        assertSquare(CropSquare(0f, 250f, 500f), state.square())
    }
}
