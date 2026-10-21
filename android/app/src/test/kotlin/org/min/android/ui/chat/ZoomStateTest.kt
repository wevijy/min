// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-415: the arithmetic of the full-screen image viewer — how far it
 * zooms, where a pinch and a double tap land, how far the picture pans and
 * when a swipe closes it. The gestures only feed these numbers.
 */
class ZoomStateTest {

    // A portrait screen and a landscape photo: fitted, the photo is
    // 1000 × 750 and leaves black bars above and below.
    private val viewport = Size(1000f, 2000f)
    private val photo = Size(4000f, 3000f)

    private fun state() = ZoomState().apply { layout(viewport, photo) }

    private val center = Offset(500f, 1000f)

    @Test
    fun scale_stays_between_fit_and_the_ceiling() {
        val s = state()
        s.transform(center, Offset.Zero, zoom = 100f)
        assertEquals(ZOOM_MAX, s.scale, 1e-4f)
        s.transform(center, Offset.Zero, zoom = 0.001f)
        assertEquals(1f, s.scale, 1e-4f)
        assertFalse(s.zoomed)
    }

    @Test
    fun a_picture_at_fit_does_not_pan() {
        val s = state()
        s.transform(center, Offset(300f, -400f), zoom = 1f)
        assertEquals(Offset.Zero, s.offset)
    }

    @Test
    fun pan_stops_at_the_picture_edges() {
        val s = state()
        s.transform(center, Offset.Zero, zoom = 2f)
        s.transform(center, Offset(10_000f, 10_000f), zoom = 1f)
        // 2000 wide on a 1000 screen: half the overflow each side. 1500 high
        // on a 2000 screen: no overflow, so no vertical pan at all.
        assertEquals(Offset(500f, 0f), s.offset)
        s.transform(center, Offset(-10_000f, -10_000f), zoom = 1f)
        assertEquals(Offset(-500f, 0f), s.offset)
    }

    @Test
    fun a_pinch_keeps_the_point_under_the_fingers() {
        val s = state()
        // A quarter of the width right of the centre.
        val fingers = Offset(750f, 1000f)
        s.transform(fingers, Offset.Zero, zoom = 2f)
        // The picture point under the fingers, back in fitted coordinates.
        val under = (fingers - center - s.offset) / s.scale
        assertEquals(250f, under.x, 1e-3f)
        assertEquals(0f, under.y, 1e-3f)
    }

    @Test
    fun double_tap_zooms_in_at_the_tap_and_back_out() {
        val s = state()
        val tap = Offset(700f, 1100f)
        val zoomIn = s.doubleTapTarget(tap)
        assertEquals(ZOOM_DOUBLE_TAP, zoomIn.scale, 1e-4f)
        // The tapped point moves toward the centre, clamped to the edges:
        // x overflow (2500 - 1000) / 2 = 750, y overflow (1875 - 2000) < 0.
        assertEquals(200f * (1 - ZOOM_DOUBLE_TAP), zoomIn.offset.x, 1e-3f)
        assertEquals(0f, zoomIn.offset.y, 1e-3f)
        s.snapTo(zoomIn)
        assertTrue(s.zoomed)
        val zoomOut = s.doubleTapTarget(tap)
        assertEquals(ZoomTarget(1f, Offset.Zero), zoomOut)
    }

    @Test
    fun a_new_layout_reclamps_the_pan() {
        // Landscape first: fitted 1600 × 1200 (height-bound on 2000 × 1200);
        // at 2× it overflows by 600 a side.
        val s = ZoomState().apply { layout(Size(2000f, 1200f), photo) }
        s.transform(Offset(1000f, 600f), Offset.Zero, zoom = 2f)
        s.transform(Offset(1000f, 600f), Offset(10_000f, 0f), zoom = 1f)
        assertEquals(600f, s.offset.x, 1e-3f)
        // Rotation to portrait: 2000 wide on 1000, so 500 a side is the edge.
        s.layout(viewport, photo)
        assertEquals(500f, s.offset.x, 1e-3f)
    }

    @Test
    fun a_long_vertical_swipe_closes_and_a_short_one_does_not() {
        val s = state()
        s.drag(120f)
        assertFalse("a short swipe closed the viewer", s.shouldDismiss(thresholdPx = 200f))
        s.drag(-400f)
        assertTrue("an upward swipe past the threshold", s.shouldDismiss(thresholdPx = 200f))
        s.dragTo(0f)
        assertEquals(0f, s.dismissDrag, 0f)
    }

    @Test
    fun a_zoomed_picture_is_not_swiped_away() {
        val s = state()
        s.transform(center, Offset.Zero, zoom = 2f)
        s.drag(1_000f)
        assertEquals(0f, s.dismissDrag, 0f)
        // Control: the same drag at fit does move it, so the zero above is the rule.
        s.snapTo(ZoomTarget(1f, Offset.Zero))
        s.drag(1_000f)
        assertEquals(1_000f, s.dismissDrag, 0f)
    }

    @Test
    fun targets_interpolate_for_the_animation() {
        val a = ZoomTarget(1f, Offset.Zero)
        val b = ZoomTarget(3f, Offset(-200f, 100f))
        assertEquals(ZoomTarget(2f, Offset(-100f, 50f)), a.lerp(b, 0.5f))
    }

    /**
     * Second line behind `ZoomState.follow` (`ZoomGestureTest`): a pan or a
     * centroid that is not a number never becomes the picture's offset.
     */
    @Test
    fun a_step_without_a_centroid_leaves_the_picture_on_screen() {
        val s = state()
        s.transform(center, Offset.Zero, zoom = 2f)
        s.transform(Offset.Unspecified, Offset.Zero, zoom = 1f)
        assertTrue("offset ${s.offset}", s.offset.x.isFinite() && s.offset.y.isFinite())
        s.snapTo(ZoomTarget(2f, Offset(Float.NaN, 0f)))
        assertTrue("offset ${s.offset}", s.offset.x.isFinite() && s.offset.y.isFinite())
    }
}
