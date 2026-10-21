// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.gestures.calculateCentroid
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.geometry.isSpecified
import androidx.compose.ui.input.pointer.PointerEvent
import androidx.compose.ui.input.pointer.PointerId
import androidx.compose.ui.input.pointer.PointerInputChange
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-415, the emulator run of 2026-10-21: the viewer went black after any
 * gesture that ended on a zoomed picture (a pinch once the fingers lifted, a
 * one-finger pan after a double tap), and a double tap brought the scale
 * back but not the picture.
 *
 * The events here are the ones Compose hands the gesture loop, and the
 * centroid, the pan and the zoom are Compose's own arithmetic over them, so
 * the test sees what the handler sees. The lift of the last finger is an
 * event whose changes are all `pressed = false`: Compose has no centroid for
 * it (`Offset.Unspecified`, both halves NaN).
 */
class ZoomGestureTest {

    private val viewport = Size(1000f, 2000f)
    private val photo = Size(4000f, 3000f)
    private val center = Offset(500f, 1000f)

    private fun state() = ZoomState().apply { layout(viewport, photo) }

    private var clock = 0L

    private fun change(id: Long, from: Offset, to: Offset, pressed: Boolean, wasPressed: Boolean = true): PointerInputChange {
        clock += 16
        return PointerInputChange(
            id = PointerId(id),
            uptimeMillis = clock,
            position = to,
            pressed = pressed,
            previousUptimeMillis = clock - 16,
            previousPosition = from,
            previousPressed = wasPressed,
            isInitiallyConsumed = false,
        )
    }

    private fun event(vararg changes: PointerInputChange) = PointerEvent(changes.toList())

    private fun Offset.finite() = x.isFinite() && y.isFinite()

    @Test
    fun the_lift_of_the_last_finger_has_no_centroid() {
        // The instrument's premise: what Compose returns for the lift.
        val lift = event(change(0, center, center, pressed = false))
        assertFalse(lift.calculateCentroid(useCurrent = false).isSpecified)
    }

    @Test
    fun a_pan_after_a_double_tap_keeps_the_picture_when_the_finger_lifts() {
        val s = state()
        s.snapTo(s.doubleTapTarget(center))
        assertTrue("scene: zoomed by the double tap", s.zoomed)
        val moved = Offset(400f, 1000f)
        s.follow(event(change(0, center, moved, pressed = true)))
        val panned = s.offset
        // Control: the move itself pans the zoomed picture.
        assertEquals(Offset(-100f, 0f), panned)
        s.follow(event(change(0, moved, moved, pressed = false)))
        assertTrue("the lift left the pan at ${s.offset}", s.offset.finite())
        assertEquals(panned, s.offset)
    }

    @Test
    fun a_pinch_keeps_the_picture_when_the_fingers_lift_one_by_one() {
        val s = state()
        val a0 = Offset(400f, 1000f)
        val b0 = Offset(600f, 1000f)
        val a1 = Offset(300f, 1000f)
        val b1 = Offset(700f, 1000f)
        s.follow(event(change(0, a0, a1, pressed = true), change(1, b0, b1, pressed = true)))
        assertEquals("control: the spread doubles the scale", 2f, s.scale, 1e-4f)
        val pinched = s.offset
        // One finger lifts, the other is still down; then the last one lifts.
        s.follow(event(change(0, a1, a1, pressed = false), change(1, b1, b1, pressed = true)))
        s.follow(event(change(1, b1, b1, pressed = false)))
        assertTrue("the lift left the pan at ${s.offset}", s.offset.finite())
        assertEquals(pinched, s.offset)
        assertEquals(2f, s.scale, 1e-4f)
    }

    @Test
    fun a_double_tap_after_such_a_gesture_brings_the_picture_back_to_fit() {
        val s = state()
        s.snapTo(s.doubleTapTarget(center))
        val moved = Offset(400f, 1000f)
        s.follow(event(change(0, center, moved, pressed = true)))
        s.follow(event(change(0, moved, moved, pressed = false)))
        // The viewer's double tap animates from where it is to the target.
        val from = ZoomTarget(s.scale, s.offset)
        val target = s.doubleTapTarget(center)
        assertEquals(ZoomTarget(1f, Offset.Zero), target)
        s.snapTo(from.lerp(target, 1f))
        assertEquals(Offset.Zero, s.offset)
        assertFalse(s.zoomed)
    }

    @Test
    fun a_swipe_at_fit_still_drags_toward_closing() {
        // Control of the other branch: one finger at fit moves dismissDrag, not the pan.
        val s = state()
        val down = Offset(500f, 1100f)
        s.follow(event(change(0, center, down, pressed = true)))
        assertEquals(100f, s.dismissDrag, 1e-4f)
        assertEquals(Offset.Zero, s.offset)
        s.follow(event(change(0, down, down, pressed = false)))
        assertEquals(100f, s.dismissDrag, 1e-4f)
    }
}
