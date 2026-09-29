// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AvatarColorTest {

    private fun assertRgb(expected: DoubleArray, actual: DoubleArray) {
        for (i in 0..2) assertEquals(expected[i], actual[i], 1e-9)
    }

    @Test
    fun hsl_primaries_map_to_rgb() {
        assertRgb(doubleArrayOf(1.0, 0.0, 0.0), hslToRgb(0, 100, 50))
        assertRgb(doubleArrayOf(0.0, 1.0, 0.0), hslToRgb(120, 100, 50))
        assertRgb(doubleArrayOf(0.0, 0.0, 1.0), hslToRgb(240, 100, 50))
        assertRgb(doubleArrayOf(0.5, 0.5, 0.5), hslToRgb(200, 0, 50))
    }

    @Test
    fun light_colour_gets_black_ink_and_a_lighter_second_stop() {
        val look = avatarLook(AvatarColor(60, 100, 50)) // yellow
        assertFalse(look.whiteInk)
        assertEquals(60, look.secondLightness)
    }

    @Test
    fun dark_colour_gets_white_ink_and_a_darker_second_stop() {
        val look = avatarLook(AvatarColor(220, 30, 20))
        assertTrue(look.whiteInk)
        assertEquals(10, look.secondLightness)
    }

    @Test
    fun second_stop_is_clamped() {
        assertEquals(0, avatarLook(AvatarColor(0, 0, 5)).secondLightness)
        assertEquals(100, avatarLook(AvatarColor(0, 0, 95)).secondLightness)
    }

    /** The claim of the design: every wheel colour keeps the initial at AA (4.5:1). */
    @Test
    fun every_pickable_colour_keeps_the_initial_readable() {
        var checked = 0
        for (h in 0 until 360 step 5) for (s in 0..100 step 5) for (l in 10..90) {
            val look = avatarLook(AvatarColor(h, s, l))
            assertTrue("h=$h s=$s l=$l ratio=${look.worstContrast}", look.worstContrast >= 4.5)
            checked++
        }
        assertEquals(72 * 21 * 81, checked)
    }

    @Test
    fun wheel_point_maps_to_hue_from_top_clockwise_and_saturation_by_radius() {
        assertEquals(AvatarColor(0, 100, 40), wheelPick(0f, -100f, 100f, 40))
        assertEquals(AvatarColor(90, 50, 40), wheelPick(50f, 0f, 100f, 40))
        assertEquals(AvatarColor(180, 100, 40), wheelPick(0f, 300f, 100f, 40))
        assertEquals(AvatarColor(270, 100, 40), wheelPick(-100f, 0f, 100f, 40))
        assertEquals(0, wheelPick(0f, 0f, 100f, 40).s)
    }
}
