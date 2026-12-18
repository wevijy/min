// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.content.Context
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-644: the Pixel without glass must say why in one shared report. The
 * line names each cause the pre-registered reading separates: the system's
 * contrast wish (its value and «Outline text»), the render effects of the
 * release, the two shaders refused at build time, the debug probe, and the
 * phone and its SoC (the GPU follows the SoC).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class GlassDiagnosticsTest {

    @After
    fun forgetProbe() = GlassProbe.reset()

    private val pixel = GlassFacts(
        sdk = 37,
        effects = true,
        contrast = 0f,
        outlineText = false,
        lensRefused = false,
        specularRefused = true,
        probe = true,
        device = "Google Pixel 6a",
        soc = "Google GS101",
    )

    @Test
    fun the_glass_line_names_every_cause() {
        assertEquals(
            "glass: sdk 37 effects true solid no contrast 0.00 outline-text false lens-refused false " +
                "specular-refused true probe true device Google Pixel 6a soc Google GS101",
            GlassDiagnostics.format(pixel),
        )
        // A release without the value says «-», not a made-up false.
        val old = GlassDiagnostics.format(pixel.copy(sdk = 30, effects = false, contrast = null, outlineText = null, soc = null))
        assertTrue(old, old.contains("effects false solid no contrast - outline-text - "))
        assertTrue(old, old.endsWith(" soc -"))
        // The contrast is a float, in dots whatever the phone's language.
        assertTrue(GlassDiagnostics.format(pixel.copy(contrast = 1f)).contains("solid contrast contrast 1.00 "))
        // TASK-644, 2026-12-18: medium contrast keeps the glass.
        assertTrue(GlassDiagnostics.format(pixel.copy(contrast = 0.5f)).contains("solid no contrast 0.50 "))
        assertTrue(GlassDiagnostics.format(pixel.copy(outlineText = true)).contains("solid outline-text "))
    }

    /**
     * TASK-644, maintainer decision 2026-12-18 (Pixel 6a reported contrast 0.50 with
     * no contrast setting the user could find): medium contrast (0.5, the
     * system's «Medium») keeps the glass; only «High» (1.0) or outline text
     * make it solid.
     */
    @Test
    fun only_high_contrast_or_outline_text_makes_the_glass_solid() {
        assertNull(glassSolidReason(contrast = 0f, outlineText = false))
        assertNull(glassSolidReason(contrast = null, outlineText = null))
        assertNull("medium contrast keeps the glass", glassSolidReason(contrast = 0.5f, outlineText = false))
        assertNull("just under high", glassSolidReason(contrast = 0.99f, outlineText = false))
        assertEquals(GlassSolidReason.CONTRAST, glassSolidReason(contrast = 1f, outlineText = false))
        assertEquals(GlassSolidReason.OUTLINE_TEXT, glassSolidReason(contrast = 0.5f, outlineText = true))
        assertEquals(GlassSolidReason.OUTLINE_TEXT, glassSolidReason(contrast = 0f, outlineText = true))
        assertEquals(GlassSolidReason.CONTRAST, glassSolidReason(contrast = 1f, outlineText = true))
    }

    @Test
    fun the_probe_drops_the_lens_and_the_highlight_only() {
        assertEquals(GlassLayer.entries.toSet(), glassLayers(probe = false))
        assertEquals(setOf(GlassLayer.BLUR, GlassLayer.TINT), glassLayers(probe = true))
    }

    @Test
    fun the_probe_is_off_by_default_and_survives_a_restart() {
        val prefs = RuntimeEnvironment.getApplication().getSharedPreferences("glass-probe-test", Context.MODE_PRIVATE)
        assertFalse(GlassProbe.isOn(prefs))
        GlassProbe.set(prefs, true)
        assertTrue(GlassProbe.current)
        GlassProbe.reset() // a new process
        assertFalse("not read yet", GlassProbe.current)
        assertTrue("read back from prefs", GlassProbe.isOn(prefs))
    }
}
