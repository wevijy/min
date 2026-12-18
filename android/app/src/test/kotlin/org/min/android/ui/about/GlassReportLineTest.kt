// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import android.app.UiModeManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-644: a Pixel shows no glass and no adb is at hand, so the report the
 * person shares must say why on its own. Until now the `glass:` line lived
 * only in the journal: written once per process (`GlassBar.kt`
 * `glassChoiceNoted`), gone after «Clear» rotated the journal, absent with
 * the journal off. The report's header now carries it, read when the report
 * is built. The JVM has no native journal, so whatever reaches the text here
 * came through the header.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class GlassReportLineTest {

    @Test
    fun the_shared_report_carries_the_glass_line() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        shadowOf(app.getSystemService(UiModeManager::class.java)).setContrast(HIGH)
        val text = load(app, null).text
        val lines = text.lines().filter { it.startsWith("glass: ") }
        assertEquals(text, 1, lines.size)
        val line = lines.single()
        for (part in listOf("sdk 35", "effects true", "solid contrast", "contrast 1.00", "lens-refused false", "specular-refused false", "device ")) {
            assertTrue("«$part» in «$line»", line.contains(part))
        }
    }

    private companion object {
        /** The system's «High» contrast: the glass turns solid (TASK-644, 2026-12-18). */
        const val HIGH = 1f
    }
}
