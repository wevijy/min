// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-464, security review: rotation must not hang on the share sheet's
 * answer alone. Three paths, each counted in rotations: the answer arrives;
 * it never does and a report is built next; a cancel with nothing after it.
 * The control is a build with no report handed out, which does not rotate.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ReportRotationTest {

    private val prefs = RuntimeEnvironment.getApplication()
        .getSharedPreferences("report-rotation-test", Context.MODE_PRIVATE)
    private var rotations = 0

    /** A fresh instance each time: the mark has to live in prefs, not in memory. */
    private fun rotation() = ReportRotation(prefs) { rotations++ }

    @Test
    fun the_answer_rotates_once() {
        rotation().handedOut()
        rotation().chosen()
        rotation().beforeBuild()
        assertEquals(1, rotations)
    }

    @Test
    fun without_the_answer_the_next_build_rotates_first() {
        rotation().handedOut()
        assertEquals("a cancel keeps the journal", 0, rotations)
        rotation().beforeBuild()
        assertEquals(1, rotations)
        rotation().beforeBuild()
        assertEquals("the mark is gone after the rotation", 1, rotations)
    }

    @Test
    fun a_build_with_nothing_handed_out_keeps_the_journal() {
        rotation().beforeBuild()
        assertEquals(0, rotations)
    }

    @Test
    fun a_failed_rotation_keeps_the_mark() {
        rotation().handedOut()
        runCatching { ReportRotation(prefs) { error("keystore") }.beforeBuild() }
        rotation().beforeBuild()
        assertEquals(1, rotations)
    }
}
