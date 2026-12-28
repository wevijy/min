// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** TASK-915: the start-up sweep runs in the background, a voice take may begin meanwhile. */
class TempFilesSweepTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun file(name: String, modifiedMs: Long): File =
        tmp.newFile(name).apply { assertTrue(setLastModified(modifiedMs)) }

    @Test
    fun a_take_begun_after_the_start_survives_the_sweep() {
        val started = System.currentTimeMillis()
        val old = file("voice_old.ogg", started - 60_000)
        val live = file("voice_live.ogg", started)
        val other = file("photo.jpg", started - 60_000)

        assertEquals("only the old take went", 1, TempFiles.sweepVoice(tmp.root, started))

        assertFalse(old.exists())
        assertTrue("the live take was deleted", live.exists())
        assertTrue("a file that is no voice was deleted", other.exists())
    }
}
