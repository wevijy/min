// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-567: the PIN screen came while the save picker was open (emulator,
 * API 35, 2026-12-09): the picker's answer reached no screen, its file stayed
 * 0 bytes, and after the PIN Min said nothing. The activity outlives the
 * lock; it sees the answer nobody took, and the next backup screen says so.
 */
class BackupSaveWatchTest {

    @Test
    fun an_answer_no_screen_took_is_a_lost_save() {
        val watch = BackupSaveWatch()
        watch.armed()
        watch.started(requestCode = 7, createsDocument = true)
        assertTrue(watch.unclaimed(requestCode = 7, gaveDocument = true))
        assertTrue(watch.takeLost())
        assertFalse(watch.takeLost())
    }

    @Test
    fun an_answer_the_screen_took_is_not_lost() {
        val watch = BackupSaveWatch()
        watch.armed()
        watch.started(requestCode = 7, createsDocument = true)
        watch.taken()
        assertFalse(watch.unclaimed(requestCode = 7, gaveDocument = true))
        assertFalse(watch.takeLost())
    }

    @Test
    fun a_cancel_nobody_took_leaves_no_file_and_no_word() {
        val watch = BackupSaveWatch()
        watch.armed()
        watch.started(requestCode = 7, createsDocument = true)
        assertFalse(watch.unclaimed(requestCode = 7, gaveDocument = false))
        assertFalse(watch.takeLost())
        // Spent: a later answer under the same code is not the backup's.
        assertFalse(watch.unclaimed(requestCode = 7, gaveDocument = true))
    }

    @Test
    fun other_activities_are_not_the_backup_save() {
        val watch = BackupSaveWatch()
        // Not armed by the backup screen: another picker creating a document.
        watch.started(requestCode = 3, createsDocument = true)
        assertFalse(watch.unclaimed(requestCode = 3, gaveDocument = true))
        // Armed, and another request answers.
        watch.armed()
        watch.started(requestCode = 7, createsDocument = true)
        assertFalse(watch.unclaimed(requestCode = 8, gaveDocument = true))
        assertTrue(watch.unclaimed(requestCode = 7, gaveDocument = true))
    }

    @Test
    fun a_save_the_screen_could_not_finish_is_told_once() {
        val watch = BackupSaveWatch()
        watch.armed()
        watch.started(requestCode = 7, createsDocument = true)
        watch.taken()
        watch.mark()
        assertTrue(watch.takeLost())
        assertFalse(watch.takeLost())
    }

    @Test
    fun a_screen_that_takes_the_answer_late_clears_the_word() {
        // Activity recreated while the picker was open: the registry hands the
        // answer to the re-composed screen after the activity saw it unclaimed;
        // that screen tells the outcome itself.
        val watch = BackupSaveWatch()
        watch.armed()
        watch.started(requestCode = 7, createsDocument = true)
        assertTrue(watch.unclaimed(requestCode = 7, gaveDocument = true))
        watch.taken()
        assertFalse(watch.takeLost())
    }
}
