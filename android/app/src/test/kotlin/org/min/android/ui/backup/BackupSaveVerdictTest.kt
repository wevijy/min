// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-567: a backup saved into the root of Downloads came out 0 bytes on a
 * Redmi, and Min said nothing. After the write Min reads the size back from
 * the saved document and says "saved" only when it is the size written.
 */
class BackupSaveVerdictTest {

    @Test
    fun the_size_written_on_disk_is_saved() {
        assertEquals(BackupSaveVerdict.Saved(442_601), backupSaveVerdict(written = 442_601, onDisk = 442_601))
    }

    @Test
    fun an_empty_or_short_document_is_not_saved() {
        assertEquals(BackupSaveVerdict.NotSaved, backupSaveVerdict(written = 442_601, onDisk = 0))
        assertEquals(BackupSaveVerdict.NotSaved, backupSaveVerdict(written = 442_601, onDisk = 1_000))
        assertEquals(BackupSaveVerdict.NotSaved, backupSaveVerdict(written = 442_601, onDisk = null))
        assertEquals(BackupSaveVerdict.NotSaved, backupSaveVerdict(written = 0, onDisk = 0))
    }
}
