// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.R
import org.min.android.ui.identity.MnemonicUi
import org.min.android.ui.identity.mnemonicFailure
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.FilesUsage

/**
 * TASK-518: failures that named the wrong reason. Each arm feeds the
 * mapping the error the core really gives and checks the words the user
 * gets; the "plenty of space, unreadable source" arm is the control that
 * the old notice is kept where it is true.
 */
class SilentFailuresTest {

    private val size = 10_000_000L

    /** П.1: nothing but an unreadable source is "could not read the file". */
    @Test
    fun a_failed_import_names_its_cause() {
        assertEquals(
            R.string.err_file_no_space,
            importFailureNotice(FfiException.Store("database or disk is full"), freeBytes = size / 2, size = size),
        )
        assertEquals(
            R.string.err_file_locked,
            importFailureNotice(FfiException.DekLocked("device DEK is locked"), freeBytes = size * 10, size = size),
        )
        assertEquals(
            R.string.err_file_over_send_limit,
            importFailureNotice(FfiException.InvalidArgument("file over 5 bytes"), freeBytes = size * 10, size = size),
        )
        assertEquals(
            "control: an unreadable source with room to spare",
            R.string.err_file_unreadable,
            importFailureNotice(FfiException.Io("read"), freeBytes = size * 10, size = size),
        )
    }

    /** П.2: "the phrase is unavailable" only when there is no phrase. */
    @Test
    fun mnemonic_unavailable_only_on_not_found() {
        assertEquals(
            MnemonicUi.Unavailable,
            mnemonicFailure(FfiException.NotFound("alice: no recoverable mnemonic")),
        )
        assertEquals(
            MnemonicUi.Failed(R.string.id_backup_locked),
            mnemonicFailure(FfiException.DekLocked("device DEK is locked")),
        )
        assertEquals(
            MnemonicUi.Failed(R.string.id_backup_failed),
            mnemonicFailure(FfiException.Io("read")),
        )
    }

    /**
     * П.6: a failed count is not "no files on this device", and a failed
     * clear leaves the bubbles as they were (the screen says it freed
     * nothing).
     */
    @Test
    fun a_failed_count_or_clear_is_not_no_files() {
        val zero = FilesTally(0uL, 0uL)
        val none = FilesUsage(
            held = zero, pinned = zero, noted = zero, received = zero, sent = zero, partial = zero, chats = emptyList(),
            kinds = emptyList(),
        )
        assertEquals(R.string.data_usage_failed, storageNotice(StorageRead.Failed))
        assertEquals("control: really nothing held", R.string.data_nothing, storageNotice(StorageRead.Read(none)))

        val before = NodeUiState(fileTransfers = mapOf("f" to FileLive(FilePhase.DONE, 12)), filesEpoch = 3)
        assertEquals(before, clearedState(before, freed = null))
        val after = clearedState(before, freed = FilesTally(12uL, 1uL))
        assertEquals("control: a clear that freed something", 4, after.filesEpoch)
    }
}
