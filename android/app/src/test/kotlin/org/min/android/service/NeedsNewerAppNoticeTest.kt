// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.R
import org.min.android.ui.identity.MnemonicUi
import org.min.android.ui.identity.mnemonicFailure
import org.min.android.ui.recovery.RecoveryStep
import org.min.android.ui.recovery.recoveryStep
import uniffi.min_ffi.FfiException

/**
 * TASK-697: every mapping that turns a refused FFI call into the text the
 * user reads says "update Min" ([R.string.err_needs_newer_app]) for data a
 * newer Min wrote, and keeps its own text for anything else.
 */
class NeedsNewerAppNoticeTest {

    private val newer = FfiException.NeedsNewerApp("seal version 3 is newer than this build")

    private fun recoveryNotice(e: Exception): Int? =
        (runBlocking { recoveryStep(R.string.recovery_save_failed) { throw e } } as? RecoveryStep.Failed)?.notice

    @Test
    fun every_refusal_mapping_says_update_min_for_newer_data() {
        val outcomes: List<Pair<String, Any?>> = listOf(
            "refusalNotice" to refusalNotice(newer, R.string.err_reaction_failed),
            "groupCreateErrorFor" to groupCreateErrorFor(newer),
            "importFailureNotice (file)" to importFailureNotice(newer, freeBytes = Long.MAX_VALUE, size = 1),
            "mnemonicFailure" to (mnemonicFailure(newer) as? MnemonicUi.Failed)?.reason,
            "recoveryStep" to recoveryNotice(newer),
            "importFailureNotice (card)" to org.min.android.ui.nfc.importFailureNotice(newer)::class.simpleName,
        )
        val expected = mapOf("importFailureNotice (card)" to "NeedsNewerApp")
        val wrong = outcomes.filter { (name, got) -> got != (expected[name] ?: R.string.err_needs_newer_app) }
        assertTrue(
            "${wrong.size} of ${outcomes.size} mappings miss the newer-Min text: $wrong",
            wrong.isEmpty(),
        )
    }

    /** Controls: the other refusals keep the texts they had. */
    @Test
    fun other_refusals_keep_their_own_text() {
        val store = FfiException.Store("sqlite: busy")
        assertEquals(R.string.err_reaction_failed, refusalNotice(store, R.string.err_reaction_failed))
        assertEquals(R.string.err_needs_network, refusalNotice(FfiException.NotRunning("no transport"), R.string.err_reaction_failed))
        assertEquals(R.string.groups_create_err, groupCreateErrorFor(store))
        assertEquals(R.string.err_file_locked, importFailureNotice(FfiException.DekLocked("locked"), Long.MAX_VALUE, 1))
        assertEquals(R.string.id_backup_failed, (mnemonicFailure(store) as MnemonicUi.Failed).reason)
        assertEquals(R.string.recovery_save_failed, recoveryNotice(store))
        assertEquals(
            "ImportFailed",
            org.min.android.ui.nfc.importFailureNotice(store)::class.simpleName,
        )
    }
}
