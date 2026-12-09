// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-567: the save picker kept open past the relock grace (emulator, API 35,
 * 2026-12-09): the answer reached the backup screen with the session already
 * locked, the write started, the PIN screen replaced the backup screen and
 * cancelled it, the file was removed, and after the PIN Min said nothing.
 * An answer under the lock writes nothing and leaves word for the next screen.
 */
class SaveAnswerTest {

    @Test
    fun an_answer_under_the_lock_is_not_written() {
        assertEquals(SaveAnswer.UNDER_LOCK, saveAnswer(hasFile = true, ok = true, hasPassphrase = true, locked = true))
    }

    @Test
    fun an_answer_with_the_session_open_is_written() {
        assertEquals(SaveAnswer.WRITE, saveAnswer(hasFile = true, ok = true, hasPassphrase = true, locked = false))
    }

    @Test
    fun the_earlier_branches_keep_their_meaning() {
        assertEquals(SaveAnswer.CANCELLED, saveAnswer(hasFile = false, ok = false, hasPassphrase = true, locked = false))
        assertEquals(SaveAnswer.NO_FILE, saveAnswer(hasFile = false, ok = true, hasPassphrase = true, locked = false))
        assertEquals(SaveAnswer.NO_PASSPHRASE, saveAnswer(hasFile = true, ok = true, hasPassphrase = false, locked = false))
    }
}
