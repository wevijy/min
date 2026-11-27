// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.recovery.RecoverySession.Proof

/**
 * TASK-569: one account password — the export locks the copy with the
 * password it was confirmed with, and asks for a new one only when there is
 * none fit for a copy.
 */
class ExportPassphraseTest {

    @Test
    fun export_locks_the_copy_with_the_account_password() {
        val strong = "horse battery staple clip"
        assertEquals("the account password locks the copy", strong, exportPassphrase(Proof.RECOVERY_PASSWORD, strong))
        assertNull("a password of the older 8-character rule asks for a new one", exportPassphrase(Proof.RECOVERY_PASSWORD, "Hunter22"))
        assertNull("a PIN is no password for a copy", exportPassphrase(Proof.PIN, "123456789012345678901"))
        assertNull("without a secret a password is set first", exportPassphrase(Proof.NONE, ""))
    }
}
