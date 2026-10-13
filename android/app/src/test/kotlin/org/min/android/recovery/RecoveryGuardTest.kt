// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** IDEXPORT #1 — DEK brick-state detector (advisor edge-(b)). */
class RecoveryGuardTest {

    @Test
    fun first_install_no_identity_is_safe() {
        assertFalse(
            RecoveryGuard.isInconsistentBrickState(
                identityFilesPresent = false,
                dekBlobPresent = false,
                requiresPassphrase = false,
            ),
        )
    }

    @Test
    fun normal_identity_with_blob_is_safe() {
        assertFalse(
            RecoveryGuard.isInconsistentBrickState(
                identityFilesPresent = true,
                dekBlobPresent = true,
                requiresPassphrase = false,
            ),
        )
    }

    @Test
    fun post_logout_identity_no_blob_with_flag_is_safe() {
        // Expected after B2-logout: the DEK was erased on purpose, re-auth will restore it.
        assertFalse(
            RecoveryGuard.isInconsistentBrickState(
                identityFilesPresent = true,
                dekBlobPresent = false,
                requiresPassphrase = true,
            ),
        )
    }

    @Test
    fun identity_no_blob_no_flag_is_brick() {
        // The blob vanished WITHOUT a logout flag = a damaged write → brick.
        assertTrue(
            RecoveryGuard.isInconsistentBrickState(
                identityFilesPresent = true,
                dekBlobPresent = false,
                requiresPassphrase = false,
            ),
        )
    }
}
