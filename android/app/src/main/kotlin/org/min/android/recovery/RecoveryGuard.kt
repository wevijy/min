// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

/**
 * IDEXPORT #1 — a detector of the inconsistent "brick" state of the DEK
 * (advisor edge-(b)). A pure function, unit-testable on plain JVM.
 *
 * Brick vector: if `IdentityDek.getOrCreate`, with EMPTY `sec1_dek_*`,
 * generates a NEW random DEK although the identity files already exist,
 * the sealed identity/messages.db become undecryptable (the loss of
 * conversations for good). This is possible only with a damaged/partial
 * logout write. The protection: on an inconsistency — a **loud throw**, NOT
 * a silent generation.
 *
 * Consistent states:
 *  - no identity files              → first install, generating the DEK is OK.
 *  - identity present + DEK blob present → normal, load it.
 *  - identity present + no blob + `requiresPassphrase` → expected after a
 *    B2 logout (the DEK was deliberately erased; re-auth will restore it) — NOT a brick.
 *  - identity present + no blob + NOT `requiresPassphrase` → **brick** —
 *    the blob vanished without the logout flag (a partial/damaged write).
 */
object RecoveryGuard {
    fun isInconsistentBrickState(
        identityFilesPresent: Boolean,
        dekBlobPresent: Boolean,
        requiresPassphrase: Boolean,
    ): Boolean =
        identityFilesPresent && !dekBlobPresent && !requiresPassphrase
}
