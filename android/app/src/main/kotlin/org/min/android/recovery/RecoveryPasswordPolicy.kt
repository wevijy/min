// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

/**
 * IDEXPORT #1 — recovery-password policy. Pure functions, plain JVM,
 * unit-testable (like [AppLockCrypto]).
 *
 * Model: the recovery password **cryptographically** protects the 32-byte
 * device DEK via Argon2id (Rust `min_crypto::recovery`). This is NOT the
 * 4–12-digit app-lock PIN (that one is a UI deterrent over SEC-1). Hence
 * the bar is higher: ≥8 characters AND ≥2 character classes (advisor:
 * a reasonable #1 minimum; a forced "strong" is reserved for #3 PQ-backup).
 *
 * **#1 ≠ the BIP39 25th-word passphrase** — different animals (see the
 * `min_crypto::recovery` module doc).
 */
object RecoveryPasswordPolicy {
    const val MIN_LEN = 8
    private const val MIN_CLASSES = 2

    /** Character class: lower/upper case, digit, other (symbol). */
    private fun classesOf(pw: String): Int {
        var lower = false
        var upper = false
        var digit = false
        var other = false
        for (c in pw) when {
            c in 'a'..'z' -> lower = true
            c in 'A'..'Z' -> upper = true
            c in '0'..'9' -> digit = true
            else -> other = true
        }
        return listOf(lower, upper, digit, other).count { it }
    }

    /** `true` = the password satisfies policy #1 (length AND variety). */
    fun isValid(pw: String): Boolean =
        // Code points, as `min_crypto::recovery::ensure_recovery_password`.
        pw.codePointCount(0, pw.length) >= MIN_LEN && classesOf(pw) >= MIN_CLASSES
}
