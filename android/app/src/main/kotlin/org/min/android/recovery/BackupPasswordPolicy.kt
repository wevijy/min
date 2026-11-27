// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

/**
 * IDEXPORT #3 — backup password policy. Pure functions, plain-JVM
 * unit-testable (like [AppLockCrypto]). Since TASK-569 it is the rule of
 * the account password as well: one password signs in and locks the backup.
 *
 * Threshold = **≥12 characters AND ≥2 of 4 classes**, relaxed from ≥14/≥3 by the
 * decision of 2026-08-18 ("12 or 14"); the smaller one was taken for the sake of
 * memorability. In the AND gate, the copy is opened by the pair "password + mnemonic", and
 * when the attacker already has the mnemonic, all the strength rests on the password;
 * the measurement of the policy floor is in the docblock of `ensure_strong_backup_passphrase`
 * (defense in depth: UI pre-validation + final check in Rust).
 *
 * The class count is a weak tool, and the measurement showed it: "Password123!"
 * passes it, yet it costs ≈10 minutes of brute force on a farm; four words in a row
 * hold for 191 years, but lowercase-only words do not satisfy the rule. So the
 * hint asks users to type WORDS, and the class requirement is **waived at length
 * 20** ([MIN_LEN_WAIVES_CLASSES]) — the threshold rejects three-word phrases
 * (~16 characters) and lets four-word phrases through. It mirrors the Rust guard
 * `min_ffi::ensure_strong_backup_passphrase`. zxcvbn is NOT pulled in; a common
 * word padded with digits up to the floor is rejected by [COMMON_ROOTS].
 */
object BackupPasswordPolicy {
    const val MIN_LEN = 12
    private const val MIN_CLASSES = 2
    private const val MIN_LEN_WAIVES_CLASSES = 20

    /**
     * Most common password roots: letters of the password, lowercased and
     * stripped of digits and symbols, equal to one of these are refused.
     * Mirrors Rust `BACKUP_PASS_COMMON_ROOTS`; a unit test compares them.
     */
    val COMMON_ROOTS = listOf(
        "password",
        "passwd",
        "pass",
        "qwerty",
        "qwertyuiop",
        "asdfgh",
        "asdfghjkl",
        "zxcvbnm",
        "qazwsx",
        "abc",
        "abcdef",
        "admin",
        "administrator",
        "letmein",
        "welcome",
        "iloveyou",
        "monkey",
        "dragon",
        "master",
        "login",
        "secret",
        "sunshine",
        "princess",
        "football",
        "shadow",
        "superman",
        "trustno",
        // Russian words as typed on a Latin keyboard (layout form and
        // transliteration); mirrors the comment on the Rust list.
        "gfhjkm",
        "ghbdtn",
        "parol",
        "privet",
        "lyubov",
        "kjdm",
        "solnyshko",
        "cjkysirj",
    )

    private fun classesOf(pw: String): Int {
        var lower = false
        var upper = false
        var digit = false
        var other = false
        // Same classes as the Rust guard: Unicode case, ASCII digit, and
        // anything neither letter nor digit (a space included) is a symbol.
        for (c in pw) when {
            c.isLowerCase() -> lower = true
            c.isUpperCase() -> upper = true
            c in '0'..'9' -> digit = true
            !c.isLetterOrDigit() -> other = true
        }
        return listOf(lower, upper, digit, other).count { it }
    }

    /** `true` = the password satisfies policy #3 (length AND variety). */
    fun isValid(pw: String): Boolean {
        // Code points, as the Rust guard counts `chars()`: UTF-16 units
        // would pass twelve emoji the core refuses (TASK-306).
        val len = pw.codePointCount(0, pw.length)
        return len >= MIN_LEN &&
            (classesOf(pw) >= MIN_CLASSES || len >= MIN_LEN_WAIVES_CLASSES) &&
            pw.filter { it.isLetter() }.lowercase() !in COMMON_ROOTS
    }
}
