// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * IDEXPORT #3 — the backup-password policy (≥12 chars + ≥2 classes, or ≥20
 * chars of any kind). The same hands as in the Rust test
 * `min_ffi::tests::backup_passphrase_policy_floor`: two checks of one
 * threshold drift apart silently, and then the UI lets through what the core would refuse (or
 * the reverse). Matching hands make the divergence visible.
 */
class BackupPasswordPolicyTest {

    @Test
    fun floor_is_twelve_chars_two_classes() {
        assertTrue(BackupPasswordPolicy.isValid("abcdefghijk1")) // exactly 12 / 2
        assertFalse(BackupPasswordPolicy.isValid("abcdefghij1")) // 11 — below
        assertFalse(BackupPasswordPolicy.isValid("abcdefghijkl")) // 12, one class
    }

    @Test
    fun length_counts_code_points_as_the_rust_guard() {
        // TASK-306: twelve emoji are 24 UTF-16 units but 12 scalars; the
        // Rust guard counts scalars and refuses them, so the UI must too.
        val emoji = "\uD83D\uDE00".repeat(12)
        assertEquals("scene: UTF-16 length", 24, emoji.length)
        assertFalse(BackupPasswordPolicy.isValid(emoji))
    }

    @Test
    fun twenty_chars_waive_the_class_rule() {
        // A four-word phrase of lowercase letters only: it does not satisfy the class rule, but
        // costs 191 years of
        // brute force — against ~10 minutes for the Cyrillic "Password123!" literal below, which
        // the
        // CLASS COUNTER lets through (4 classes out of 4).
        // Taken whole, `isValid` still rejects it, and not for its dictionary content —
        // this difference is measured below, in `there_is_no_dictionary_check`.
        assertTrue(BackupPasswordPolicy.isValid("horsebatterystapleclip")) // 22
        assertFalse(BackupPasswordPolicy.isValid("abcdefghijklmnopqrs")) // 19
    }

    @Test
    fun space_counts_as_a_second_class() {
        // The same words with spaces pass even without lifting the rule.
        assertTrue(BackupPasswordPolicy.isValid("horse battery clip"))
    }

    @Test
    fun cyrillic_lowercase_is_lowercase_not_a_second_class() {
        // Mirrors the Rust floor arm: the UI must not accept what the core
        // guard then refuses at export.
        assertFalse(BackupPasswordPolicy.isValid("abcdefпароль"))
        assertTrue(BackupPasswordPolicy.isValid("Парольпароль"))
    }

    @Test
    fun previous_policy_rejects_would_now_pass() {
        // Relaxing to ≥14 / ≥3 is deliberate and checkable.
        assertTrue(BackupPasswordPolicy.isValid("Abc1!Abc1!Abc")) // 13 characters
        assertTrue(BackupPasswordPolicy.isValid("Abcdefghijklmn")) // 2 classes
    }

    /**
     * `BACKUP-PASS-NO-DICTIONARY-CHECK`: a common word padded with digits
     * and symbols up to the floor is refused. The Cyrillic literal "Пароль123!" below is
     * refused by LENGTH (10 < 12), not by the dictionary. The arms mirror
     * Rust's `min_ffi::tests::backup_passphrase_rejects_decorated_common_word`.
     */
    @Test
    fun decorated_common_word_is_rejected() {
        assertEquals("length of the backlog example", 10, "Пароль123!".length)
        assertFalse(BackupPasswordPolicy.isValid("Пароль123!"))
        for (weak in listOf(
            "Password1234",
            "Parol12345!!",
            "qwerty123456",
            "!!Iloveyou2026",
            "gfhjkm123456",
        )) {
            assertFalse(weak, BackupPasswordPolicy.isValid(weak))
        }
        // The root must be the whole word, not a part of a longer phrase.
        for (fine in listOf(
            "password manager 2026",
            "S3cure-Backup-Pass!2026",
            "Пароль1!Пароль",
            "horse battery clip",
        )) {
            assertTrue(fine, BackupPasswordPolicy.isValid(fine))
        }
    }

    @Test
    fun common_roots_match_the_rust_guard() {
        // Two copies of one list drift silently; the Rust side holds the
        // same list in `BACKUP_PASS_COMMON_ROOTS`. A missing marker fails here:
        // `substringAfter` alone returns the whole file, and the test then
        // compared the first list it found (the constant moved out of
        // `lib.rs` in TASK-311).
        val rust = java.io.File("../../crates/min-ffi/src/backup_bundle.rs").readText()
        val marker = "const BACKUP_PASS_COMMON_ROOTS: &[&str] = &["
        assertTrue("$marker not found in backup_bundle.rs", rust.contains(marker))
        val block = rust.substringAfter(marker).substringBefore("];")
        val rustRoots = Regex("\"([^\"]+)\"").findAll(block).map { it.groupValues[1] }.toList()
        assertEquals(rustRoots, BackupPasswordPolicy.COMMON_ROOTS)
    }
}
