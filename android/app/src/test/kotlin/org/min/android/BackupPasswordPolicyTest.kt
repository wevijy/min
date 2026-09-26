// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * IDEXPORT #3 — политика backup-пароля (≥12 симв + ≥2 класса, либо ≥20
 * симв любых). Руки те же, что в Rust-тесте
 * `min_ffi::tests::backup_passphrase_policy_floor`: две проверки одного
 * порога расходятся молча, и тогда UI пускает то, что откажет ядро (или
 * наоборот). Совпадение рук делает расхождение видимым.
 */
class BackupPasswordPolicyTest {

    @Test
    fun floor_is_twelve_chars_two_classes() {
        assertTrue(BackupPasswordPolicy.isValid("abcdefghijk1")) // ровно 12/2
        assertFalse(BackupPasswordPolicy.isValid("abcdefghij1")) // 11 — ниже
        assertFalse(BackupPasswordPolicy.isValid("abcdefghijkl")) // 12, один класс
    }

    @Test
    fun twenty_chars_waive_the_class_rule() {
        // Фраза из четырёх слов одними строчными: правилу классов не
        // удовлетворяет, но стоит 191 год перебора — против ~10 минут у
        // «Пароль123!», который СЧЁТЧИК КЛАССОВ пропускает (4 класса из 4).
        // Целиком `isValid` его всё же отвергает, и не за словарность —
        // замер этой разницы ниже, в `there_is_no_dictionary_check`.
        assertTrue(BackupPasswordPolicy.isValid("horsebatterystapleclip")) // 22
        assertFalse(BackupPasswordPolicy.isValid("abcdefghijklmnopqrs")) // 19
    }

    @Test
    fun space_counts_as_a_second_class() {
        // Те же слова с пробелами проходят и без снятия правила.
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
        // Ослабление с ≥14/≥3 — осознанное и проверяемое.
        assertTrue(BackupPasswordPolicy.isValid("Abc1!Abc1!Abc")) // 13 символов
        assertTrue(BackupPasswordPolicy.isValid("Abcdefghijklmn")) // 2 класса
    }

    /**
     * `BACKUP-PASS-NO-DICTIONARY-CHECK`: a common word padded with digits
     * and symbols up to the floor is refused. «Пароль123!» itself is still
     * refused by LENGTH (10 < 12), not by the dictionary. The arms mirror
     * Rust's `min_ffi::tests::backup_passphrase_rejects_decorated_common_word`.
     */
    @Test
    fun decorated_common_word_is_rejected() {
        assertEquals("length of the backlog example", 10, "Пароль123!".length)
        assertFalse(BackupPasswordPolicy.isValid("Пароль123!"))
        for (weak in listOf(
            "Password1234",
            "Пароль12345!",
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
        // same list in `BACKUP_PASS_COMMON_ROOTS`.
        val rust = java.io.File("../../crates/min-ffi/src/lib.rs").readText()
        val block = rust.substringAfter("const BACKUP_PASS_COMMON_ROOTS: &[&str] = &[")
            .substringBefore("];")
        val rustRoots = Regex("\"([^\"]+)\"").findAll(block).map { it.groupValues[1] }.toList()
        assertEquals(rustRoots, BackupPasswordPolicy.COMMON_ROOTS)
    }
}
