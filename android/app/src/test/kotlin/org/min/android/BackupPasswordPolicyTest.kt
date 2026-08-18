package org.min.android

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
        // удовлетворяет, но стоит 191 год перебора против 10 минут у
        // «Пароль123!», который правило пропускает.
        assertTrue(BackupPasswordPolicy.isValid("horsebatterystapleclip")) // 22
        assertFalse(BackupPasswordPolicy.isValid("abcdefghijklmnopqrs")) // 19
    }

    @Test
    fun space_counts_as_a_second_class() {
        // Те же слова с пробелами проходят и без снятия правила.
        assertTrue(BackupPasswordPolicy.isValid("horse battery clip"))
    }

    @Test
    fun previous_policy_rejects_would_now_pass() {
        // Ослабление с ≥14/≥3 — осознанное и проверяемое.
        assertTrue(BackupPasswordPolicy.isValid("Abc1!Abc1!Abc")) // 13 символов
        assertTrue(BackupPasswordPolicy.isValid("Abcdefghijklmn")) // 2 класса
    }
}
