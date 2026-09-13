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
    fun previous_policy_rejects_would_now_pass() {
        // Ослабление с ≥14/≥3 — осознанное и проверяемое.
        assertTrue(BackupPasswordPolicy.isValid("Abc1!Abc1!Abc")) // 13 символов
        assertTrue(BackupPasswordPolicy.isValid("Abcdefghijklmn")) // 2 класса
    }

    /**
     * `BACKUP-PASS-NO-DICTIONARY-CHECK` — посылка строки закреплена замером, а
     * её ИМЕННОЙ пример из строки бэклога опровергнут.
     *
     * Отсутствие словарной проверки подтверждается положительно: словарное
     * слово с суффиксом длиной ≥12 проходит. А вот «Пароль123!», которым
     * строка бэклога иллюстрирована, `isValid` отвергает — и не за
     * словарность, а за ДЛИНУ: в нём 10 символов при пороге 12. Слабым его
     * проходит счётчик классов, не политика целиком. Разница существенна:
     * читатель, взявший пример на веру, чинил бы не тот механизм.
     *
     * Строка отложена решением автора на post-v1 (`c6a8181`), поэтому здесь
     * фиксируется ФАКТ, а не лечение: словарной проверки нет, и тест обязан
     * покраснеть, когда её заведут, — вместе с решением, что делать с
     * порогом.
     */
    @Test
    fun there_is_no_dictionary_check() {
        assertEquals("замер длины примера из бэклога", 10, "Пароль123!".length)
        assertFalse(
            "«Пароль123!» отвергается ДЛИНОЙ (10 < ${BackupPasswordPolicy.MIN_LEN}), не словарём",
            BackupPasswordPolicy.isValid("Пароль123!"),
        )
        // Тот же словарный корень, тот же суффикс, но длина добрана — проходит.
        assertTrue(
            "словарной проверки нет: слово с суффиксом на 12 символах проходит",
            BackupPasswordPolicy.isValid("Пароль12345!"),
        )
        assertTrue(
            "и латиницей тоже — самая частая форма из утечек",
            BackupPasswordPolicy.isValid("Password1234"),
        )
    }
}
