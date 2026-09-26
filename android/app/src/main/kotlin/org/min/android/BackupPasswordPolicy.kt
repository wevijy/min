// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * IDEXPORT #3 — политика backup-пароля. Чистые функции, plain-JVM
 * unit-тестируемо (как [RecoveryPasswordPolicy]/[AppLockCrypto]).
 *
 * Порог = **≥12 символов И ≥2 из 4 классов** — ослаблен с ≥14/≥3 по
 * решению автора 2026-08-18 («можно 12 или 14»), взят меньший ради
 * запоминаемости. В AND-gate копию открывает пара «пароль + мнемоника», и
 * когда мнемоника у атакующего уже есть, вся стойкость держится на пароле;
 * замер пола политики — в docblock `ensure_strong_backup_passphrase`
 * (defense-in-depth: UI пре-валидация + Rust финальная проверка).
 *
 * Счётчик классов — слабый инструмент, и замер это показал: «Пароль123!»
 * его проходит, а стоит ≈10 минут перебора на ферме; четыре слова подряд
 * держатся 191 год, но одними строчными правилу не удовлетворяют. Поэтому
 * подсказка зовёт набирать СЛОВА, а требование классов **снимается с
 * длины 20** ([MIN_LEN_WAIVES_CLASSES]) — порог отсекает трёхсловные фразы
 * (~16 символов) и пропускает четырёхсловные. Зеркалит Rust-guard
 * `min_ffi::ensure_strong_backup_passphrase`. zxcvbn НЕ тянем; частое
 * слово, добитое цифрами до пола, отвергается по [COMMON_ROOTS].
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
        "gfhjkm",
        "ghbdtn",
        "пароль",
        "йцукен",
        "йцукенгшщзхъ",
        "фывапролджэ",
        "привет",
        "любовь",
        "солнышко",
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

    /** `true` = пароль удовлетворяет политике #3 (длина И разнообразие). */
    fun isValid(pw: String): Boolean =
        pw.length >= MIN_LEN &&
            (classesOf(pw) >= MIN_CLASSES || pw.length >= MIN_LEN_WAIVES_CLASSES) &&
            pw.filter { it.isLetter() }.lowercase() !in COMMON_ROOTS
}
