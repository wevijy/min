// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * IDEXPORT #1 — политика recovery-пароля. Чистые функции, plain-JVM
 * unit-тестируемо (как [AppLockCrypto]).
 *
 * Модель: recovery-пароль **криптографически** защищает 32-байтовый
 * device-DEK через Argon2id (Rust `min_crypto::recovery`). Это НЕ
 * 4–12-значный PIN app-lock'а (тот — UI-deterrent поверх SEC-1). Поэтому
 * порог выше: ≥8 символов И ≥2 класса символов (advisor: разумный
 * #1-минимум; форс-«сильный» зарезервирован за #3 PQ-backup).
 *
 * **#1 ≠ BIP39 25-е-слово-passphrase** — разные звери (см.
 * `min_crypto::recovery` модуль-док).
 */
object RecoveryPasswordPolicy {
    const val MIN_LEN = 8
    private const val MIN_CLASSES = 2

    /** Класс символа: нижний/верхний регистр, цифра, прочее (символ). */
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

    /** `true` = пароль удовлетворяет политике #1 (длина И разнообразие). */
    fun isValid(pw: String): Boolean =
        pw.length >= MIN_LEN && classesOf(pw) >= MIN_CLASSES
}
