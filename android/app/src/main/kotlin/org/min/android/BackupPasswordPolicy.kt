package org.min.android

/**
 * IDEXPORT #3 — политика backup-пароля. Чистые функции, plain-JVM
 * unit-тестируемо (как [RecoveryPasswordPolicy]/[AppLockCrypto]).
 *
 * Строже #1 ([RecoveryPasswordPolicy] ≥8+≥2): blast-radius backup'а =
 * ВЕСЬ архив (identity + DEK + messages.db) на ЛЮБОМ устройстве,
 * навсегда. Порог = **≥14 символов И ≥3 из 4 классов**. Зеркалит
 * Rust-guard `min_ffi::ensure_strong_backup_passphrase` (defense-in-
 * depth: UI пре-валидация + Rust финальная проверка). zxcvbn НЕ тянем.
 */
object BackupPasswordPolicy {
    const val MIN_LEN = 14
    private const val MIN_CLASSES = 3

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

    /** `true` = пароль удовлетворяет политике #3 (длина И разнообразие). */
    fun isValid(pw: String): Boolean =
        pw.length >= MIN_LEN && classesOf(pw) >= MIN_CLASSES
}
