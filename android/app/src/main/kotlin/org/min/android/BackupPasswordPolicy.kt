package org.min.android

/**
 * IDEXPORT #3 — политика backup-пароля. Чистые функции, plain-JVM
 * unit-тестируемо (как [RecoveryPasswordPolicy]/[AppLockCrypto]).
 *
 * Порог = **≥10 символов И ≥2 из 4 классов** — ослаблен с ≥14/≥3
 * осознанно (decided 2026-08-12 просил «небольшой» пароль) и ровно на одну
 * ступень: в AND-gate копию открывает пара «пароль + мнемоника», и когда
 * мнемоника у атакующего уже есть, вся стойкость держится на пароле.
 * Замер перебора (Argon2id m=19456 t=2 p=1, 87 догадок/с на ядро) по полу
 * политики: ≥8/≥2 — 19 дней на ферме 10^4 ядер, ≥10/≥2 — 67 лет. Ниже
 * этой ступени гейт ломается за недели.
 *
 * Зеркалит Rust-guard `min_ffi::ensure_strong_backup_passphrase`
 * (defense-in-depth: UI пре-валидация + Rust финальная проверка).
 * zxcvbn НЕ тянем.
 */
object BackupPasswordPolicy {
    const val MIN_LEN = 10
    private const val MIN_CLASSES = 2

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
