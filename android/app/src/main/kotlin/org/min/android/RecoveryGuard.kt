// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * IDEXPORT #1 — детектор несогласованного «brick»-состояния DEK
 * (advisor edge-(b)). Чистая функция, plain-JVM unit-тестируемо.
 *
 * Brick-vector: если `IdentityDek.getOrCreate` при ПУСТЫХ `sec1_dek_*`
 * сгенерит НОВЫЙ random DEK, хотя identity-файлы уже существуют —
 * sealed identity/messages.db станут нерасшифровываемыми (потеря
 * переписок навсегда). Такое возможно лишь при повреждённом/частичном
 * logout-write. Защита: при несогласованности — **loud-throw**, НЕ
 * молчаливая генерация.
 *
 * Согласованные состояния:
 *  - нет identity-файлов            → first-install, генерация DEK ОК.
 *  - identity есть + DEK-blob есть   → норма, грузим.
 *  - identity есть + нет blob + `requiresPassphrase` → ожидаемо после
 *    B2-logout (DEK намеренно стёрт; re-auth его восстановит) — НЕ brick.
 *  - identity есть + нет blob + НЕ `requiresPassphrase` → **brick** —
 *    blob пропал без флага logout'а (частичный/повреждённый write).
 */
object RecoveryGuard {
    fun isInconsistentBrickState(
        identityFilesPresent: Boolean,
        dekBlobPresent: Boolean,
        requiresPassphrase: Boolean,
    ): Boolean =
        identityFilesPresent && !dekBlobPresent && !requiresPassphrase
}
