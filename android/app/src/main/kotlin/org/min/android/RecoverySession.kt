// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * IDEXPORT #1 — состояние recovery-сеанса (параллельно [di.AppContainer]).
 * Владеет атомарными prefs-переходами logout/set/re-auth и реактивным
 * флагом `requires` для gate-композиции в `MainActivity`.
 *
 * Шов = [LockStore] (тот же атомарный `commit()`-write, что
 * APPLOCK-enable). Логика без Keystore/Compose → plain-JVM unit
 * (fake-store), реальный Keystore re-wrap = [IdentityDek] instrumented.
 *
 * **🔴 BRICK-критично:** logout-переход = РОВНО ОДИН atomic write
 * (`requires_passphrase=true` + remove `sec1_dek_ct/iv`). Краш-окно
 * между удалением blob'а и установкой флага → next boot `getOrCreate`
 * генерит новый random DEK → sealed identity/messages.db нечитаемы
 * НАВСЕГДА. Это **inverse** APPLOCK atomic-enable.
 */
class RecoverySession(private val store: LockStore) {

    private val _requires = MutableStateFlow(store.bool(KEY_REQUIRES_PASSPHRASE))

    /** Нужен recovery-пароль для входа (B2 после logout'а). Реактивно. */
    val requires: StateFlow<Boolean> = _requires.asStateFlow()

    /** Recovery-пароль сконфигурирован (logout без этого запрещён). */
    fun isSet(): Boolean = store.bool(KEY_RECOVERY_SET)

    /** Base64 recovery-blob (FFI `recovery_wrap_dek`) или `null`. */
    fun recoveryBlob(): String? = store.string(KEY_RECOVERY_BLOB)

    /**
     * Задать/сменить recovery-пароль: атомарно blob + `recovery_set`
     * (один write — паттерн `AppLockVault.setPin`).
     */
    fun persistPassword(blobB64: String) {
        store.write(
            strings = mapOf(KEY_RECOVERY_BLOB to blobB64),
            bools = mapOf(KEY_RECOVERY_SET to true),
        )
    }

    /**
     * B2-logout: ОДИН atomic write — поднять `requires_passphrase` И
     * стереть Keystore-wrapped DEK (`sec1_dek_*`). Только если пароль
     * задан (Fork C; defense-at-boundary как `AppLockVault`).
     */
    fun logout() {
        check(isSet()) { "recovery-пароль не задан — logout запрещён" }
        store.write(
            strings = mapOf(
                IdentityDek.PREF_DEK_CT to null,
                IdentityDek.PREF_DEK_IV to null,
            ),
            bools = mapOf(KEY_REQUIRES_PASSPHRASE to true),
        )
        _requires.value = true
    }

    /**
     * Завершить re-auth: снять `requires_passphrase` (один write).
     * Caller ДО этого вызвал `IdentityDek.store(dek)` (re-wrap) —
     * порядок гарантирует: краш между re-wrap и снятием флага → next
     * boot снова RecoveryGate, re-wrap идемпотентен → НЕ brick.
     */
    fun completeReauth() {
        store.write(bools = mapOf(KEY_REQUIRES_PASSPHRASE to false))
        _requires.value = false
    }

    companion object {
        const val KEY_REQUIRES_PASSPHRASE = "requires_passphrase"
        const val KEY_RECOVERY_SET = "recovery_set"
        const val KEY_RECOVERY_BLOB = "recovery_dek_blob"

        /** Боевой сеанс поверх `MinApp.prefs` + проверенный atomic-store. */
        fun real(prefs: SharedPreferences): RecoverySession =
            RecoverySession(AppLockVault.sharedStore(prefs))
    }
}
