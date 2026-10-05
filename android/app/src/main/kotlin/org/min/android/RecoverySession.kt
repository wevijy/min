// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.SharedPreferences
import kotlinx.coroutines.delay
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
class RecoverySession(
    private val store: LockStore,
    private val lock: AppLockVault,
    /** `true` iff [password] unwraps the base64 recovery blob (FFI `recovery_unwrap_dek`). */
    private val opens: suspend (blobB64: String, password: String) -> Boolean,
    /** Throttle pause; tests pass a recorder (the AppLockVault seam). */
    private val sleeper: suspend (Long) -> Unit = { ms -> if (ms > 0) delay(ms) },
) {

    private val _requires = MutableStateFlow(store.bool(KEY_REQUIRES_PASSPHRASE))

    /** Нужен recovery-пароль для входа (B2 после logout'а). Реактивно. */
    val requires: StateFlow<Boolean> = _requires.asStateFlow()

    /** Recovery-пароль сконфигурирован (logout без этого запрещён). */
    fun isSet(): Boolean = store.bool(KEY_RECOVERY_SET)

    /** Base64 recovery-blob (FFI `recovery_wrap_dek`) или `null`. */
    fun recoveryBlob(): String? = store.string(KEY_RECOVERY_BLOB)

    /** The secret that must be shown before touching the recovery password or exporting. */
    enum class Proof {
        /** The current recovery password. */
        RECOVERY_PASSWORD,

        /** The app-lock PIN: no recovery password yet, but the lock is on. */
        PIN,

        /** Neither exists; holding the unlocked phone is all there is to prove. */
        NONE,
    }

    /** Which secret [authenticate] expects right now (TASK-211). */
    fun proof(): Proof = when {
        isSet() -> Proof.RECOVERY_PASSWORD
        lock.isEnabled() -> Proof.PIN
        else -> Proof.NONE
    }

    /**
     * Fresh authentication for a sensitive step: [secret] is checked against
     * whatever [proof] names. Without it anyone holding an unlocked phone
     * could set their own recovery password and pass the export gate with it,
     * or log the owner out (TASK-211).
     */
    suspend fun authenticate(secret: String): Boolean = when (proof()) {
        Proof.RECOVERY_PASSWORD -> recoveryBlob()?.let { opens(it, secret) } ?: false
        Proof.PIN -> lock.verify(secret)
        Proof.NONE -> true
    }

    /**
     * Задать/сменить recovery-пароль: атомарно blob + `recovery_set`
     * (один write — паттерн `AppLockVault.setPin`). Только после
     * [authenticate] секретом [current]; при отказе ничего не пишет.
     */
    suspend fun persistPassword(blobB64: String, current: String): Boolean {
        if (!authenticate(current)) return false
        store.write(
            strings = mapOf(KEY_RECOVERY_BLOB to blobB64),
            bools = mapOf(KEY_RECOVERY_SET to true),
        )
        return true
    }

    /**
     * B2-logout: ОДИН atomic write — поднять `requires_passphrase` И
     * стереть Keystore-wrapped DEK (`sec1_dek_*`). Только если пароль
     * задан (Fork C; defense-at-boundary как `AppLockVault`) и [password]
     * его открывает (TASK-211); при отказе ничего не пишет.
     */
    suspend fun logout(password: String): Boolean {
        check(isSet()) { "recovery-пароль не задан — logout запрещён" }
        if (!authenticate(password)) return false
        store.write(
            strings = mapOf(
                IdentityDek.PREF_DEK_CT to null,
                IdentityDek.PREF_DEK_IV to null,
            ),
            bools = mapOf(KEY_REQUIRES_PASSPHRASE to true),
        )
        _requires.value = true
        return true
    }

    /** Failed RecoveryGate attempts, persistent: a restart does not reset it. */
    fun reauthFailures(): Int = store.int(KEY_REAUTH_FAILED)

    /**
     * One throttled RecoveryGate attempt (TASK-213). [attempt] returns the
     * unwrapped value or `null` for a wrong password. Order as in
     * [AppLockVault.verify]: raise the counter (one commit) → pause by the
     * curve from the prior count → attempt → reset on success. The counter
     * is written before the attempt runs, so killing the app mid-attempt
     * does not erase it.
     */
    suspend fun <T : Any> throttledReauth(attempt: suspend () -> T?): T? {
        val prior = reauthFailures()
        store.write(ints = mapOf(KEY_REAUTH_FAILED to prior + 1))
        sleeper(AppLockCrypto.throttleDelayMs(prior))
        val result = attempt() ?: return null
        store.write(ints = mapOf(KEY_REAUTH_FAILED to 0))
        return result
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
        const val KEY_REAUTH_FAILED = "recovery_reauth_failed"

        /** Боевой сеанс поверх `MinApp.prefs` + проверенный atomic-store. */
        fun real(
            prefs: SharedPreferences,
            opens: suspend (blobB64: String, password: String) -> Boolean,
        ): RecoverySession =
            RecoverySession(AppLockVault.sharedStore(prefs), AppLockVault.real(prefs), opens)
    }
}
