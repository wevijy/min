// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

import android.content.SharedPreferences
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.min.android.security.AppLockCrypto
import org.min.android.security.AppLockVault
import org.min.android.security.IdentityDek
import org.min.android.security.LockStore
import org.min.android.security.PrefsWriteFailed

/**
 * IDEXPORT #1 — state of the recovery session (in parallel with [di.AppContainer]).
 * Owns the atomic prefs transitions logout/set/re-auth and the reactive
 * `requires` flag for the gate composition in `MainActivity`.
 *
 * The seam = [LockStore] (the same atomic `commit()` write as
 * APPLOCK-enable). Logic without Keystore/Compose → plain-JVM unit
 * (fake store); the real Keystore re-wrap = [IdentityDek] instrumented.
 *
 * **🔴 BRICK-critical:** the logout transition = EXACTLY ONE atomic write
 * (`requires_passphrase=true` + remove `sec1_dek_ct/iv`). A crash window
 * between deleting the blob and setting the flag → next boot `getOrCreate`
 * generates a new random DEK → the sealed identity/messages.db are unreadable
 * FOREVER. This is the **inverse** of APPLOCK atomic-enable.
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

    /** A recovery password is needed to sign in (B2 after logout). Reactive. */
    val requires: StateFlow<Boolean> = _requires.asStateFlow()

    /** A recovery password is configured (logout is forbidden without it). */
    fun isSet(): Boolean = store.bool(KEY_RECOVERY_SET)

    /** Base64 recovery blob (FFI `recovery_wrap_dek`) or `null`. */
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
     * Set/change the recovery password: atomically blob + `recovery_set`
     * (one write — the pattern of `AppLockVault.setPin`). Only after
     * [authenticate] with the secret [current]; on refusal nothing is written.
     * A write the disk refused throws [PrefsWriteFailed] (TASK-538).
     */
    suspend fun persistPassword(blobB64: String, current: String): Boolean {
        if (!authenticate(current)) return false
        val saved = store.write(
            strings = mapOf(KEY_RECOVERY_BLOB to blobB64),
            bools = mapOf(KEY_RECOVERY_SET to true),
        )
        if (!saved) throw PrefsWriteFailed("recovery password")
        return true
    }

    /**
     * B2-logout: ONE atomic write — raise `requires_passphrase` AND
     * erase the Keystore-wrapped DEK (`sec1_dek_*`). Only if the password
     * is set (Fork C; defense-at-boundary like `AppLockVault`) and [password]
     * opens it (TASK-211); on refusal nothing is written. A write the disk
     * refused throws [PrefsWriteFailed] (TASK-538).
     */
    suspend fun logout(password: String): Boolean {
        check(isSet()) { "recovery password is not set — logout forbidden" }
        if (!authenticate(password)) return false
        val saved = store.write(
            strings = mapOf(
                IdentityDek.PREF_DEK_CT to null,
                IdentityDek.PREF_DEK_IV to null,
            ),
            bools = mapOf(KEY_REQUIRES_PASSPHRASE to true),
        )
        if (!saved) throw PrefsWriteFailed("logout")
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
     * does not erase it. TASK-538: a raise the disk refused throws
     * [PrefsWriteFailed] and runs no attempt — fail closed.
     */
    suspend fun <T : Any> throttledReauth(attempt: suspend () -> T?): T? {
        val prior = reauthFailures()
        if (!store.write(ints = mapOf(KEY_REAUTH_FAILED to prior + 1))) throw PrefsWriteFailed("re-auth counter")
        sleeper(AppLockCrypto.throttleDelayMs(prior))
        val result = attempt() ?: return null
        store.write(ints = mapOf(KEY_REAUTH_FAILED to 0))
        return result
    }

    /**
     * Finish the re-auth: clear `requires_passphrase` (one write).
     * The caller called `IdentityDek.store(dek)` (re-wrap) BEFORE this —
     * the order guarantees: a crash between the re-wrap and clearing the flag → next
     * boot is RecoveryGate again, the re-wrap is idempotent → NOT brick.
     */
    fun completeReauth() {
        // TASK-546: a refused write is safe and is not reported: the flag
        // stays set on disk, so the next start asks for the password again —
        // the stricter side; nothing opens without it.
        store.write(bools = mapOf(KEY_REQUIRES_PASSPHRASE to false))
        _requires.value = false
    }

    companion object {
        const val KEY_REQUIRES_PASSPHRASE = "requires_passphrase"
        const val KEY_RECOVERY_SET = "recovery_set"
        const val KEY_RECOVERY_BLOB = "recovery_dek_blob"
        const val KEY_REAUTH_FAILED = "recovery_reauth_failed"

        /** Live session on top of `MinApp.prefs` + the verified atomic store. */
        fun real(
            prefs: SharedPreferences,
            opens: suspend (blobB64: String, password: String) -> Boolean,
        ): RecoverySession =
            RecoverySession(AppLockVault.sharedStore(prefs), AppLockVault.real(prefs), opens)
    }
}
