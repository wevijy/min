// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.annotation.SuppressLint
import android.content.SharedPreferences
import android.os.SystemClock
import android.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import timber.log.Timber

/**
 * MSGR-APPLOCK A2 — storage of the credential ([AppLockCrypto] salt‖hash)
 * + flags, sealed in the Keystore.
 *
 * Raw-bytes sealer. A seam (like the SEC-1c [ValueSealer]): the production
 * [AppLockSealer] requires the Android Keystore (absent on plain JVM) →
 * the vault logic is tested with a fake sealer, the crypto primitive —
 * instrumented (precedent: SEC-1c [PrefSealer]/PrefSealerInstrumentedTest).
 */
interface ByteSealer {
    /** Seal raw bytes → an opaque sentineled blob. */
    fun seal(plaintext: ByteArray): String

    /** Unseal. `null` = corrupt/foreign/no sentinel (damage or tampering). */
    fun unseal(blob: String): ByteArray?
}

/**
 * Production [ByteSealer]: AES-256-GCM on a hardware-backed Keystore key.
 * The crypto scheme is verbatim [PrefSealer] (proven on device), but a **separate
 * alias** `min_applock_pin_master` (key isolation: a wipe or compromise of the
 * app-lock domain does not touch SEC-1/SEC-1c; no cross-domain
 * GCM-IV reuse) — the same link as [IdentityDek]↔[PrefSealer].
 *
 * Difference from SEC-1c: the sentinel `"s1c_pin:"` lives **in the sealer**, not in
 * the decorator. SEC-1c's decorator checks the prefix BEFORE unseal, so an
 * unsealed write reads as missing. Here the feature is new — there are NO
 * unsealed values → no decorator needed →
 * the sentinel is encapsulated in the sealer (simpler, fewer moving parts).
 *
 * Error policy: log + `null` (a corrupt blob = "PIN not set" → the vault
 * degrades to "lock off", it does not brick the app; mirrors
 * [PrefSealer] log+null, not the loud throw of [IdentityDek]).
 */
object AppLockSealer : ByteSealer {

    private const val MASTER_ALIAS = "min_applock_pin_master"
    private const val SENTINEL = "s1c_pin:"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_LEN = 12 // AndroidKeyStore GCM requires exactly 12 bytes

    override fun seal(plaintext: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ENCRYPT without GCMParameterSpec: with a Keystore key a manual IV
        // throws InvalidAlgorithmParameterException — the provider supplies the IV
        // (as PrefSealer/IdentityDek.wrap does).
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKeystoreMasterKey(MASTER_ALIAS))
        val ct = cipher.doFinal(plaintext)
        return SENTINEL + Base64.encodeToString(cipher.iv + ct, Base64.NO_WRAP)
    }

    override fun unseal(blob: String): ByteArray? {
        if (!blob.startsWith(SENTINEL)) return null
        return try {
            val packed = Base64.decode(blob.removePrefix(SENTINEL), Base64.NO_WRAP)
            val iv = packed.copyOfRange(0, GCM_IV_LEN)
            val ct = packed.copyOfRange(GCM_IV_LEN, packed.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                getOrCreateKeystoreMasterKey(MASTER_ALIAS),
                GCMParameterSpec(GCM_TAG_BITS, iv),
            )
            cipher.doFinal(ct)
        } catch (e: Exception) {
            Timber.w(e, "app lock: unseal failed, treating as no-PIN")
            null
        }
    }
}

/**
 * TASK-538: a settings write the disk refused — `SharedPreferences.commit()`
 * says `false` instead of throwing. Thrown by the steps whose success the
 * screen reports ("PIN set", "lock off"), so the screen shows a refusal.
 */
class PrefsWriteFailed(what: String) : java.io.IOException("settings write refused: $what")

/**
 * Storage of the app-lock state. A seam: production = [SharedPreferences]
 * (atomic `edit().apply()` — all keys in one commit), the fake =
 * in-memory (plain JVM unit). [write] is batch-atomic — the load-bearing
 * invariant for the enable flow.
 */
interface LockStore {
    fun string(key: String): String?
    fun bool(key: String): Boolean
    fun int(key: String): Int

    /**
     * Atomically write a set of keys (one commit). A `null` value means
     * remove. One commit ⇒ a partial state cannot be observed
     * (advisor: otherwise `enabled=true` without a PIN, on a kill between writes,
     * = a permanent lockout / bypass bug).
     *
     * TASK-538: `false` = the disk refused the write; nothing changed.
     */
    fun write(
        strings: Map<String, String?> = emptyMap(),
        bools: Map<String, Boolean> = emptyMap(),
        ints: Map<String, Int> = emptyMap(),
    ): Boolean
}

/**
 * App-lock logic over [LockStore] + [ByteSealer]. No UI/Keystore/
 * Android dependencies in the logic → unit-testable on plain JVM.
 *
 * **Atomic enable flow (advisor-mandatory):** the lock is enabled
 * ONLY together with writing the credential ([setPin] — one atomic
 * [LockStore.write]). The toggle in Settings does NOT persist `enabled=true`
 * by itself — it only opens the PIN-set screen; `enabled` is true
 * only if a PIN exists. Otherwise a race: enabled-without-PIN ⇒ either a permanent
 * lockout, or a bypass.
 */
class AppLockVault(
    private val store: LockStore,
    private val sealer: ByteSealer,
    private val sleeper: suspend (Long) -> Unit = { ms -> if (ms > 0) delay(ms) },
    /**
     * TASK-571: a monotonic clock in ms the pause is counted on. Production
     * passes `SystemClock.elapsedRealtime` ([real]): it counts deep sleep and
     * no settings change moves it, as a wall clock would.
     */
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    /** The lock is on (= a PIN is set and active). */
    fun isEnabled(): Boolean = store.bool(KEY_ENABLED)

    /** Biometric unlock is allowed (optional, on top of the PIN). */
    fun isBiometricEnabled(): Boolean = store.bool(KEY_BIO)

    /** A sealed credential is present. */
    fun hasCredential(): Boolean = store.string(KEY_CRED) != null

    /** Current persistent counter of failed attempts (BUG-NEW-5). */
    fun failedAttempts(): Int = store.int(KEY_FAILED)

    /**
     * TASK-571: how much of the pause the misses so far earned is left, in
     * ms — counted from the last miss, so the screen shows it right after
     * the miss and the next [verify] waits only what is left, not the whole
     * pause again. No miss recorded, or a clock behind it (a reboot resets
     * it): the whole pause.
     */
    fun pauseRemainingMs(): Long = remainingMs(failedAttempts())

    private fun remainingMs(prior: Int): Long {
        val pause = AppLockCrypto.throttleDelayMs(prior)
        val at = store.string(KEY_FAILED_AT)?.toLongOrNull() ?: return pause
        val now = clock()
        val elapsed = if (now >= at) now - at else 0L
        return (pause - elapsed).coerceIn(0L, pause)
    }

    /**
     * `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: what is allowed to do with
     * showing the BIP39 mnemonic right now.
     *
     * The mnemonic gate read [isEnabled], and "Forgot PIN?" cleared exactly this flag —
     * one tap on the lock screen revealed the identity's master secret. The flag
     * [KEY_PIN_LOST] survives [forgotPinReset] and keeps the gate closed.
     */
    fun secretAccess(): SecretAccess = when {
        isEnabled() -> SecretAccess.GATED
        store.bool(KEY_PIN_LOST) -> SecretAccess.DENIED
        else -> SecretAccess.OPEN
    }

    /** States of the secret gate (mnemonic). See [secretAccess]. */
    enum class SecretAccess {
        /** The lock is absent and was not reset — show immediately. */
        OPEN,

        /** The lock is on — ask for the PIN/biometric with a fresh check. */
        GATED,

        /**
         * The PIN was reset via the "Forgot PIN?" escape — ownership is proven by nothing.
         * The state is **irreversible**: a new PIN does not clear it, otherwise
         * an attacker would only need "Forgot PIN?" → set 0000 → show the phrase.
         * The cost is stated explicitly: the user has already written the phrase down (the screen
         * itself warns about this), and there is no second proof of ownership on the
         * device.
         */
        DENIED,
    }

    /**
     * Set the PIN and atomically enable the lock. `require` duplicates the
     * policy of [AppLockCrypto.isValidPin] at the vault boundary (we do not
     * rely on the caller having validated). Resets the failed-attempts counter
     * (a new PIN = a new history). A write the disk refused throws
     * [PrefsWriteFailed] (TASK-538).
     */
    fun setPin(pin: String) {
        require(AppLockCrypto.isValidPin(pin)) { "PIN policy violation" }
        val blob = sealer.seal(AppLockCrypto.makeCredential(pin))
        val saved = store.write(
            strings = mapOf(KEY_CRED to blob, KEY_FAILED_AT to null),
            bools = mapOf(KEY_ENABLED to true),
            ints = mapOf(KEY_FAILED to 0),
        )
        if (!saved) throw PrefsWriteFailed("app-lock PIN")
    }

    /**
     * Check the PIN with persistent throttling (BUG-NEW-5).
     *
     * The order is DELIBERATE (advisor): `increment+commit → sleep →
     * hash+compare → reset-on-success`. If we incremented AFTER the
     * sleep, an attacker with ADB access could do `am force-stop`
     * during the delay and the counter would never grow — the exponent
     * would never kick in. With our order: a force-stop during the
     * sleep leaves the counter incremented, and the next attempt
     * gets a longer delay.
     *
     * No credential / corrupt blob → `false` WITHOUT an increment (this is not a
     * "wrong PIN" but a missing configuration).
     *
     * TASK-538 (security review): an increment the disk refused throws
     * [PrefsWriteFailed] before the PIN is checked — fail closed; otherwise
     * every attempt would be checked with the throttle never growing.
     *
     * TASK-571: the sleep is what is left of the pause since the last miss
     * ([pauseRemainingMs]), which the screen shows right after it; a miss
     * records its moment. A force-stop in the sleep records none, so the
     * next attempt still waits from the last real miss, its pause grown.
     */
    suspend fun verify(pin: String): Boolean {
        val blob = store.string(KEY_CRED) ?: return false
        val cred = sealer.unseal(blob) ?: return false
        val prior = store.int(KEY_FAILED)
        // 1) Increment FIRST (closes the ADB-loop bypass).
        if (!store.write(ints = mapOf(KEY_FAILED to prior + 1))) throw PrefsWriteFailed("failed-attempts counter")
        // 2) Sleep along the curve FROM prior (on the very first attempt — 0),
        //    less what passed since the last miss (TASK-571).
        sleeper(remainingMs(prior))
        // 3) Verify; on success reset the counter in one commit.
        // TASK-190: PBKDF2 (100k iterations) off the caller's dispatcher —
        // every caller is a UI coroutine on the main thread.
        val ok = withContext(Dispatchers.Default) { AppLockCrypto.verifyPin(pin, cred) }
        if (ok) {
            store.write(strings = mapOf(KEY_FAILED_AT to null), ints = mapOf(KEY_FAILED to 0))
        } else if (!store.write(strings = mapOf(KEY_FAILED_AT to clock().toString()))) {
            throw PrefsWriteFailed("moment of the miss")
        }
        return ok
    }

    /**
     * Turn biometric unlock on — only with a PIN set and proven by [pin]
     * (TASK-210): biometrics is a second way through the gate, and adding
     * one must cost the same proof as removing the gate. `false` = wrong PIN
     * or no PIN, nothing changed.
     */
    suspend fun enableBiometric(pin: String): Boolean {
        if (!isEnabled() || !verify(pin)) return false
        if (!store.write(bools = mapOf(KEY_BIO to true))) throw PrefsWriteFailed("biometric on")
        return true
    }

    /**
     * Turn biometric unlock off. Narrows access, so no proof is asked.
     * A write the disk refused throws [PrefsWriteFailed] (TASK-538).
     */
    fun disableBiometric() {
        if (!store.write(bools = mapOf(KEY_BIO to false))) throw PrefsWriteFailed("biometric off")
    }

    /**
     * Fully disable the lock: atomically erase the credential, the flags and the
     * failed-attempts counter (the PIN is gone — the counter is dead state).
     *
     * TASK-210: only with the current [pin]. Being inside Settings proves
     * nothing — an unlocked phone in someone else's hands is there too, and
     * a disabled lock opens the mnemonic ([secretAccess] = OPEN). `false` =
     * wrong PIN, nothing changed. The "Forgot PIN?" path is [forgotPinReset],
     * and it is separate precisely because ownership is NOT proven there.
     */
    suspend fun disable(pin: String): Boolean {
        if (!verify(pin)) return false
        val saved = store.write(
            strings = mapOf(KEY_CRED to null, KEY_FAILED_AT to null),
            bools = mapOf(KEY_ENABLED to false, KEY_BIO to false),
            ints = mapOf(KEY_FAILED to 0),
        )
        if (!saved) throw PrefsWriteFailed("app lock off")
        return true
    }

    /**
     * `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: the "Forgot PIN?" escape.
     * It clears the lock exactly like [disable] and, with the **same single** write,
     * sets [KEY_PIN_LOST] — the mark "the lock was removed without proving ownership".
     *
     * The mark is read by [secretAccess]: showing the mnemonic after such a reset
     * is closed for good. Without it, the composition of two gates gave an authorization
     * bypass: tap "Forgot PIN?" → the neighbouring screen → the BIP39 mnemonic
     * (= the identity's master secret and the key to the backup archive).
     * A write the disk refused throws [PrefsWriteFailed] (TASK-538).
     */
    fun forgotPinReset() {
        val saved = store.write(
            strings = mapOf(KEY_CRED to null, KEY_FAILED_AT to null),
            bools = mapOf(KEY_ENABLED to false, KEY_BIO to false, KEY_PIN_LOST to true),
            ints = mapOf(KEY_FAILED to 0),
        )
        if (!saved) throw PrefsWriteFailed("PIN reset")
    }

    companion object {
        const val KEY_ENABLED = "applock_enabled"
        const val KEY_CRED = "applock_cred_sealed"
        const val KEY_BIO = "applock_biometric"
        const val KEY_FAILED = "min_applock_failed_attempts"

        /** TASK-571: [clock] at the last miss, as a decimal string. */
        const val KEY_FAILED_AT = "min_applock_failed_at"

        /** Survives [forgotPinReset]: "PIN reset without proof of ownership". */
        const val KEY_PIN_LOST = "applock_pin_lost"

        /**
         * Production [LockStore] over [SharedPreferences] (atomic edit).
         * META-1: keys in [MinApp.SEALED_PREF_KEYS] are sealed by
         * [SealingLockStore]; the app-lock keys pass through unchanged.
         */
        fun sharedStore(prefs: SharedPreferences): LockStore =
            SealingLockStore(rawStore(prefs), PrefSealer, MinApp.SEALED_PREF_KEYS)

        /** The unsealed [LockStore] over [prefs]; `internal` for tests (TASK-538). */
        internal fun rawStore(prefs: SharedPreferences): LockStore = object : LockStore {
            override fun string(key: String): String? = prefs.getString(key, null)
            override fun bool(key: String): Boolean = prefs.getBoolean(key, false)
            override fun int(key: String): Int = prefs.getInt(key, 0)
            // ApplySharedPref: `.commit()` DELIBERATELY (see below —
            // the security-critical atomic write must be durable against a kill). BUG-NEW-5:
            // failed attempts are incremented on the HOT path of verify(),
            // so commit() is now called on every attempt —
            // this is intentional: only a sync write closes the ADB-loop bypass
            // (an async apply() could be interrupted by `am force-stop`
            // before the actual write to disk). The cost of 1 fsync per PIN entry
            // is acceptable (a rare user action, not a loop).
            @SuppressLint("ApplySharedPref")
            override fun write(
                strings: Map<String, String?>,
                bools: Map<String, Boolean>,
                ints: Map<String, Int>,
            ): Boolean {
                val before = prefs.all
                val e = prefs.edit()
                strings.forEach { (k, v) -> if (v == null) e.remove(k) else e.putString(k, v) }
                bools.forEach { (k, v) -> e.putBoolean(k, v) }
                ints.forEach { (k, v) -> e.putInt(k, v) }
                // commit() (sync), NOT apply(): security-critical
                // atomic-enable + persistent failed-attempts. apply()
                // schedules an async write — a kill between schedule and flush
                // could leave enabled-without-PIN or lose
                // failed-attempts increment (ADB-loop bypass).
                if (e.commit()) return true
                // TASK-538: a refused commit() has already put the values in
                // memory; this process would run on what the disk does not
                // hold (a logout would drop the wrapped DEK here). The old
                // values go back, in memory at least — the disk still has them.
                val back = prefs.edit()
                (strings.keys + bools.keys + ints.keys).forEach { k ->
                    when (val old = before[k]) {
                        is String -> back.putString(k, old)
                        is Boolean -> back.putBoolean(k, old)
                        is Int -> back.putInt(k, old)
                        else -> back.remove(k)
                    }
                }
                back.commit()
                return false
            }
        }

        /** Production vault over `MinApp.prefs` + the Keystore sealer. */
        fun real(prefs: SharedPreferences): AppLockVault =
            AppLockVault(sharedStore(prefs), AppLockSealer, clock = SystemClock::elapsedRealtime)
    }
}
