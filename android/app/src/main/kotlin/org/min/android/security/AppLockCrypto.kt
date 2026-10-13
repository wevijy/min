// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * MSGR-APPLOCK A1 — the crypto core of app lock. Pure functions, WITHOUT
 * the Android Keystore (sealing = A2 [AppLockVault]) and WITHOUT UI — fully
 * plain-JVM unit-testable.
 *
 * Threat model: app lock = a deterrent against physical access to an
 * UNLOCKED device, on top of SEC-1 (at-rest encryption =
 * the SEC-1 task, NOT the app lock's). The PIN is low-entropy (4–12 digits) ⇒
 * the hash = **PBKDF2WithHmacSHA256, iters=100k** (defence in depth if the
 * sealed blob ever leaks; the industry standard for low-entropy secrets),
 * and the blob itself is additionally Keystore-sealed in A2.
 * The comparison is **constant-time** ([MessageDigest.isEqual]).
 */
object AppLockCrypto {
    private const val PBKDF2_ALGO = "PBKDF2WithHmacSHA256"
    private const val PBKDF2_ITERATIONS = 100_000
    private const val HASH_BITS = 256
    private const val HASH_LEN = HASH_BITS / 8 // 32
    private const val SALT_LEN = 16

    /** Minimum/maximum PIN length. 4 = UX minimum (numpad), */
    /** 12 = the upper bound for a security-conscious user. */
    private const val PIN_MIN = 4
    private const val PIN_MAX = 12

    private val rng = SecureRandom()

    /** A PIN is valid = ASCII digits only, length [PIN_MIN]..[PIN_MAX]. */
    fun isValidPin(pin: String): Boolean =
        pin.length in PIN_MIN..PIN_MAX && pin.all { it in '0'..'9' }

    /** A fresh cryptographically random salt ([SALT_LEN] bytes). */
    fun newSalt(): ByteArray = ByteArray(SALT_LEN).also { rng.nextBytes(it) }

    /**
     * PBKDF2 hash of the PIN with the salt. `pin.toCharArray()` (not `String`) —
     * `PBEKeySpec` zeroes the passed array via `clearPassword()`,
     * minimising the secret's lifetime on the heap.
     */
    fun hashPin(pin: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(pin.toCharArray(), salt, PBKDF2_ITERATIONS, HASH_BITS)
        return try {
            SecretKeyFactory.getInstance(PBKDF2_ALGO).generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    /**
     * Check a PIN against a `salt ‖ hash` credential. The comparison is
     * constant-time ([MessageDigest.isEqual]) — with no timing leak about the
     * number of matching bytes.
     */
    fun verifyPin(pin: String, credential: ByteArray): Boolean {
        val unpacked = unpack(credential) ?: return false
        val (salt, expected) = unpacked
        return MessageDigest.isEqual(hashPin(pin, salt), expected)
    }

    /** Pack `salt(16) ‖ hash(32)` into one blob (for sealing in A2). */
    fun pack(salt: ByteArray, hash: ByteArray): ByteArray = salt + hash

    /** Unpack a credential. `null` = a bad length (corruption/tampering). */
    fun unpack(credential: ByteArray): Pair<ByteArray, ByteArray>? {
        if (credential.size != SALT_LEN + HASH_LEN) return null
        return credential.copyOfRange(0, SALT_LEN) to
            credential.copyOfRange(SALT_LEN, SALT_LEN + HASH_LEN)
    }

    /** Create a credential for a new PIN (a fresh salt + hash, packed). */
    fun makeCredential(pin: String): ByteArray {
        val salt = newSalt()
        return pack(salt, hashPin(pin, salt))
    }

    /**
     * The lockout delay before the next attempt after
     * `failedAttempts` consecutive wrong entries. Exponential backoff with
     * a ceiling: 0→0, 1→1s, 2→5s, 3→30s, ≥4→60s.
     *
     * Tradeoff (security ↔ UX): an aggressive lockout slows brute force of 10^4
     * combinations more, but penalises fat-finger errors. The curve
     * spares 1–2 misses (a typical typo) and rises sharply from attempt 3 on.
     *
     * The counter is persistent (BUG-NEW-5): it is stored in [SharedPreferences]
     * and incremented BEFORE the PIN check itself (on the verify side
     * in [AppLockVault.verify]). This closes the ADB-loop bypass — an attacker
     * with `am force-stop` + re-spawn cannot reset the counter: the value
     * is committed synchronously before the process can die.
     */
    fun throttleDelayMs(failedAttempts: Int): Long = when {
        failedAttempts <= 0 -> 0L
        failedAttempts == 1 -> 1_000L
        failedAttempts == 2 -> 5_000L
        failedAttempts == 3 -> 30_000L
        else -> 60_000L
    }
}
