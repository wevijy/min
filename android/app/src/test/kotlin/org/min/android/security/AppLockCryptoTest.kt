// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * MSGR-APPLOCK A1 — crypto core (pure JVM). We verify: PIN policy,
 * PBKDF2 determinism for the same salt, divergence for a different salt,
 * verify success/failure, tolerance to a corrupted credential,
 * packing invariance and the throttle curve (security↔UX tradeoff).
 */
class AppLockCryptoTest {

    @Test
    fun pin_policy_digits_only_4_to_12() {
        assertTrue(AppLockCrypto.isValidPin("1234"))
        assertTrue(AppLockCrypto.isValidPin("000000000000")) // 12 = max
        assertFalse(AppLockCrypto.isValidPin("123")) // < 4
        assertFalse(AppLockCrypto.isValidPin("1234567890123")) // 13 > 12
        assertFalse(AppLockCrypto.isValidPin("12a4")) // not a digit
        assertFalse(AppLockCrypto.isValidPin("")) // empty
        assertFalse(AppLockCrypto.isValidPin(" 123")) // space
    }

    @Test
    fun hash_deterministic_for_same_salt_and_pin() {
        val salt = AppLockCrypto.newSalt()
        val h1 = AppLockCrypto.hashPin("4815", salt)
        val h2 = AppLockCrypto.hashPin("4815", salt)
        assertEquals(32, h1.size)
        assertTrue(h1.contentEquals(h2))
    }

    @Test
    fun different_salt_yields_different_hash() {
        val pin = "4815"
        val a = AppLockCrypto.hashPin(pin, AppLockCrypto.newSalt())
        val b = AppLockCrypto.hashPin(pin, AppLockCrypto.newSalt())
        assertFalse("the salt must separate hashes", a.contentEquals(b))
    }

    @Test
    fun different_pin_same_salt_yields_different_hash() {
        val salt = AppLockCrypto.newSalt()
        assertFalse(
            AppLockCrypto.hashPin("0000", salt)
                .contentEquals(AppLockCrypto.hashPin("0001", salt)),
        )
    }

    @Test
    fun new_salt_is_random_and_correct_length() {
        val s1 = AppLockCrypto.newSalt()
        val s2 = AppLockCrypto.newSalt()
        assertEquals(16, s1.size)
        assertFalse("the salt must be random", s1.contentEquals(s2))
    }

    @Test
    fun credential_roundtrip_verify_success_and_failure() {
        val cred = AppLockCrypto.makeCredential("2580")
        assertTrue("correct PIN passes", AppLockCrypto.verifyPin("2580", cred))
        assertFalse("wrong PIN rejected", AppLockCrypto.verifyPin("2581", cred))
        assertFalse("empty PIN rejected", AppLockCrypto.verifyPin("", cred))
    }

    @Test
    fun pack_unpack_invariant() {
        val salt = AppLockCrypto.newSalt()
        val hash = AppLockCrypto.hashPin("9999", salt)
        val packed = AppLockCrypto.pack(salt, hash)
        assertEquals(16 + 32, packed.size)
        val (s, h) = AppLockCrypto.unpack(packed)!!
        assertTrue(s.contentEquals(salt))
        assertTrue(h.contentEquals(hash))
    }

    @Test
    fun unpack_rejects_corrupt_length() {
        assertNull(AppLockCrypto.unpack(ByteArray(10)))
        assertNull(AppLockCrypto.unpack(ByteArray(0)))
        assertNull(AppLockCrypto.unpack(ByteArray(49))) // 1 byte too many
    }

    @Test
    fun verify_on_corrupt_credential_is_false_not_crash() {
        assertFalse(AppLockCrypto.verifyPin("1234", ByteArray(5)))
    }

    @Test
    fun throttle_curve_monotonic_and_capped() {
        assertEquals(0L, AppLockCrypto.throttleDelayMs(0))
        assertEquals(1_000L, AppLockCrypto.throttleDelayMs(1))
        assertEquals(5_000L, AppLockCrypto.throttleDelayMs(2))
        assertEquals(30_000L, AppLockCrypto.throttleDelayMs(3))
        assertEquals(60_000L, AppLockCrypto.throttleDelayMs(4))
        assertEquals(60_000L, AppLockCrypto.throttleDelayMs(99)) // cap
        // monotonicity
        var prev = -1L
        for (n in 0..20) {
            val cur = AppLockCrypto.throttleDelayMs(n)
            assertTrue("n=$n: $cur < $prev", cur >= prev)
            prev = cur
        }
        // negative (defensive) → 0
        assertEquals(0L, AppLockCrypto.throttleDelayMs(-3))
    }
}
