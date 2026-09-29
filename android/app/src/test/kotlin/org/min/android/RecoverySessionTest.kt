// SPDX-License-Identifier: Apache-2.0
package org.min.android

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * IDEXPORT #1 — RecoverySession flow-логика (plain-JVM через
 * [LockStore]-шов). Реальный Keystore re-wrap = [IdentityDek]
 * instrumented. Фокус: 🔴 атомарность logout-write (kill-resistant),
 * logout-gated-on-set (Fork C), реактивность `requires`.
 */
class RecoverySessionTest {

    /** In-memory [LockStore] + счётчик `write` (проверка атомарности). */
    private class FakeStore : LockStore {
        val strings = mutableMapOf<String, String?>()
        val bools = mutableMapOf<String, Boolean>()
        val ints = mutableMapOf<String, Int>()
        var writes = 0
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = ints[key] ?: 0
        override fun write(
            strings: Map<String, String?>,
            bools: Map<String, Boolean>,
            ints: Map<String, Int>,
        ) {
            writes++
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            bools.forEach { (k, v) -> this.bools[k] = v }
            ints.forEach { (k, v) -> this.ints[k] = v }
        }
    }

    /** Тривиальный обратимый sealer — PIN-крипто тестирует [AppLockVaultTest]. */
    private class FakeSealer : ByteSealer {
        override fun seal(plaintext: ByteArray): String = "fake:" + plaintext.joinToString(",")
        override fun unseal(blob: String): ByteArray? =
            blob.removePrefix("fake:").takeIf { it.isNotEmpty() }
                ?.split(",")?.map { it.toByte() }?.toByteArray() ?: ByteArray(0)
    }

    /** Blob opens only under its own password: `blob-of:<password>`. */
    private fun blobOf(password: String) = "blob-of:$password"

    private fun lockOf(s: FakeStore) = AppLockVault(s, FakeSealer(), sleeper = {})

    private fun session(s: FakeStore = FakeStore()) =
        RecoverySession(s, lockOf(s)) { blob, pw -> blob == blobOf(pw) }

    @Test
    fun fresh_session_requires_false_not_set() {
        val rs = session()
        assertFalse(rs.requires.value)
        assertFalse(rs.isSet())
        assertNull(rs.recoveryBlob())
    }

    @Test
    fun requires_seeded_from_store() {
        val s = FakeStore()
        s.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] = true
        assertTrue(session(s).requires.value)
    }

    @Test
    fun persist_password_is_atomic_blob_plus_set() = runTest {
        val s = FakeStore()
        val rs = session(s)
        assertTrue(rs.persistPassword("blob-b64==", current = ""))
        assertEquals("persistPassword = РОВНО один write", 1, s.writes)
        assertTrue(rs.isSet())
        assertEquals("blob-b64==", rs.recoveryBlob())
    }

    @Test
    fun logout_disabled_until_recovery_set() = runTest {
        val s = FakeStore()
        val rs = session(s)
        assertThrows(IllegalStateException::class.java) { kotlinx.coroutines.runBlocking { rs.logout("x") } }
        assertEquals("ни один write при незаданном пароле", 0, s.writes)
        assertFalse(rs.requires.value)
    }

    @Test
    fun logout_is_single_atomic_write_flag_plus_dek_wipe() = runTest {
        val s = FakeStore()
        // Симулируем: пароль задан + Keystore-wrapped DEK на диске.
        s.bools[RecoverySession.KEY_RECOVERY_SET] = true
        s.strings[RecoverySession.KEY_RECOVERY_BLOB] = blobOf("old-pass")
        s.strings[IdentityDek.PREF_DEK_CT] = "ct"
        s.strings[IdentityDek.PREF_DEK_IV] = "iv"
        val rs = session(s)
        val before = s.writes

        assertTrue(rs.logout("old-pass"))

        assertEquals("🔴 logout = РОВНО один atomic write", before + 1, s.writes)
        assertTrue(s.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] == true)
        assertNull("DEK ct стёрт тем же write", s.strings[IdentityDek.PREF_DEK_CT])
        assertNull("DEK iv стёрт тем же write", s.strings[IdentityDek.PREF_DEK_IV])
        assertTrue("requires реактивно → true сразу", rs.requires.value)
    }

    @Test
    fun complete_reauth_clears_flag_single_write() = runTest {
        val s = FakeStore()
        s.bools[RecoverySession.KEY_RECOVERY_SET] = true
        s.strings[RecoverySession.KEY_RECOVERY_BLOB] = blobOf("old-pass")
        s.strings[IdentityDek.PREF_DEK_CT] = "ct"
        s.strings[IdentityDek.PREF_DEK_IV] = "iv"
        val rs = session(s)
        assertTrue(rs.logout("old-pass"))
        val before = s.writes

        rs.completeReauth()

        assertEquals("completeReauth = один write", before + 1, s.writes)
        assertFalse(s.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] ?: true)
        assertFalse("requires → false", rs.requires.value)
        // recovery_set остаётся true (повторный logout возможен).
        assertTrue(rs.isSet())
    }

    /**
     * TASK-211: someone holding the unlocked phone cannot set their own
     * recovery password, replace the owner's, or log the owner out — nor pass
     * the export gate — without the secret that guards the step now.
     */
    @Test
    fun the_recovery_password_does_not_yield_without_the_current_secret() = runTest {
        // Lock on, no recovery password yet: the PIN guards the first set.
        val s = FakeStore()
        val rs = session(s)
        lockOf(s).setPin("4815")
        assertEquals(RecoverySession.Proof.PIN, rs.proof())
        val before = s.writes
        assertFalse(rs.persistPassword(blobOf("attacker"), current = "0000"))
        assertFalse("wrong PIN sets nothing", rs.isSet())
        assertFalse(rs.authenticate("0000"))
        assertTrue(rs.persistPassword(blobOf("owner-pass"), current = "4815"))
        assertTrue(s.writes > before)

        // Set: the old password guards the change, the logout and the export.
        assertEquals(RecoverySession.Proof.RECOVERY_PASSWORD, rs.proof())
        assertFalse(rs.persistPassword(blobOf("attacker"), current = "4815"))
        assertFalse(rs.persistPassword(blobOf("attacker"), current = "guess"))
        assertEquals("owner's blob survives", blobOf("owner-pass"), rs.recoveryBlob())
        assertFalse(rs.authenticate("guess"))
        assertTrue(rs.authenticate("owner-pass"))
        assertFalse(rs.logout("guess"))
        assertFalse("wrong password logs nobody out", rs.requires.value)
        assertTrue(rs.persistPassword(blobOf("new-pass"), current = "owner-pass"))
        assertTrue(rs.logout("new-pass"))
        assertTrue(rs.requires.value)
    }

    @Test
    fun without_any_secret_the_phone_holder_is_the_owner() = runTest {
        val rs = session()
        assertEquals(RecoverySession.Proof.NONE, rs.proof())
        assertTrue(rs.authenticate(""))
    }
}
