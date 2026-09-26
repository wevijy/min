// SPDX-License-Identifier: Apache-2.0
package org.min.android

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

    @Test
    fun fresh_session_requires_false_not_set() {
        val rs = RecoverySession(FakeStore())
        assertFalse(rs.requires.value)
        assertFalse(rs.isSet())
        assertNull(rs.recoveryBlob())
    }

    @Test
    fun requires_seeded_from_store() {
        val s = FakeStore()
        s.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] = true
        assertTrue(RecoverySession(s).requires.value)
    }

    @Test
    fun persist_password_is_atomic_blob_plus_set() {
        val s = FakeStore()
        val rs = RecoverySession(s)
        rs.persistPassword("blob-b64==")
        assertEquals("persistPassword = РОВНО один write", 1, s.writes)
        assertTrue(rs.isSet())
        assertEquals("blob-b64==", rs.recoveryBlob())
    }

    @Test
    fun logout_disabled_until_recovery_set() {
        val s = FakeStore()
        val rs = RecoverySession(s)
        assertThrows(IllegalStateException::class.java) { rs.logout() }
        assertEquals("ни один write при незаданном пароле", 0, s.writes)
        assertFalse(rs.requires.value)
    }

    @Test
    fun logout_is_single_atomic_write_flag_plus_dek_wipe() {
        val s = FakeStore()
        // Симулируем: пароль задан + Keystore-wrapped DEK на диске.
        s.bools[RecoverySession.KEY_RECOVERY_SET] = true
        s.strings[IdentityDek.PREF_DEK_CT] = "ct"
        s.strings[IdentityDek.PREF_DEK_IV] = "iv"
        val rs = RecoverySession(s)
        val before = s.writes

        rs.logout()

        assertEquals("🔴 logout = РОВНО один atomic write", before + 1, s.writes)
        assertTrue(s.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] == true)
        assertNull("DEK ct стёрт тем же write", s.strings[IdentityDek.PREF_DEK_CT])
        assertNull("DEK iv стёрт тем же write", s.strings[IdentityDek.PREF_DEK_IV])
        assertTrue("requires реактивно → true сразу", rs.requires.value)
    }

    @Test
    fun complete_reauth_clears_flag_single_write() {
        val s = FakeStore()
        s.bools[RecoverySession.KEY_RECOVERY_SET] = true
        s.strings[IdentityDek.PREF_DEK_CT] = "ct"
        s.strings[IdentityDek.PREF_DEK_IV] = "iv"
        val rs = RecoverySession(s)
        rs.logout()
        val before = s.writes

        rs.completeReauth()

        assertEquals("completeReauth = один write", before + 1, s.writes)
        assertFalse(s.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] ?: true)
        assertFalse("requires → false", rs.requires.value)
        // recovery_set остаётся true (повторный logout возможен).
        assertTrue(rs.isSet())
    }
}
