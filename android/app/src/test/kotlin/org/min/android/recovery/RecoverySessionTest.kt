// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MinApp
import org.min.android.security.AppLockCrypto
import org.min.android.security.AppLockVault
import org.min.android.security.ByteSealer
import org.min.android.security.IdentityDek
import org.min.android.security.LockStore
import org.min.android.security.PrefsWriteFailed
import org.min.android.security.PREF_SEAL_SENTINEL
import org.min.android.security.SealingLockStore
import org.min.android.security.ValueSealer

/**
 * IDEXPORT #1 — RecoverySession flow logic (plain JVM through
 * the [LockStore] seam). The real Keystore re-wrap = [IdentityDek],
 * instrumented. Focus: 🔴 atomicity of the logout write (kill-resistant),
 * logout gated on set (Fork C), reactivity of `requires`.
 */
class RecoverySessionTest {

    /** In-memory [LockStore] + a `write` counter (atomicity check). */
    private class FakeStore : LockStore {
        val strings = mutableMapOf<String, String?>()
        val bools = mutableMapOf<String, Boolean>()
        val ints = mutableMapOf<String, Int>()
        var writes = 0

        /** The disk refuses every write (TASK-538): nothing lands, `false`. */
        var refuse = false
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = ints[key] ?: 0
        override fun write(
            strings: Map<String, String?>,
            bools: Map<String, Boolean>,
            ints: Map<String, Int>,
        ): Boolean {
            writes++
            if (refuse) return false
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            bools.forEach { (k, v) -> this.bools[k] = v }
            ints.forEach { (k, v) -> this.ints[k] = v }
            return true
        }
    }

    /** A trivial reversible sealer — the PIN crypto is tested by [AppLockVaultTest]. */
    private class FakeSealer : ByteSealer {
        override fun seal(plaintext: ByteArray): String = "fake:" + plaintext.joinToString(",")
        override fun unseal(blob: String): ByteArray? =
            blob.removePrefix("fake:").takeIf { it.isNotEmpty() }
                ?.split(",")?.map { it.toByte() }?.toByteArray() ?: ByteArray(0)
    }

    /** Blob opens only under its own password: `blob-of:<password>`. */
    private fun blobOf(password: String) = "blob-of:$password"

    private fun lockOf(s: FakeStore) = AppLockVault(s, FakeSealer(), sleeper = {})

    private fun session(s: FakeStore = FakeStore(), slept: MutableList<Long> = mutableListOf()) =
        RecoverySession(
            s,
            lockOf(s),
            opens = { blob, pw -> blob == blobOf(pw) },
            sleeper = { slept += it },
        )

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
        assertEquals("persistPassword = EXACTLY one write", 1, s.writes)
        assertTrue(rs.isSet())
        assertEquals("blob-b64==", rs.recoveryBlob())
    }

    /** Reversible [ValueSealer] whose output never contains its input. */
    private object ReversingSealer : ValueSealer {
        override fun seal(plaintext: String): String = plaintext.reversed()
        override fun unseal(blob: String): String? = blob.reversed()
    }

    /** The store [RecoverySession.real] gets: sealing over the raw prefs. */
    private fun sealedSession(raw: FakeStore) = RecoverySession(
        SealingLockStore(raw, ReversingSealer, MinApp.SEALED_PREF_KEYS),
        lockOf(raw),
        opens = { blob, pw -> blob == blobOf(pw) },
        sleeper = {},
    )

    /** TASK-285: a disk image does not hand the blob to an offline search. */
    @Test
    fun persisted_blob_is_sealed_at_rest() = runTest {
        val raw = FakeStore()
        val rs = sealedSession(raw)
        assertTrue(rs.persistPassword(blobOf("pw"), current = ""))
        val stored = raw.strings.getValue(RecoverySession.KEY_RECOVERY_BLOB)
        assertTrue("raw value is sealed: $stored", stored!!.startsWith(PREF_SEAL_SENTINEL))
        assertEquals(blobOf("pw"), rs.recoveryBlob())
    }

    /** TASK-285: an unsealed blob is not a recovery blob; it is left as it was. */
    @Test
    fun open_blob_reads_as_missing() {
        val raw = FakeStore()
        raw.strings[RecoverySession.KEY_RECOVERY_BLOB] = blobOf("pw")
        assertNull(sealedSession(raw).recoveryBlob())
        assertEquals(blobOf("pw"), raw.strings.getValue(RecoverySession.KEY_RECOVERY_BLOB))
    }

    @Test
    fun logout_disabled_until_recovery_set() = runTest {
        val s = FakeStore()
        val rs = session(s)
        assertThrows(IllegalStateException::class.java) { kotlinx.coroutines.runBlocking { rs.logout("x") } }
        assertEquals("no write when no password is set", 0, s.writes)
        assertFalse(rs.requires.value)
    }

    @Test
    fun logout_is_single_atomic_write_flag_plus_dek_wipe() = runTest {
        val s = FakeStore()
        // Simulate: a password is set + the Keystore-wrapped DEK is on disk.
        s.bools[RecoverySession.KEY_RECOVERY_SET] = true
        s.strings[RecoverySession.KEY_RECOVERY_BLOB] = blobOf("old-pass")
        s.strings[IdentityDek.PREF_DEK_CT] = "ct"
        s.strings[IdentityDek.PREF_DEK_IV] = "iv"
        val rs = session(s)
        val before = s.writes

        assertTrue(rs.logout("old-pass"))

        assertEquals("🔴 logout = EXACTLY one atomic write", before + 1, s.writes)
        assertTrue(s.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] == true)
        assertNull("DEK ct erased by the same write", s.strings[IdentityDek.PREF_DEK_CT])
        assertNull("DEK iv erased by the same write", s.strings[IdentityDek.PREF_DEK_IV])
        assertTrue("requires reactively → true immediately", rs.requires.value)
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

        assertEquals("completeReauth = one write", before + 1, s.writes)
        assertFalse(s.bools[RecoverySession.KEY_REQUIRES_PASSPHRASE] ?: true)
        assertFalse("requires → false", rs.requires.value)
        // recovery_set stays true (a repeated logout is possible).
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

    /**
     * TASK-213 (AUDIT-3): the RecoveryGate kept its failure counter in
     * `remember`, so killing the app reset the throttle to zero. The counter
     * now lives in the store and is raised before the pause and the attempt
     * (the AppLockVault.verify order), so a kill mid-attempt still counts.
     */
    @Test
    fun reauth_failures_persist_across_sessions_and_raise_the_pause() = runTest {
        val s = FakeStore()
        val slept = mutableListOf<Long>()
        val first = session(s, slept)
        assertEquals(0, first.reauthFailures())
        assertNull(first.throttledReauth { null })
        assertNull(first.throttledReauth { null })
        assertEquals(2, first.reauthFailures())

        // A new process: a fresh session over the same prefs.
        val second = session(s, slept)
        assertEquals("the counter survives a restart", 2, second.reauthFailures())
        var attempted = false
        assertNull(second.throttledReauth { attempted = true; null })
        assertTrue("the attempt itself ran", attempted)
        // Pauses follow the curve from the prior count: 0, 1, 2 failures.
        assertEquals(
            listOf(0L, 1, 2).map { AppLockCrypto.throttleDelayMs(it.toInt()) },
            slept,
        )
        assertEquals(3, second.reauthFailures())
    }

    @Test
    fun reauth_counter_is_raised_before_the_attempt_runs() = runTest {
        val s = FakeStore()
        val rs = session(s)
        var seen = -1
        rs.throttledReauth { seen = rs.reauthFailures(); null }
        assertEquals("a kill during the attempt must still count it", 1, seen)
    }

    /**
     * TASK-538, security review (same class as `AppLockVault.verify`): a
     * re-auth count the disk refused still let the password be tried.
     */
    @Test
    fun a_refused_reauth_count_runs_no_attempt() = runTest {
        val s = FakeStore()
        val rs = session(s)
        s.refuse = true
        var attempted = false
        val refused = runCatching {
            rs.throttledReauth {
                attempted = true
                "dek"
            }
        }
        assertTrue("refused: $refused", refused.exceptionOrNull() is PrefsWriteFailed)
        assertFalse("the password was not tried", attempted)
        s.refuse = false
        assertEquals("control: a working store runs it", "dek", rs.throttledReauth { "dek" })
    }

    @Test
    fun a_successful_reauth_resets_the_counter() = runTest {
        val s = FakeStore()
        val rs = session(s)
        rs.throttledReauth { null }
        rs.throttledReauth { null }
        assertEquals("dek", rs.throttledReauth { "dek" })
        assertEquals(0, rs.reauthFailures())
    }
}
