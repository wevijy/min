package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * MSGR-APPLOCK A2 — vault-логика (pure JVM через шов). Крипто-ядро =
 * [AppLockCryptoTest], реальный Keystore = instrumented. Здесь:
 * атомарный enable-flow, verify-делегация, толерантность к порче,
 * биометрия-требует-PIN, политика на границе vault'а.
 */
class AppLockVaultTest {

    /** In-memory [LockStore] + счётчик `write` (проверка атомарности). */
    private class FakeStore : LockStore {
        val strings = mutableMapOf<String, String?>()
        val bools = mutableMapOf<String, Boolean>()
        var writes = 0
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun write(strings: Map<String, String?>, bools: Map<String, Boolean>) {
            writes++
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            bools.forEach { (k, v) -> this.bools[k] = v }
        }
    }

    /** Тривиальный обратимый sealer (крипто не тестируем здесь). */
    private class FakeSealer : ByteSealer {
        override fun seal(plaintext: ByteArray): String =
            "fake:" + plaintext.joinToString(",") { it.toInt().toString() }
        override fun unseal(blob: String): ByteArray? {
            if (!blob.startsWith("fake:")) return null
            val body = blob.removePrefix("fake:")
            if (body.isEmpty()) return ByteArray(0)
            return body.split(",").map { it.toInt().toByte() }.toByteArray()
        }
    }

    private fun vault(s: FakeStore = FakeStore()) = s to AppLockVault(s, FakeSealer())

    @Test
    fun fresh_vault_disabled_no_credential_verify_false() {
        val (_, v) = vault()
        assertFalse(v.isEnabled())
        assertFalse(v.hasCredential())
        assertFalse(v.isBiometricEnabled())
        assertFalse("нет PIN → verify всегда false", v.verify("1234"))
    }

    @Test
    fun setPin_is_atomic_enable_and_verify_roundtrip() {
        val (s, v) = vault()
        v.setPin("2580")
        assertEquals("setPin = РОВНО один write (атомарно: cred+enabled)", 1, s.writes)
        assertTrue(v.isEnabled())
        assertTrue(v.hasCredential())
        assertTrue(v.verify("2580"))
        assertFalse(v.verify("0000"))
        assertFalse(v.verify(""))
    }

    @Test
    fun disable_atomically_clears_everything() {
        val (s, v) = vault()
        v.setPin("4815")
        v.setBiometricEnabled(true)
        assertTrue(v.isBiometricEnabled())
        val before = s.writes
        v.disable()
        assertEquals("disable = один write", before + 1, s.writes)
        assertFalse(v.isEnabled())
        assertFalse(v.hasCredential())
        assertFalse(v.isBiometricEnabled())
        assertFalse(v.verify("4815"))
    }

    @Test
    fun enable_flow_only_setPin_enables() {
        val (_, v) = vault()
        // Конструирование и попытка биометрии БЕЗ PIN не включают замок.
        v.setBiometricEnabled(true)
        assertFalse("enabled НЕ истинно без PIN", v.isEnabled())
        assertFalse("биометрия требует заданного PIN", v.isBiometricEnabled())
        v.setPin("1111")
        assertTrue(v.isEnabled())
    }

    @Test
    fun biometric_requires_pin_then_toggles() {
        val (_, v) = vault()
        v.setPin("9090")
        v.setBiometricEnabled(true)
        assertTrue(v.isBiometricEnabled())
        v.setBiometricEnabled(false)
        assertFalse(v.isBiometricEnabled())
    }

    @Test
    fun invalid_pin_rejected_at_vault_boundary_no_state_change() {
        val (s, v) = vault()
        assertThrows(IllegalArgumentException::class.java) { v.setPin("12") }
        assertThrows(IllegalArgumentException::class.java) { v.setPin("12ab") }
        assertEquals("ни один write при невалидном PIN", 0, s.writes)
        assertFalse(v.isEnabled())
    }

    @Test
    fun corrupt_blob_verify_false_not_crash() {
        val s = FakeStore()
        s.strings[AppLockVault.KEY_CRED] = "not-a-fake-blob"
        val v = AppLockVault(s, FakeSealer())
        assertFalse(v.verify("1234"))
    }
}
