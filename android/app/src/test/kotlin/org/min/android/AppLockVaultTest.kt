// SPDX-License-Identifier: Apache-2.0
package org.min.android

import kotlinx.coroutines.test.runTest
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
 *
 * BUG-NEW-5: persistent failed-attempts counter + increment-before-sleep
 * (ADB-loop bypass closure).
 */
class AppLockVaultTest {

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

    /** Рекордер задержек (не спит реально → тесты быстрые). */
    private class DelayRecorder {
        val calls = mutableListOf<Long>()
        val sleeper: suspend (Long) -> Unit = { ms -> calls += ms }
    }

    private fun vault(
        s: FakeStore = FakeStore(),
        delays: DelayRecorder = DelayRecorder(),
    ): Triple<FakeStore, DelayRecorder, AppLockVault> =
        Triple(s, delays, AppLockVault(s, FakeSealer(), delays.sleeper))

    @Test
    fun fresh_vault_disabled_no_credential_verify_false() = runTest {
        val (_, _, v) = vault()
        assertFalse(v.isEnabled())
        assertFalse(v.hasCredential())
        assertFalse(v.isBiometricEnabled())
        assertFalse("нет PIN → verify всегда false", v.verify("1234"))
    }

    @Test
    fun setPin_is_atomic_enable_and_verify_roundtrip() = runTest {
        val (s, _, v) = vault()
        v.setPin("2580")
        assertEquals(
            "setPin = РОВНО один write (атомарно: cred+enabled+failed=0)",
            1,
            s.writes,
        )
        assertTrue(v.isEnabled())
        assertTrue(v.hasCredential())
        assertTrue(v.verify("2580"))
        assertFalse(v.verify("0000"))
        assertFalse(v.verify(""))
    }

    @Test
    fun disable_atomically_clears_everything() = runTest {
        val (s, _, v) = vault()
        v.setPin("4815")
        assertTrue(v.enableBiometric("4815"))
        // искусственно подкрутим счётчик чтобы убедиться, что disable его обнуляет
        s.ints[AppLockVault.KEY_FAILED] = 7
        assertTrue(v.isBiometricEnabled())
        assertTrue(v.disable("4815"))
        assertFalse(v.isEnabled())
        assertFalse(v.hasCredential())
        assertFalse(v.isBiometricEnabled())
        assertFalse(v.verify("4815"))
        assertEquals("disable обнуляет счётчик failed-attempts", 0, v.failedAttempts())
    }

    @Test
    fun enable_flow_only_setPin_enables() = runTest {
        val (_, _, v) = vault()
        // Конструирование и попытка биометрии БЕЗ PIN не включают замок.
        assertFalse(v.enableBiometric("1111"))
        assertFalse("enabled НЕ истинно без PIN", v.isEnabled())
        assertFalse("биометрия требует заданного PIN", v.isBiometricEnabled())
        v.setPin("1111")
        assertTrue(v.isEnabled())
    }

    @Test
    fun biometric_requires_pin_then_toggles() = runTest {
        val (_, _, v) = vault()
        v.setPin("9090")
        assertTrue(v.enableBiometric("9090"))
        assertTrue(v.isBiometricEnabled())
        v.disableBiometric()
        assertFalse(v.isBiometricEnabled())
    }

    /**
     * TASK-210: Settings is no proof of owning the PIN — an unlocked phone in
     * other hands reaches it too. Without the PIN the lock stays, biometrics
     * stays off, and the mnemonic gate stays GATED.
     */
    @Test
    fun the_lock_and_biometrics_do_not_yield_without_the_pin() = runTest {
        val (_, _, v) = vault()
        v.setPin("3141")

        assertFalse("disable with a wrong PIN must be refused", v.disable("0000"))
        assertTrue(v.isEnabled())
        assertTrue(v.hasCredential())
        assertEquals(AppLockVault.SecretAccess.GATED, v.secretAccess())

        assertFalse("biometrics with a wrong PIN must be refused", v.enableBiometric("0000"))
        assertFalse(v.isBiometricEnabled())

        // Control: the right PIN does both, so the refusals above are the check.
        assertTrue(v.enableBiometric("3141"))
        assertTrue(v.disable("3141"))
        assertFalse(v.isEnabled())
    }

    @Test
    fun invalid_pin_rejected_at_vault_boundary_no_state_change() {
        val (s, _, v) = vault()
        assertThrows(IllegalArgumentException::class.java) { v.setPin("12") }
        assertThrows(IllegalArgumentException::class.java) { v.setPin("12ab") }
        assertEquals("ни один write при невалидном PIN", 0, s.writes)
        assertFalse(v.isEnabled())
    }

    @Test
    fun corrupt_blob_verify_false_not_crash() = runTest {
        val s = FakeStore()
        s.strings[AppLockVault.KEY_CRED] = "not-a-fake-blob"
        val v = AppLockVault(s, FakeSealer())
        assertFalse(v.verify("1234"))
    }

    // ── BUG-NEW-5 ────────────────────────────────────────────────────────

    @Test
    fun failed_attempts_persist_across_vault_recreation() = runTest {
        // Сценарий: настроили PIN, ввели неверный ×3 — счётчик в prefs = 3.
        // Затем пересоздаём vault поверх ТОГО ЖЕ store (симулируем
        // `am force-stop` + re-spawn) — следующая verify должна получить
        // throttleDelayMs(3) ПЕРЕД hash-проверкой, счётчик станет 4.
        val store = FakeStore()
        val d1 = DelayRecorder()
        val v1 = AppLockVault(store, FakeSealer(), d1.sleeper)
        v1.setPin("5566")
        repeat(3) { assertFalse(v1.verify("0000")) }
        assertEquals("после 3 промахов счётчик в prefs = 3", 3, store.ints[AppLockVault.KEY_FAILED])

        // Pre-spawn задержки: 0 (prior=0), 1s (prior=1), 5s (prior=2).
        assertEquals(listOf(0L, 1_000L, 5_000L), d1.calls)

        // Симулируем рестарт процесса — новый vault поверх того же store.
        val d2 = DelayRecorder()
        val v2 = AppLockVault(store, FakeSealer(), d2.sleeper)
        assertEquals(
            "счётчик переживает рестарт (persistent)",
            3,
            v2.failedAttempts(),
        )
        assertFalse(v2.verify("0000"))
        // Pre-verify sleep = throttleDelayMs(3) = 30s. Recorder фиксирует.
        assertEquals(listOf(30_000L), d2.calls)
        assertEquals(
            "после ещё одной неудачи счётчик = 4",
            4,
            store.ints[AppLockVault.KEY_FAILED],
        )
    }

    @Test
    fun verify_increments_before_sleep_so_force_stop_cannot_reset() = runTest {
        // Ключевая инварианта против ADB-loop: increment COMMIT'ится ДО
        // sleep'а. Используем sleeper, который "падает" (throw) — это
        // моделирует kill процесса во время задержки. Счётчик должен быть
        // уже увеличен, persistent в prefs.
        val store = FakeStore()
        // Sleeper, который через 1 вызов имитирует force-stop (throw).
        val failingSleeper: suspend (Long) -> Unit = { _ ->
            throw RuntimeException("simulated force-stop during sleep")
        }
        val v = AppLockVault(store, FakeSealer(), failingSleeper)
        v.setPin("7777")
        // Первая попытка — prior=0, sleep(0) уже не бросает (см. реализацию:
        // default sleeper не делает delay при ms<=0; но наш failingSleeper
        // бросает всегда). Используем prior>=1 чтобы реалистично моделировать.
        // Установим счётчик руками = 1 → sleep(1000) → throw.
        store.ints[AppLockVault.KEY_FAILED] = 1
        try {
            v.verify("0000")
            error("ожидался throw из sleeper'а")
        } catch (_: RuntimeException) {
            // ok — это симуляция force-stop'а
        }
        assertEquals(
            "increment произошёл ДО sleep'а (ADB-loop bypass закрыт)",
            2,
            store.ints[AppLockVault.KEY_FAILED],
        )
    }

    @Test
    fun verify_success_resets_failed_counter() = runTest {
        val (s, _, v) = vault()
        v.setPin("3344")
        assertFalse(v.verify("0000"))
        assertFalse(v.verify("0001"))
        assertEquals(2, s.ints[AppLockVault.KEY_FAILED])
        assertTrue(v.verify("3344"))
        assertEquals("успех сбрасывает счётчик в 0", 0, s.ints[AppLockVault.KEY_FAILED])
    }

    @Test
    fun setPin_resets_failed_counter() = runTest {
        val (s, _, v) = vault()
        v.setPin("1111")
        repeat(2) { v.verify("0000") }
        assertEquals(2, s.ints[AppLockVault.KEY_FAILED])
        v.setPin("2222")
        assertEquals(
            "смена PIN'а сбрасывает счётчик (новый PIN = новая история)",
            0,
            s.ints[AppLockVault.KEY_FAILED],
        )
    }

    // ── APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE ─────────────────────

    @Test
    fun forgot_pin_reset_closes_the_mnemonic_gate_forever() = runTest {
        val (s, _, v) = vault()
        assertEquals(
            "чистая установка: замка нет — фраза показывается сразу",
            AppLockVault.SecretAccess.OPEN,
            v.secretAccess(),
        )
        v.setPin("1379")
        assertEquals(
            "замок включён — свежая проверка PIN'а",
            AppLockVault.SecretAccess.GATED,
            v.secretAccess(),
        )

        val before = s.writes
        v.forgotPinReset()
        assertEquals("forgotPinReset = один write (как disable)", before + 1, s.writes)
        // Замок снят ровно как disable'ом — эскейп из приложения остаётся.
        assertFalse(v.isEnabled())
        assertFalse(v.hasCredential())
        assertFalse(v.isBiometricEnabled())
        assertEquals(0, v.failedAttempts())
        // …но гейт мнемоники закрыт: именно это и обходилось одним тапом.
        assertEquals(
            "сброс без доказанного владения ⇒ фраза не показывается",
            AppLockVault.SecretAccess.DENIED,
            v.secretAccess(),
        )

        // Новый PIN НЕ снимает метку: иначе «Забыли PIN?» → задать 0000 →
        // показать фразу восстанавливало бы обход целиком.
        v.setPin("2468")
        assertEquals(AppLockVault.SecretAccess.GATED, v.secretAccess())
        assertTrue(v.disable("2468"))
        assertEquals(
            "метка переживает и повторный disable из Settings",
            AppLockVault.SecretAccess.DENIED,
            v.secretAccess(),
        )
    }

    @Test
    fun settings_disable_keeps_the_mnemonic_open() = runTest {
        // Контрфакт к предыдущему тесту: disable из Settings стоит ЗА гейтом
        // (в UI туда не попасть, не введя PIN), поэтому метку не ставит.
        val (_, _, v) = vault()
        v.setPin("5150")
        assertTrue(v.disable("5150"))
        assertEquals(AppLockVault.SecretAccess.OPEN, v.secretAccess())
    }

    @Test
    fun forgot_pin_flag_survives_vault_recreation() = runTest {
        val store = FakeStore()
        AppLockVault(store, FakeSealer()).let { v ->
            v.setPin("9631")
            v.forgotPinReset()
        }
        // Рестарт процесса — метка persistent, а не полем инстанса.
        assertEquals(
            AppLockVault.SecretAccess.DENIED,
            AppLockVault(store, FakeSealer()).secretAccess(),
        )
    }

    @Test
    fun no_credential_verify_does_not_increment() = runTest {
        val (s, d, v) = vault()
        assertFalse("нет PIN → verify false", v.verify("0000"))
        assertEquals(
            "не было credential'а → не было «попытки» → счётчик не растёт",
            0,
            s.ints[AppLockVault.KEY_FAILED] ?: 0,
        )
        assertTrue("sleep НЕ вызывался без credential'а", d.calls.isEmpty())
    }
}
