// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * MSGR-APPLOCK A2 — vault logic (pure JVM via the seam). The crypto core is
 * [AppLockCryptoTest], the real Keystore is instrumented. Here:
 * the atomic enable flow, verify delegation, tolerance to corruption,
 * biometrics-requires-PIN, policy at the vault boundary.
 *
 * BUG-NEW-5: persistent failed-attempts counter + increment-before-sleep
 * (ADB-loop bypass closure).
 */
class AppLockVaultTest {

    /** In-memory [LockStore] + a `write` counter (checks atomicity). */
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

    /** Trivial reversible sealer (crypto is not tested here). */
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

    /** Delay recorder (does not really sleep → tests are fast). */
    private class DelayRecorder {
        val calls = mutableListOf<Long>()
        val sleeper: suspend (Long) -> Unit = { ms -> calls += ms }
    }

    private fun vault(
        s: FakeStore = FakeStore(),
        delays: DelayRecorder = DelayRecorder(),
    ): Triple<FakeStore, DelayRecorder, AppLockVault> =
        Triple(s, delays, AppLockVault(s, FakeSealer(), delays.sleeper, FakeClock().read))

    @Test
    fun fresh_vault_disabled_no_credential_verify_false() = runTest {
        val (_, _, v) = vault()
        assertFalse(v.isEnabled())
        assertFalse(v.hasCredential())
        assertFalse(v.isBiometricEnabled())
        assertFalse("no PIN → verify always false", v.verify("1234"))
    }

    @Test
    fun setPin_is_atomic_enable_and_verify_roundtrip() = runTest {
        val (s, _, v) = vault()
        v.setPin("2580")
        assertEquals(
            "setPin = EXACTLY one write (atomic: cred+enabled+failed=0)",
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
        // artificially bump the counter to make sure disable resets it
        s.ints[AppLockVault.KEY_FAILED] = 7
        assertTrue(v.isBiometricEnabled())
        assertTrue(v.disable("4815"))
        assertFalse(v.isEnabled())
        assertFalse(v.hasCredential())
        assertFalse(v.isBiometricEnabled())
        assertFalse(v.verify("4815"))
        assertEquals("disable resets the failed-attempts counter", 0, v.failedAttempts())
    }

    /**
     * TASK-538, security review: a failed-attempts count the disk refused
     * still let the PIN be checked, and the throttle never grew — a
     * brute-force bypass. The attempt is refused before the PIN is checked,
     * and "Forgot PIN?" refused by the disk is not reported as done.
     * Control: the same PIN on a working store opens.
     */
    @Test
    fun a_refused_failure_count_does_not_open_the_lock() = runTest {
        val (s, delays, v) = vault()
        v.setPin("2580")
        s.refuse = true
        val refused = runCatching { v.verify("2580") }
        assertTrue("the right PIN does not open: $refused", refused.exceptionOrNull() is PrefsWriteFailed)
        assertEquals("not even checked: no pause was taken", emptyList<Long>(), delays.calls)
        assertThrows(PrefsWriteFailed::class.java) { v.forgotPinReset() }
        s.refuse = false
        assertTrue("control: the lock stays on", v.isEnabled())
        assertTrue("control: the same PIN on a working store opens", v.verify("2580"))
    }

    @Test
    fun enable_flow_only_setPin_enables() = runTest {
        val (_, _, v) = vault()
        // Constructing and attempting biometrics WITHOUT a PIN do not enable the lock.
        assertFalse(v.enableBiometric("1111"))
        assertFalse("enabled is NOT true without a PIN", v.isEnabled())
        assertFalse("biometrics require a set PIN", v.isBiometricEnabled())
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
        assertEquals("no write on an invalid PIN", 0, s.writes)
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
        // Scenario: a PIN is set, a wrong one is entered ×3 — the counter in prefs = 3.
        // Then the vault is recreated over THE SAME store (simulating
        // `am force-stop` + re-spawn) — the next verify must get
        // throttleDelayMs(3) BEFORE the hash check, and the counter becomes 4.
        val store = FakeStore()
        val d1 = DelayRecorder()
        // A frozen clock: the pauses here are whole, none waited out.
        val frozen = FakeClock()
        val v1 = AppLockVault(store, FakeSealer(), d1.sleeper, frozen.read)
        v1.setPin("5566")
        repeat(3) { assertFalse(v1.verify("0000")) }
        assertEquals("after 3 misses the counter in prefs = 3", 3, store.ints[AppLockVault.KEY_FAILED])

        // Pre-spawn delays: 0 (prior=0), 1s (prior=1), 5s (prior=2).
        assertEquals(listOf(0L, 1_000L, 5_000L), d1.calls)

        // Simulating a process restart — a new vault over the same store.
        val d2 = DelayRecorder()
        val v2 = AppLockVault(store, FakeSealer(), d2.sleeper, frozen.read)
        assertEquals(
            "the counter survives a restart (persistent)",
            3,
            v2.failedAttempts(),
        )
        assertFalse(v2.verify("0000"))
        // Pre-verify sleep = throttleDelayMs(3) = 30s. The recorder captures it.
        assertEquals(listOf(30_000L), d2.calls)
        assertEquals(
            "after one more failure the counter = 4",
            4,
            store.ints[AppLockVault.KEY_FAILED],
        )
    }

    @Test
    fun verify_increments_before_sleep_so_force_stop_cannot_reset() = runTest {
        // The key invariant against an ADB loop: the increment is COMMITTED BEFORE the
        // sleep. We use a sleeper that "falls" (throws) — this
        // models a process kill during the delay. The counter must already be
        // incremented, persistent in prefs.
        val store = FakeStore()
        // A sleeper that simulates force-stop on call 1 (throws).
        val failingSleeper: suspend (Long) -> Unit = { _ ->
            throw RuntimeException("simulated force-stop during sleep")
        }
        val v = AppLockVault(store, FakeSealer(), failingSleeper)
        v.setPin("7777")
        // First attempt — prior=0, sleep(0) does not throw yet
        // (see the implementation: the default sleeper does not delay when ms<=0;
        // but our failingSleeper throws always). Use prior>=1 to model realistically.
        // Set the counter by hand = 1 → sleep(1000) → throw.
        store.ints[AppLockVault.KEY_FAILED] = 1
        try {
            v.verify("0000")
            error("expected a throw from the sleeper")
        } catch (_: RuntimeException) {
            // ok — this simulates a force-stop
        }
        assertEquals(
            "increment happened BEFORE sleep (ADB-loop bypass closed)",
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
        assertEquals("success resets the counter to 0", 0, s.ints[AppLockVault.KEY_FAILED])
    }

    @Test
    fun setPin_resets_failed_counter() = runTest {
        val (s, _, v) = vault()
        v.setPin("1111")
        repeat(2) { v.verify("0000") }
        assertEquals(2, s.ints[AppLockVault.KEY_FAILED])
        v.setPin("2222")
        assertEquals(
            "changing the PIN resets the counter (new PIN = new history)",
            0,
            s.ints[AppLockVault.KEY_FAILED],
        )
    }

    // ── APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE ─────────────────────

    @Test
    fun forgot_pin_reset_closes_the_mnemonic_gate_forever() = runTest {
        val (s, _, v) = vault()
        assertEquals(
            "clean install: no lock — the phrase is shown right away",
            AppLockVault.SecretAccess.OPEN,
            v.secretAccess(),
        )
        v.setPin("1379")
        assertEquals(
            "lock is on — a fresh PIN check",
            AppLockVault.SecretAccess.GATED,
            v.secretAccess(),
        )

        val before = s.writes
        v.forgotPinReset()
        assertEquals("forgotPinReset = one write (like disable)", before + 1, s.writes)
        // The lock is lifted exactly like disable — the escape from the app remains.
        assertFalse(v.isEnabled())
        assertFalse(v.hasCredential())
        assertFalse(v.isBiometricEnabled())
        assertEquals(0, v.failedAttempts())
        // …but the mnemonic gate is closed: that is exactly what was bypassed with one tap.
        assertEquals(
            "reset without proven ownership ⇒ the phrase is not shown",
            AppLockVault.SecretAccess.DENIED,
            v.secretAccess(),
        )

        // A new PIN does NOT lift the mark: otherwise "Forgot PIN?" → set 0000 →
        // showing the phrase would restore the bypass entirely.
        v.setPin("2468")
        assertEquals(AppLockVault.SecretAccess.GATED, v.secretAccess())
        assertTrue(v.disable("2468"))
        assertEquals(
            "the mark survives a repeated disable from Settings",
            AppLockVault.SecretAccess.DENIED,
            v.secretAccess(),
        )
    }

    @Test
    fun settings_disable_keeps_the_mnemonic_open() = runTest {
        // Counter-factual to the previous test: disable from Settings sits BEHIND the gate
        // (you cannot get there in the UI without entering the PIN), so it does not set the mark.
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
        // Process restart — the mark is persistent, not a field of the instance.
        assertEquals(
            AppLockVault.SecretAccess.DENIED,
            AppLockVault(store, FakeSealer()).secretAccess(),
        )
    }

    @Test
    fun no_credential_verify_does_not_increment() = runTest {
        val (s, d, v) = vault()
        assertFalse("no PIN → verify false", v.verify("0000"))
        assertEquals(
            "no credential → no 'attempt' → the counter does not grow",
            0,
            s.ints[AppLockVault.KEY_FAILED] ?: 0,
        )
        assertTrue("sleep was NOT called without a credential", d.calls.isEmpty())
    }

    // ── TASK-571 ─────────────────────────────────────────────────────────

    /** A clock the test moves by hand. */
    private class FakeClock(var now: Long = 1_000_000L) {
        val read: () -> Long = { now }
    }

    /**
     * AC#1: the pause a miss earns runs from the miss, so the screen can show
     * it at once; a PIN entered after it is checked with no second pause,
     * one entered within it waits only what is left.
     */
    @Test
    fun a_miss_starts_its_pause_and_the_next_pin_waits_only_what_is_left() = runTest {
        val store = FakeStore()
        val delays = DelayRecorder()
        val clock = FakeClock()
        val v = AppLockVault(store, FakeSealer(), delays.sleeper, clock.read)
        v.setPin("2468")
        assertEquals(0L, v.pauseRemainingMs())
        repeat(3) {
            assertFalse(v.verify("0000"))
            clock.now += v.pauseRemainingMs()
        }
        assertEquals("each miss waited out on the screen", listOf(0L, 0L, 0L), delays.calls)
        assertFalse(v.verify("0000"))
        assertEquals("the fourth miss earns 60 s, shown at once", 60_000L, v.pauseRemainingMs())
        clock.now += 20_000L
        assertEquals(40_000L, v.pauseRemainingMs())
        clock.now += 40_000L
        assertTrue(v.verify("2468"))
        assertEquals("the right PIN after the pause waits no more", 0L, delays.calls.last())
        assertEquals(0, v.failedAttempts())
        assertEquals(0L, v.pauseRemainingMs())

        assertFalse(v.verify("1111"))
        clock.now += 400L
        assertTrue(v.verify("2468"))
        assertEquals("within the pause, only what is left", 600L, delays.calls.last())
    }

    /**
     * AC#2: a force-stop in the pause records no miss, so the attempt after it
     * still counts from the last real miss — with the pause its own increment
     * grew — and a clock behind the miss (a reboot) gives the whole pause.
     */
    @Test
    fun a_force_stop_in_the_pause_does_not_shorten_the_next() = runTest {
        val store = FakeStore()
        val clock = FakeClock()
        val v = AppLockVault(store, FakeSealer(), DelayRecorder().sleeper, clock.read)
        v.setPin("1357")
        repeat(3) { assertFalse(v.verify("0000")) }
        val missedAt = clock.now
        clock.now = missedAt + 5_000L
        val killed = AppLockVault(store, FakeSealer(), { throw RuntimeException("force-stop") }, clock.read)
        assertThrows(RuntimeException::class.java) { kotlinx.coroutines.runBlocking { killed.verify("1357") } }
        assertEquals("the counter grew before the sleep", 4, store.ints[AppLockVault.KEY_FAILED])
        clock.now = missedAt + 10_000L
        val delays = DelayRecorder()
        assertTrue(AppLockVault(store, FakeSealer(), delays.sleeper, clock.read).verify("1357"))
        assertEquals("60 s from the last real miss, not from the kill", listOf(50_000L), delays.calls)

        repeat(2) { assertFalse(v.verify("0000")) }
        clock.now = 0L
        assertEquals("a clock behind the miss: the whole pause", 5_000L, v.pauseRemainingMs())
    }
}
