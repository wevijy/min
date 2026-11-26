// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `APPLOCK-DOES-NOT-BLANK-RECENTS-SNAPSHOT`.
 *
 * The earlier formula was `selfBlock || extraSecure` — the lock was not part of it, and
 * the last screen hung in "Recents" before the gate. Here it is recorded that
 * the lock covers the task snapshot on BOTH API branches, and that the cost (banning
 * one's own screenshots) is paid only where there is no other way.
 */
class ScreenSecurityPolicyTest {

    private val api33 = 33
    private val api29 = 29 // project minSdk

    @Test
    fun default_state_leaves_both_levers_off() {
        val p = ScreenSecurityPolicy.decide(
            selfBlock = false, extraSecure = false, appLockEnabled = false, sdkInt = api33,
        )
        assertEquals(ScreenSecurity(flagSecure = false, recentsSnapshot = true), p)
    }

    @Test
    fun app_lock_blanks_the_task_snapshot_on_api33() {
        // This very combination was the hole: the lock is on, the self-block toggle
        // is off by default ⇒ before, the snapshot was allowed.
        val p = ScreenSecurityPolicy.decide(
            selfBlock = false, extraSecure = false, appLockEnabled = true, sdkInt = api33,
        )
        assertFalse("a task snapshot must be blocked when the lock is on", p.recentsSnapshot)
        assertFalse(
            "but we do not block screenshots by the user themselves on 33+ — there is a targeted lever",
            p.flagSecure,
        )
    }

    @Test
    fun below_api33_app_lock_pays_with_flag_secure() {
        val p = ScreenSecurityPolicy.decide(
            selfBlock = false, extraSecure = false, appLockEnabled = true, sdkInt = api29,
        )
        assertTrue("below 33 there is no separate lever — the window is blanked as a whole", p.flagSecure)
        assertFalse(p.recentsSnapshot)
    }

    @Test
    fun flag_secure_reasons_still_work_and_imply_no_snapshot() {
        for (sdk in listOf(api29, api33)) {
            val self = ScreenSecurityPolicy.decide(
                selfBlock = true, extraSecure = false, appLockEnabled = false, sdkInt = sdk,
            )
            assertEquals(ScreenSecurity(flagSecure = true, recentsSnapshot = false), self)
            val peer = ScreenSecurityPolicy.decide(
                selfBlock = false, extraSecure = true, appLockEnabled = false, sdkInt = sdk,
            )
            assertEquals(ScreenSecurity(flagSecure = true, recentsSnapshot = false), peer)
        }
    }

    @Test
    fun no_combination_ever_allows_a_snapshot_while_the_lock_is_on() {
        // Enumerating check, not an example: the counter of cases considered = 8.
        var considered = 0
        for (self in listOf(false, true)) {
            for (extra in listOf(false, true)) {
                for (sdk in listOf(api29, api33)) {
                    considered++
                    val p = ScreenSecurityPolicy.decide(self, extra, appLockEnabled = true, sdkInt = sdk)
                    assertFalse("self=$self extra=$extra sdk=$sdk", p.recentsSnapshot)
                }
            }
        }
        assertEquals(8, considered)
    }

    @Test
    fun a_secret_on_screen_forces_flag_secure_in_every_combination() {
        // TASK-194: the recovery phrase and backup screens were covered only by
        // the self-block toggle. Counter of combinations considered = 16.
        var considered = 0
        for (self in listOf(false, true)) {
            for (extra in listOf(false, true)) {
                for (lock in listOf(false, true)) {
                    for (sdk in listOf(api29, api33)) {
                        considered++
                        val p = ScreenSecurityPolicy.decide(self, extra, lock, sdk, secretShown = true)
                        assertEquals(
                            "self=$self extra=$extra lock=$lock sdk=$sdk",
                            ScreenSecurity(flagSecure = true, recentsSnapshot = false),
                            p,
                        )
                    }
                }
            }
        }
        assertEquals(16, considered)
    }

    @Test
    fun an_ordinary_screen_without_a_secret_gets_no_flag() {
        // Control: the new reason must not leak into a plain chat.
        val p = ScreenSecurityPolicy.decide(
            selfBlock = false, extraSecure = false, appLockEnabled = false, sdkInt = api33,
            secretShown = false,
        )
        assertFalse(p.flagSecure)
    }

    /**
     * TASK-576: the caption under "Hide my screen" says the lock hides the
     * screen exactly when the lock alone makes the window secure.
     */
    @Test
    fun the_lock_hides_the_screen_below_android_13_only() {
        var considered = 0
        for (sdk in listOf(30, 31, 32, 33, 34, 35)) {
            for (lock in listOf(false, true)) {
                val window = ScreenSecurityPolicy.decide(
                    selfBlock = false, extraSecure = false, appLockEnabled = lock, sdkInt = sdk,
                ).flagSecure
                assertEquals("sdk $sdk, lock $lock", window, ScreenSecurityPolicy.lockHidesScreen(lock, sdk))
                considered++
            }
        }
        assertEquals(12, considered)
        assertTrue("the Android 11 case of the field round", ScreenSecurityPolicy.lockHidesScreen(true, 30))
    }
}
