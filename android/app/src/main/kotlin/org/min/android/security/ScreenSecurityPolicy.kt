// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.os.Build

/**
 * What must be set on the window right now.
 *
 * @param flagSecure `WindowManager.LayoutParams.FLAG_SECURE` — forbids
 *   a screenshot and screen recording entirely (and also suppresses the task snapshot).
 * @param recentsSnapshot whether the system may take a snapshot for "Recents".
 */
data class ScreenSecurity(
    val flagSecure: Boolean,
    val recentsSnapshot: Boolean,
)

/**
 * `APPLOCK-DOES-NOT-BLANK-RECENTS-SNAPSHOT`: the task snapshot is taken **before**
 * the gate, so with app lock enabled the last screen was visible in
 * "Recents" before the PIN was entered. The `secure` formula had no lock in it at all,
 * and `setRecentsScreenshotEnabled` appeared nowhere in the tree.
 *
 * The decision is put here as a pure function: it cannot be checked in [MainActivity]
 * (window, flags, API level), and it can drift silently — which is exactly what
 * happened.
 *
 * The split by API level is deliberate. From 33 the system can suppress **only** the task
 * snapshot, leaving the user their own screenshots — which is what they asked for, including
 * the lock. Below 33 there is no such lever, and the only way to remove content from
 * Recents is `FLAG_SECURE` on the whole window; the price (the user cannot take a screenshot
 * themselves) is named here explicitly, not hidden.
 */
object ScreenSecurityPolicy {

    /**
     * @param selfBlock the "hide my screen" toggle (SCRSEC-2 B).
     * @param extraSecure the reason for the current screen (the peer asked not to screenshot).
     * @param appLockEnabled whether an app PIN is set.
     * @param sdkInt `Build.VERSION.SDK_INT` — a parameter, so the policy
     *   is checked on both branches, not only on the one the test runs on.
     * @param secretShown on screen is the recovery phrase or a backup secret
     *   (TASK-194): the window is secure regardless of the toggles.
     */
    /**
     * TASK-576: the app lock alone hides the screen — below Android 13 it has
     * no other way to keep the content out of Recents — so "Hide my screen"
     * off does not show it, and Privacy says so under the toggle.
     */
    fun lockHidesScreen(appLockEnabled: Boolean, sdkInt: Int): Boolean =
        appLockEnabled && sdkInt < Build.VERSION_CODES.TIRAMISU

    fun decide(
        selfBlock: Boolean,
        extraSecure: Boolean,
        appLockEnabled: Boolean,
        sdkInt: Int,
        secretShown: Boolean = false,
    ): ScreenSecurity {
        val flagSecure = secretShown || selfBlock || extraSecure || lockHidesScreen(appLockEnabled, sdkInt)
        return ScreenSecurity(
            flagSecure = flagSecure,
            // FLAG_SECURE also suppresses the snapshot itself; a separate lever is needed
            // exactly for the case "the lock is on, but nothing forbids screenshots".
            recentsSnapshot = !flagSecure && !appLockEnabled,
        )
    }
}
