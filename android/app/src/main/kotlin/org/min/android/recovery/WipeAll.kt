// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

import android.app.ActivityManager
import android.content.Context
import timber.log.Timber

/**
 * TASK-562/563: erase everything Min keeps on this phone — the account, its
 * keys, messages, contacts and settings — the way the system does it for
 * "Clear storage": the app's data and its Keystore keys go, and the process
 * ends. The next start is a first install (onboarding). Nothing of the old
 * account is left to half-open, which a hand-made file sweep could not
 * promise. Returns false when the system refused; the cause goes to the log.
 */
fun wipeAllData(context: Context): Boolean {
    val am = context.getSystemService(ActivityManager::class.java) ?: return false
    return runCatching { am.clearApplicationUserData() }
        .onFailure { Timber.w(it, "wipe: clearApplicationUserData failed") }
        .getOrDefault(false)
}
