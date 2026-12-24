// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

import android.app.ActivityManager
import android.content.Context
import org.min.android.service.MinDownloads
import timber.log.Timber

/**
 * TASK-562/563: erase everything Min keeps on this phone — the account, its
 * keys, messages, contacts and settings — the way the system does it for
 * "Clear storage": the app's data and its Keystore keys go, and the process
 * ends. The next start is a first install (onboarding). Nothing of the old
 * account is left to half-open, which a hand-made file sweep could not
 * promise. Returns false when the system refused; the cause goes to the log.
 *
 * TASK-443 (decided 2026-11-03): with [eraseDownloads] the copies Min wrote in
 * `Download/Min` go first ([MinDownloads.eraseOwn]) — shared storage is not
 * the app's data and the system's clear leaves it, and after the clear
 * MediaStore no longer counts the copies as Min's. A copy that will not go
 * does not stop the wipe; it goes to the log.
 */
fun wipeAllData(context: Context, eraseDownloads: Boolean): Boolean {
    if (eraseDownloads) clearDownloadsFolder(context)
    val am = context.getSystemService(ActivityManager::class.java) ?: return false
    return runCatching { am.clearApplicationUserData() }
        .onFailure { Timber.w(it, "wipe: clearApplicationUserData failed") }
        .getOrDefault(false)
}

/**
 * Erase Min's copies in `Download/Min`, then the folder; whether the folder is gone.
 * TASK-879: false means files stay that Android does not count as Min's.
 */
fun clearDownloadsFolder(context: Context): Boolean {
    runCatching { MinDownloads.eraseOwn(context.contentResolver, context.packageName) }
        .onSuccess { Timber.i("wipe: %d copies erased from Download/Min", it) }
        .onFailure { Timber.w(it, "wipe: erasing Download/Min failed") }
    val gone = MinDownloads.removeFolder()
    Timber.i("wipe: Download/Min gone=%b", gone)
    return gone
}
