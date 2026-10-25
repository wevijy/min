// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import timber.log.Timber

/**
 * TASK-464: why the previous processes ended, from the system's record
 * (API 30+). A phone that kills Min in the background (MIUI, Doze) leaves
 * no line of its own: the process is gone before it could write one.
 *
 * Numbers only: the reason and status codes of [ApplicationExitInfo], the
 * importance and how long ago. The description is free text and stays out.
 */
object DiagExits {
    /** Plain pref: the timestamp of the newest exit already written. */
    const val KEY_SEEN_MS = "diag_exit_seen_ms"

    /** Exits read per start; older ones are history nobody reads. */
    private const val MAX_EXITS = 4

    /** One exit as the journal sees it. */
    data class Exit(val timestampMs: Long, val reason: Int, val status: Int, val importance: Int)

    /** Write the exits newer than the last start saw, oldest first. */
    fun note(context: Context, prefs: SharedPreferences) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        val am = context.getSystemService(ActivityManager::class.java) ?: return
        val exits = am.getHistoricalProcessExitReasons(context.packageName, 0, MAX_EXITS)
            .map { Exit(it.timestamp, it.reason, it.status, it.importance) }
        val seen = prefs.getLong(KEY_SEEN_MS, 0L)
        val fresh = unseen(exits, seen)
        val now = System.currentTimeMillis()
        for (e in fresh) {
            Timber.i(
                "previous exit reason=%d status=%d importance=%d ago_ms=%d",
                e.reason,
                e.status,
                e.importance,
                (now - e.timestampMs).coerceAtLeast(0L),
            )
        }
        fresh.lastOrNull()?.let { prefs.edit().putLong(KEY_SEEN_MS, it.timestampMs).apply() }
    }

    /** The [exits] newer than [seenMs], oldest first. */
    internal fun unseen(exits: List<Exit>, seenMs: Long): List<Exit> =
        exits.filter { it.timestampMs > seenMs }.sortedBy { it.timestampMs }
}
