// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-748 (decided 2026-12-14): the plain copies "Share" and "Save to
 * Downloads" leave in `Download/Min/` ([MinDownloads]) belong to no app:
 * they stay on the phone after Min is removed. Min never erases them on its
 * own; it says so in "Data and storage", and once a [PERIOD_MS] it shows
 * how many old copies lie there and how much space they take, and offers to
 * delete them behind a confirmation.
 *
 * Named assumption, the period and the age: a month for both. A copy is
 * made for a share or a save the person does right then, so a month-old
 * one has served; and a month between offers is rare enough not to nag,
 * while a sensitive file does not lie in the open for long unnoticed.
 */
object DownloadCopies {
    /** How often the offer may come back: 30 days. */
    const val PERIOD_MS: Long = 30L * 24 * 60 * 60 * 1000

    /** A copy older than this is old: 30 days. */
    const val OLD_AFTER_MS: Long = 30L * 24 * 60 * 60 * 1000

    /** One copy Min wrote: its MediaStore row, size and when it was added (Unix ms). */
    data class Copy(val id: Long, val bytes: Long, val addedAtMs: Long)

    /** What the copies come to: how many and how many bytes. */
    data class Found(val ids: List<Long>, val bytes: Long) {
        val count: Int get() = ids.size
    }

    /** All of [copies]. */
    fun all(copies: List<Copy>): Found = Found(copies.map { it.id }, copies.sumOf { it.bytes })

    /** The copies older than [OLD_AFTER_MS] at [nowMs]. */
    fun old(copies: List<Copy>, nowMs: Long): Found =
        all(copies.filter { nowMs - it.addedAtMs >= OLD_AFTER_MS })

    /**
     * The old copies to offer for removal at [nowMs], or `null` when there
     * are none or the last offer ([lastOfferedMs], `0` for never) is less
     * than [PERIOD_MS] ago.
     */
    fun offer(copies: List<Copy>, nowMs: Long, lastOfferedMs: Long): Found? {
        if (lastOfferedMs != 0L && nowMs - lastOfferedMs < PERIOD_MS) return null
        return old(copies, nowMs).takeIf { it.count > 0 }
    }

    /** The prefs key of the last offer (a phone's setting: the copies are this phone's). */
    const val KEY_LAST_OFFERED = "download_copies_offered_ms"
}
