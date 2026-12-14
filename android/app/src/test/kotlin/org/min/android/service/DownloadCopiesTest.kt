// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-748 (decided 2026-12-14): the copies in Download/Min are never erased
 * silently; once a period Min shows how many old copies lie there and how
 * much they take, and offers to delete them behind a confirmation.
 */
class DownloadCopiesTest {

    private val day = 24L * 60 * 60 * 1000
    private val now = 1_800_000_000_000L
    private val copies = listOf(
        DownloadCopies.Copy(1, 1_000, now - 40 * day),
        DownloadCopies.Copy(2, 2_000, now - 31 * day),
        DownloadCopies.Copy(3, 4_000, now - 2 * day),
    )

    @Test
    fun old_copies_are_offered_for_removal() {
        assertEquals(
            "never offered: the two copies older than a month, with their size",
            DownloadCopies.Found(listOf(1L, 2L), 3_000),
            DownloadCopies.offer(copies, now, lastOfferedMs = 0),
        )
        assertEquals(
            "a period after the last offer: offered again",
            DownloadCopies.Found(listOf(1L, 2L), 3_000),
            DownloadCopies.offer(copies, now, lastOfferedMs = now - DownloadCopies.PERIOD_MS),
        )
        assertEquals("within the period: not again", null, DownloadCopies.offer(copies, now, lastOfferedMs = now - 29 * day))
        assertEquals("only fresh copies: nothing to offer", null, DownloadCopies.offer(copies.takeLast(1), now, 0))
        assertEquals("all copies, for Data and storage", DownloadCopies.Found(listOf(1L, 2L, 3L), 7_000), DownloadCopies.all(copies))

        // The real path: the start asks, the dialog offers, either answer starts the period,
        // and "Delete" erases only the copies it named, never on its own.
        val activity = MainSourceTree.file("MainActivity.kt").readText()
        val start = activity.substringAfter("override fun onStart() {").substringBefore("\n    }\n")
        assertTrue("the start asks", "maybeOfferOldCopies()" in start)
        assertTrue(
            "the offer reads Min's own copies and the last offer",
            Regex("""DownloadCopies\.offer\(\s*MinDownloads\.own\(contentResolver, packageName\),""").containsMatchIn(activity),
        )
        assertTrue("the dialog is shown", Regex("""OldCopiesDialog\(\s*found = found,""").containsMatchIn(activity))
        val answer = activity.substringAfter("private fun answerOldCopies(").substringBefore("\n    }\n")
        assertTrue("either answer starts the period", "putLong(DownloadCopies.KEY_LAST_OFFERED" in answer)
        assertTrue("delete erases the named copies", "MinDownloads.eraseCopies(contentResolver, found.ids)" in answer)
        assertEquals(
            "nothing else erases them: the wipe with its box, the offer and the Data and storage row",
            3,
            MainSourceTree.files().sumOf { f -> Regex("""MinDownloads\.erase(Own|Copies)\(""").findAll(f.readText()).count() },
        )
    }
}
