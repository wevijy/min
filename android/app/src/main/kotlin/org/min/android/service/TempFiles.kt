// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.io.File
import uniffi.min_ffi.FilesTally

/**
 * TASK-813: Min's temporary files, what it leaves in the app's cache
 * directory: a voice take while it is recorded, a photo's copy without its
 * location on the way to the seal ([OutgoingCopy]), a backup on the way to
 * a share. None of it is the person's data, so "Clear cache" takes it with
 * the downloads stopped half-way. What [size] counts is what [clear] frees;
 * a copy a send of this process still reads is in neither.
 */
internal object TempFiles {
    /** The temporary files under [dir]: their bytes and how many. */
    fun size(dir: File): FilesTally = tally(files(dir).map { it.length() })

    /** Delete the temporary files under [dir]; what went. Folders stay. */
    fun clear(dir: File): FilesTally = tally(
        files(dir).mapNotNull { file -> file.length().takeIf { file.delete() } },
    )

    /**
     * TASK-915: delete the voice takes under [dir] left from before
     * [startedMs]. The sweep runs in the background, and a take begun
     * meanwhile stays.
     */
    fun sweepVoice(dir: File, startedMs: Long): Int = dir
        .listFiles { f -> f.isFile && f.name.startsWith("voice_") }.orEmpty()
        .count { it.lastModified() < startedMs - MTIME_SLACK_MS && it.delete() }

    /** A file's time may lag the clock a little. */
    private const val MTIME_SLACK_MS = 1_000L

    private fun files(dir: File): List<File> =
        dir.walkTopDown().filter { it.isFile && !OutgoingCopy.isLive(it) }.toList()

    private fun tally(sizes: List<Long>) = FilesTally(bytes = sizes.sum().toULong(), files = sizes.size.toULong())
}
