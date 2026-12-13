// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.media.ImageAttachment
import org.min.android.media.PhotoLocation
import org.min.android.media.readAtMost
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.InputStream

/** TASK-715: what the paperclip's "File" seals for a pick. */
internal sealed interface FileSendSource {
    /** The picked file as it is: the setting is off, or the file is not a JPEG (other formats: TASK-717). */
    data object AsPicked : FileSendSource

    /** The picked JPEG without its location, sealed through a copy; [cut] as in [PhotoLocation.Scrubbed.Cut]. */
    class Cleaned(val bytes: ByteArray, val cut: Boolean) : FileSendSource

    /** A JPEG whose location could not be removed, or one too large to clean: not sent. */
    data object Refused : FileSendSource
}

/** The first bytes of every JPEG: SOI and the marker prefix of the next segment. */
private val JPEG_START = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())

/**
 * TASK-715 (decision 2026-12-13): "File" sends the picked file byte for
 * byte (TASK-334: never read into the heap). With the setting
 * [removeLocation] on, a JPEG — told by its first bytes, not its name — is
 * read, up to the photo picker's ceiling, and cleaned
 * ([PhotoLocation.cleanOrCut]); anything else is read no further than those
 * bytes and goes as it is. Off, [open] is not called at all. Fail closed: a
 * JPEG that does not clean, or is over the ceiling, is [FileSendSource.Refused].
 * Suspends: the read and the clean run off the main thread whoever calls it.
 */
internal suspend fun fileSendSource(removeLocation: Boolean, open: () -> InputStream?): FileSendSource {
    if (!removeLocation) return FileSendSource.AsPicked
    return withContext(Dispatchers.IO) { readAndClean(open) }
}

private suspend fun readAndClean(open: () -> InputStream?): FileSendSource {
    // Not opened: the descriptor open that follows says "unreadable".
    val stream = open() ?: return FileSendSource.AsPicked
    val picture = stream.use { s ->
        val head = ByteArray(JPEG_START.size)
        var got = 0
        while (got < head.size) {
            val n = s.read(head, got, head.size - got)
            if (n < 0) break
            got += n
        }
        if (got < head.size || !head.contentEquals(JPEG_START)) return FileSendSource.AsPicked
        val rest = s.readAtMost(ImageAttachment.MAX_SOURCE_BYTES - head.size) ?: return FileSendSource.Refused
        head + rest
    }
    return when (val scrubbed = PhotoLocation.cleanOrCut(picture)) {
        is PhotoLocation.Scrubbed.Whole -> FileSendSource.Cleaned(scrubbed.bytes, cut = false)
        is PhotoLocation.Scrubbed.Cut -> FileSendSource.Cleaned(scrubbed.bytes, cut = true)
        is PhotoLocation.Scrubbed.Refused -> FileSendSource.Refused
    }
}
