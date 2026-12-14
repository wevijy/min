// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.media.ImageAttachment
import org.min.android.media.PhotoLocation
import org.min.android.media.PhotoMetadata
import org.min.android.media.readAtMost
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.InputStream

/** TASK-715: what the paperclip's "File" seals for a pick. */
internal sealed interface FileSendSource {
    /** The picked file as it is: the setting is off, or the file is not a photo this cleans. */
    data object AsPicked : FileSendSource

    /**
     * The picked photo without its metadata ([PhotoMetadata.cleanOrCut]),
     * sealed through a copy. Whether a part was cut is not said after the
     * send (decision 2026-12-14): there is no screen before a "File"
     * leaves, so the setting's own text says it.
     */
    class Cleaned(val bytes: ByteArray) : FileSendSource

    /** A photo whose metadata could not be removed, or one too large to clean: not sent. */
    data object Refused : FileSendSource
}

/**
 * TASK-715 (decisions 2026-12-13 and 2026-12-14): "File" sends the
 * picked file byte for byte (TASK-334: never read into the heap). With the
 * setting [removeMetadata] on, a JPEG, PNG, WebP or HEIC photo — told by its
 * first bytes ([PhotoMetadata.formatOf]), not its name — is read, up to the
 * photo picker's ceiling, and cleaned of its metadata
 * ([PhotoMetadata.cleanOrCut]); anything else is read no further than those
 * bytes and goes as it is. Off, [open] is not called at all. Fail closed: a
 * photo that does not clean, or is over the ceiling, is
 * [FileSendSource.Refused]. Suspends: the read and the clean run off the
 * main thread whoever calls it.
 */
internal suspend fun fileSendSource(removeMetadata: Boolean, open: () -> InputStream?): FileSendSource {
    if (!removeMetadata) return FileSendSource.AsPicked
    return withContext(Dispatchers.IO) { readAndClean(open) }
}

private suspend fun readAndClean(open: () -> InputStream?): FileSendSource {
    // Not opened: the descriptor open that follows says "unreadable".
    val stream = open() ?: return FileSendSource.AsPicked
    val picture = stream.use { s ->
        val head = ByteArray(PhotoMetadata.HEAD)
        var got = 0
        while (got < head.size) {
            val n = s.read(head, got, head.size - got)
            if (n < 0) break
            got += n
        }
        if (PhotoMetadata.formatOf(head.copyOf(got)) == null) return FileSendSource.AsPicked
        val rest = s.readAtMost(ImageAttachment.MAX_SOURCE_BYTES - got) ?: return FileSendSource.Refused
        head.copyOf(got) + rest
    }
    return when (val scrubbed = PhotoMetadata.cleanOrCut(picture)) {
        is PhotoLocation.Scrubbed.Whole -> FileSendSource.Cleaned(scrubbed.bytes)
        is PhotoLocation.Scrubbed.Cut -> FileSendSource.Cleaned(scrubbed.bytes)
        is PhotoLocation.Scrubbed.Refused -> FileSendSource.Refused
    }
}
