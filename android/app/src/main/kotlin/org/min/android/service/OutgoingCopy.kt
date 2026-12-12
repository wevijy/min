// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Job
import java.io.File

/**
 * TASK-713: the bytes of a picked original with its location cut out, put
 * on disk for the file path, which seals a descriptor, not bytes. The
 * picked file itself still carries the location, so the seal reads this
 * copy instead ([sealSource]).
 *
 * The copy is written on the first [file] call, which is the open step of
 * the send and runs off the main thread, and removed by [deleteWhenDone]
 * once the send is over: sealed, refused or failed.
 */
internal class OutgoingCopy(private val dir: File, private val bytes: ByteArray) {
    @Volatile
    private var written: File? = null

    /** The copy on disk, written on the first call. */
    @Synchronized
    fun file(): File = written ?: run {
        dir.mkdirs()
        val copy = File.createTempFile(PREFIX, null, dir)
        try {
            copy.writeBytes(bytes)
        } catch (e: Exception) {
            copy.delete()
            throw e
        }
        copy.also { written = it }
    }

    /** Remove the copy once [job] is over; at once when there is no job. */
    fun deleteWhenDone(job: Job?) {
        if (job == null) delete() else job.invokeOnCompletion { delete() }
    }

    @Synchronized
    private fun delete() {
        written?.delete()
        written = null
    }

    companion object {
        /** Under the app's cache: never shared, and the OS may clear it. */
        const val DIR = "outgoing-originals"
        private const val PREFIX = "original"
    }
}

/**
 * TASK-713: what the seal reads for a pick: the [copy] with the location cut
 * out when there is one, else the picked file as it is ([picked]). The
 * paperclip's "File" has no copy: it sends the file as the person picked it.
 */
internal fun sealSource(copy: OutgoingCopy?, picked: () -> ParcelFileDescriptor?): ParcelFileDescriptor? =
    if (copy != null) ParcelFileDescriptor.open(copy.file(), ParcelFileDescriptor.MODE_READ_ONLY) else picked()
