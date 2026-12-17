// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Job
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * TASK-713: the bytes of a picked original with its location cut out, put
 * on disk for the file path, which seals a descriptor, not bytes. The
 * picked file itself still carries the location, so the seal reads this
 * copy instead ([sealSource]).
 *
 * The copy is written on the first [file] call, which is the open step of
 * the send and runs off the main thread, and removed by [deleteWhenDone]
 * once the send is over: sealed, refused or failed. A process that dies
 * mid-seal leaves its copy behind; the next start [sweep]s it.
 */
internal class OutgoingCopy(private val dir: File, private val bytes: ByteArray) {
    @Volatile
    private var written: File? = null

    /** The copy on disk, written on the first call. */
    @Synchronized
    fun file(): File = written ?: run {
        dir.mkdirs()
        val copy = File(dir, "$PREFIX-${UUID.randomUUID()}")
        // Named live before the file exists: a sweep that lists it skips it.
        live += copy.name
        try {
            copy.writeBytes(bytes)
        } catch (e: Exception) {
            copy.delete()
            live -= copy.name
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
        written?.let {
            it.delete()
            live -= it.name
        }
        written = null
    }

    companion object {
        /** Under the app's cache: never shared, and the OS may clear it. */
        const val DIR = "outgoing-originals"
        private const val PREFIX = "original"

        /** Copies of the sends running in this process. */
        private val live: MutableSet<String> = ConcurrentHashMap.newKeySet()

        /**
         * Remove the copies in [dir] that no send of this process owns:
         * left by a process that died mid-seal. Safe at any moment, so the
         * start runs it off the main thread without waiting for it: a send
         * already under way names its copy before writing it. Returns how
         * many went.
         */
        fun sweep(dir: File): Int = dir.listFiles().orEmpty().count { it.name !in live && it.delete() }

        /** TASK-813: whether a send of this process still reads [file]. */
        fun isLive(file: File): Boolean = file.name in live
    }
}

/**
 * TASK-713: what the seal reads for a pick: the [copy] with the location cut
 * out when there is one, else the picked file as it is ([picked]). The
 * paperclip's "File" has no copy: it sends the file as the person picked it.
 */
internal fun sealSource(copy: OutgoingCopy?, picked: () -> ParcelFileDescriptor?): ParcelFileDescriptor? =
    if (copy != null) ParcelFileDescriptor.open(copy.file(), ParcelFileDescriptor.MODE_READ_ONLY) else picked()
