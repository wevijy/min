// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import androidx.compose.runtime.Immutable
import uniffi.min_ffi.FilePull
import uniffi.min_ffi.FilePullState
import uniffi.min_ffi.FileRefusal
import uniffi.min_ffi.FileTransferStatus

/** TASK-334: what a file bubble shows of its file. */
enum class FilePhase {
    /** This device sealed the file: it is whole, nothing to download. */
    WHOLE,

    /** Waits for the tap: over the auto-download threshold, or paused. */
    ASK,

    /** Being pulled. */
    DOWNLOADING,

    /** Slow at the measured rate: waits for "continue". */
    ASK_SLOW,

    /** The download will not go on. */
    REFUSED,

    /** Pulled whole. */
    DONE,
}

/**
 * TASK-334: one file's download as the bubble draws it. [received] is kept
 * across a pause, so "continue" shows how much is already here.
 */
@Immutable
data class FileLive(
    val phase: FilePhase,
    val received: Long = 0,
    val etaSecs: Long? = null,
    val refusal: FileRefusal? = null,
)

/**
 * TASK-334: the pure transitions of a file bubble. The store's row
 * ([fromPull]) seeds a bubble drawn from history; live events
 * ([onStatus]) move it.
 */
object FileTransferReducer {

    /** A bubble drawn from history: what `fileInfo` says of the pull. */
    fun fromPull(pull: FilePull?): FileLive {
        if (pull == null) return FileLive(FilePhase.WHOLE)
        val received = pull.received.toLong()
        val phase = when (pull.state) {
            FilePullState.OFFERED, FilePullState.DOWNLOADING -> FilePhase.DOWNLOADING
            FilePullState.ASK_TO_DOWNLOAD -> FilePhase.ASK
            FilePullState.ASK_SLOW -> FilePhase.ASK_SLOW
            FilePullState.DONE -> FilePhase.DONE
            FilePullState.REFUSED -> FilePhase.REFUSED
        }
        return FileLive(phase, received)
    }

    /** A live event moves the bubble; the bytes held never go back. */
    fun onStatus(prev: FileLive?, status: FileTransferStatus): FileLive {
        val held = prev?.received ?: 0L
        return when (status) {
            is FileTransferStatus.Progress -> FileLive(
                FilePhase.DOWNLOADING,
                maxOf(held, status.received.toLong()),
                status.etaSecs?.toLong(),
            )
            FileTransferStatus.AskToDownload -> FileLive(FilePhase.ASK, held)
            is FileTransferStatus.AskSlow -> FileLive(FilePhase.ASK_SLOW, held, status.etaSecs.toLong())
            is FileTransferStatus.Refused -> FileLive(FilePhase.REFUSED, held, refusal = status.reason)
            FileTransferStatus.Done -> FileLive(FilePhase.DONE, held)
        }
    }
}
