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

    /** TASK-338: this device's own file, its content freed; nothing to open. */
    GONE,
}

/**
 * TASK-334: one file's download as the bubble draws it. [received] is kept
 * across a pause, so "continue" shows how much is already here. [dropped]
 * (TASK-338): a peer's file whose content was freed here, so the download
 * is a second one and needs the sender online. [retryInSecs] (TASK-420):
 * the last try failed and the node tries again by itself in that many seconds.
 * [queued] (TASK-420): the download waits for another one to free its slot.
 */
@Immutable
data class FileLive(
    val phase: FilePhase,
    val received: Long = 0,
    val etaSecs: Long? = null,
    val refusal: FileRefusal? = null,
    val dropped: Boolean = false,
    val retryInSecs: Long? = null,
    val queued: Boolean = false,
)

/**
 * TASK-334: the pure transitions of a file bubble. The store's row
 * ([fromPull]) seeds a bubble drawn from history; live events
 * ([onStatus]) move it.
 */
object FileTransferReducer {

    /**
     * A bubble drawn from history: what `fileInfo` says of the pull and
     * whether the content was freed (TASK-338).
     */
    fun fromStored(pull: FilePull?, dropped: Boolean): FileLive = when {
        !dropped -> fromPull(pull)
        pull == null -> FileLive(FilePhase.GONE)
        else -> fromPull(pull).copy(dropped = true)
    }

    /**
     * TASK-338: after a clear the live "done" entries no longer hold — the
     * content may be gone — so the bubbles read the store again. Downloads
     * under way keep their entries.
     */
    fun afterClear(live: Map<String, FileLive>): Map<String, FileLive> =
        live.filterValues { it.phase != FilePhase.DONE }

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

    /**
     * A live event moves the bubble; the bytes held never go back.
     *
     * TASK-420: `Progress` rides the node's droppable lane and every other
     * status its reliable one, which the app reads first, so a late
     * `Progress` can come after the word that followed it. A try always
     * starts with `Connecting`, so `Progress` only moves a bubble that is
     * downloading, not waiting or queued: on any other it is a leftover of a
     * try already over, and would put a finished, paused or waiting download
     * back on a progress bar nothing moves any more.
     */
    fun onStatus(prev: FileLive?, status: FileTransferStatus): FileLive {
        val held = prev?.received ?: 0L
        return when (status) {
            is FileTransferStatus.Progress -> if (prev != null && !prev.takesProgress()) {
                prev
            } else {
                FileLive(
                    FilePhase.DOWNLOADING,
                    maxOf(held, status.received.toLong()),
                    status.etaSecs?.toLong(),
                )
            }
            is FileTransferStatus.Connecting -> FileLive(
                FilePhase.DOWNLOADING,
                maxOf(held, status.received.toLong()),
            )
            is FileTransferStatus.Queued -> FileLive(
                FilePhase.DOWNLOADING,
                maxOf(held, status.received.toLong()),
                queued = true,
            )
            is FileTransferStatus.Waiting -> FileLive(
                FilePhase.DOWNLOADING,
                held,
                retryInSecs = status.retryInSecs.toLong(),
            )
            FileTransferStatus.AskToDownload -> FileLive(FilePhase.ASK, held)
            is FileTransferStatus.AskSlow -> FileLive(FilePhase.ASK_SLOW, held, status.etaSecs.toLong())
            is FileTransferStatus.Refused -> FileLive(FilePhase.REFUSED, held, refusal = status.reason)
            FileTransferStatus.Done -> FileLive(FilePhase.DONE, held)
        }
    }

    private fun FileLive.takesProgress(): Boolean =
        phase == FilePhase.DOWNLOADING && retryInSecs == null && !queued
}
