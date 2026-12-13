// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import timber.log.Timber
import kotlin.coroutines.CoroutineContext

/** A picked file opened but not read yet; [handle] is what the seal reads. */
internal class OpenedPick<H>(
    val uri: String,
    val name: String,
    val mime: String,
    val size: Long,
    val handle: H,
)

/** How opening a picked file went. */
internal sealed interface PickOpening<out H> {
    data class Opened<H>(val pick: OpenedPick<H>) : PickOpening<H>
    data object OverLimit : PickOpening<Nothing>
    data object Unreadable : PickOpening<Nothing>

    /** TASK-715: the place it was taken was to be removed, and could not be. */
    data object Unclean : PickOpening<Nothing>
}

/** Why a pick shows no bubble. */
internal enum class PickRefusal { UNREADABLE, OVER_LIMIT, ALREADY_PREPARING, UNCLEAN }

/**
 * TASK-518 (1): the notice for a seal ([PickedFileSends.Ui.dropped]) that
 * failed with [e], when [freeBytes] are left on the device for a file of
 * [size] bytes. Every failure used to read "could not read the file": a
 * full disk and a locked key among them. The core reports a full disk as a
 * plain store or I/O error, so the free space decides that one; a source
 * over the send limit (one that told no size) is `InvalidArgument`
 * (TASK-492 (5)).
 */
@androidx.annotation.StringRes
internal fun importFailureNotice(e: Throwable, freeBytes: Long, size: Long): Int = when {
    needsNewerApp(e) -> org.min.android.R.string.err_needs_newer_app
    e is uniffi.min_ffi.FfiException.DekLocked -> org.min.android.R.string.err_file_locked
    e is uniffi.min_ffi.FfiException.InvalidArgument -> org.min.android.R.string.err_file_over_send_limit
    freeBytes < size -> org.min.android.R.string.err_file_no_space
    else -> org.min.android.R.string.err_file_unreadable
}

/**
 * TASK-442: a picked file goes out in two steps. Opening it (name, size,
 * the send limit) is quick; sealing it in the core (`fileImportFd`, plus a
 * video's preview) reads the whole file and takes long for a big one. The
 * bubble shows between the two, so the user sees the pick was taken.
 *
 * While a file is being sealed, a second pick of it in the same chat (the
 * same URI, or the same name and size) is refused instead of being sealed
 * and sent again; once the seal is over, the same pick is a new send.
 * [ui] is called on [scope]'s thread; [start]'s open and seal run on [io].
 * [T] is what one send carries besides the file (its text, its reply).
 */
internal class PickedFileSends<H, T>(
    private val scope: CoroutineScope,
    private val io: CoroutineContext,
    private val ui: Ui<H, T>,
) {
    /** What the chat shows at each step. */
    interface Ui<H, T> {
        /** Add the "preparing" bubble of [pick]; returns the bubble's id. */
        fun showPreparing(peerHashHex: String, pick: OpenedPick<H>, send: T): String

        /** The seal is done: the bubble becomes a sent file and goes out. */
        fun sealed(peerHashHex: String, bubbleId: String, fileIdHex: String, send: T)

        /**
         * The seal of a file of [size] bytes failed with [cause]: the bubble
         * goes and the user is told why (TASK-518 (1): [importFailureNotice]).
         */
        fun dropped(peerHashHex: String, bubbleId: String, cause: Exception, size: Long)

        /**
         * TASK-491: whether the bubble is still in its chat. The chat may be
         * forgotten or blocked, or the bubble cancelled, while the seal runs.
         */
        fun stillShown(peerHashHex: String, bubbleId: String): Boolean

        /**
         * TASK-491: the seal ended for a bubble no longer shown: nothing goes,
         * and the sealed file ([fileIdHex], `null` when the seal failed) is let go.
         */
        fun discarded(peerHashHex: String, bubbleId: String, fileIdHex: String?, send: T)

        /** No bubble was shown, for [why]. */
        fun refused(why: PickRefusal)
    }

    private class Preparing(val peerHashHex: String, val uri: String, val name: String, val size: Long)

    private val preparing = mutableListOf<Preparing>()

    private fun isPreparing(peerHashHex: String, pick: OpenedPick<*>) = preparing.any {
        it.peerHashHex == peerHashHex && (it.uri == pick.uri || (it.name == pick.name && it.size == pick.size))
    }

    /**
     * Open, show the bubble, seal. [close] releases the handle of a pick
     * that is refused as a repeat; [seal] owns the handle otherwise.
     */
    fun start(
        peerHashHex: String,
        send: T,
        open: suspend () -> PickOpening<H>,
        seal: suspend (OpenedPick<H>) -> String,
        close: (H) -> Unit,
    ): Job = scope.launch {
        val opening = try {
            withContext(io) { open() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "file open failed")
            PickOpening.Unreadable
        }
        val pick = when (opening) {
            PickOpening.OverLimit -> return@launch ui.refused(PickRefusal.OVER_LIMIT)
            PickOpening.Unreadable -> return@launch ui.refused(PickRefusal.UNREADABLE)
            PickOpening.Unclean -> return@launch ui.refused(PickRefusal.UNCLEAN)
            is PickOpening.Opened -> opening.pick
        }
        if (isPreparing(peerHashHex, pick)) {
            withContext(io) { close(pick.handle) }
            return@launch ui.refused(PickRefusal.ALREADY_PREPARING)
        }
        val entry = Preparing(peerHashHex, pick.uri, pick.name, pick.size)
        preparing += entry
        val bubbleId = ui.showPreparing(peerHashHex, pick, send)
        var failure: Exception? = null
        val fileIdHex = try {
            withContext(io) { seal(pick) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "file import failed")
            failure = e
            null
        } finally {
            preparing -= entry
        }
        when {
            // TASK-491: the chat went (forget, block) or the bubble was cancelled meanwhile.
            !ui.stillShown(peerHashHex, bubbleId) -> ui.discarded(peerHashHex, bubbleId, fileIdHex, send)
            fileIdHex == null -> ui.dropped(peerHashHex, bubbleId, failure!!, pick.size)
            else -> ui.sealed(peerHashHex, bubbleId, fileIdHex, send)
        }
    }
}
