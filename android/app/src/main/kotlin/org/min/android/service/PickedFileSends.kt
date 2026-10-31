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
}

/** Why a pick shows no bubble. */
internal enum class PickRefusal { UNREADABLE, OVER_LIMIT, ALREADY_PREPARING }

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

        /** The seal failed: the bubble goes and the user is told. */
        fun dropped(peerHashHex: String, bubbleId: String)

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
            is PickOpening.Opened -> opening.pick
        }
        if (isPreparing(peerHashHex, pick)) {
            withContext(io) { close(pick.handle) }
            return@launch ui.refused(PickRefusal.ALREADY_PREPARING)
        }
        val entry = Preparing(peerHashHex, pick.uri, pick.name, pick.size)
        preparing += entry
        val bubbleId = ui.showPreparing(peerHashHex, pick, send)
        val fileIdHex = try {
            withContext(io) { seal(pick) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "file import failed")
            null
        } finally {
            preparing -= entry
        }
        when {
            // TASK-491: the chat went (forget, block) or the bubble was cancelled meanwhile.
            !ui.stillShown(peerHashHex, bubbleId) -> ui.discarded(peerHashHex, bubbleId, fileIdHex, send)
            fileIdHex == null -> ui.dropped(peerHashHex, bubbleId)
            else -> ui.sealed(peerHashHex, bubbleId, fileIdHex, send)
        }
    }
}
