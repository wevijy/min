// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import timber.log.Timber

/**
 * TASK-893: the chunks the radio received, handed to the core one at a time in the
 * order they came. Each chunk used to go in a coroutine of its own on a pool of
 * threads, so two that came back to back could change places. The core takes a frame's
 * first chunk for the start of a new frame and drops what it holds, so a first chunk
 * that was overtaken cost the whole frame, without a line in the journal.
 */
internal class BleInboundPipe(
    scope: CoroutineScope,
    private val deliver: suspend (peer: ByteArray, chunk: ByteArray) -> Unit,
) {
    private val queue = Channel<Pair<ByteArray, ByteArray>>(Channel.UNLIMITED)

    init {
        scope.launch {
            for ((peer, chunk) in queue) {
                runCatching { deliver(peer, chunk) }
                    .onFailure { Timber.w(it, "BLE: ingestBleChunk failed") }
            }
        }
    }

    /** From a GATT callback: never blocks. After [close] the chunk is dropped. */
    fun put(peer: ByteArray, chunk: ByteArray) {
        queue.trySend(peer to chunk)
    }

    /** The radio stopped: what is already here is still delivered. */
    fun close() {
        queue.close()
    }
}
