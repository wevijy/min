// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.net.Uri
import androidx.annotation.OptIn
import androidx.media3.common.C
import androidx.media3.common.PlaybackException
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSourceException
import androidx.media3.datasource.DataSpec

/**
 * TASK-335: the player reads a sealed file of [size] plaintext bytes
 * straight from the core, a block at a time ([BlockReader]), so a seek
 * decrypts only the blocks it lands on and no plaintext copy goes to disk.
 * [fetch] is one core read (`fileRead`); ExoPlayer calls it on its loader
 * thread, never on the main one.
 */
@OptIn(UnstableApi::class)
class SealedFileDataSource(
    private val size: Long,
    fetch: (offset: Long, len: Int) -> ByteArray,
) : BaseDataSource(/* isNetwork = */ false) {

    private val blocks = BlockReader(size, BLOCK_LEN, fetch)
    private var uri: Uri? = null
    private var position = 0L
    private var remaining = 0L
    private var opened = false

    override fun open(dataSpec: DataSpec): Long {
        uri = dataSpec.uri
        transferInitializing(dataSpec)
        if (dataSpec.position > size) {
            throw DataSourceException(PlaybackException.ERROR_CODE_IO_READ_POSITION_OUT_OF_RANGE)
        }
        position = dataSpec.position
        remaining = if (dataSpec.length == C.LENGTH_UNSET.toLong()) {
            size - position
        } else {
            minOf(dataSpec.length, size - position)
        }
        opened = true
        transferStarted(dataSpec)
        return remaining
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        if (remaining == 0L) return C.RESULT_END_OF_INPUT
        val want = minOf(length.toLong(), remaining).toInt()
        val n = try {
            blocks.read(position, want, buffer, offset)
        } catch (e: Exception) {
            throw DataSourceException(e, PlaybackException.ERROR_CODE_IO_UNSPECIFIED)
        }
        if (n == 0) return C.RESULT_END_OF_INPUT
        position += n
        remaining -= n
        bytesTransferred(n)
        return n
    }

    override fun getUri(): Uri? = uri

    override fun close() {
        uri = null
        blocks.release()
        if (opened) {
            opened = false
            transferEnded()
        }
    }

    companion object {
        /** A read from the core: 1 MiB, as the virtual file reads. */
        const val BLOCK_LEN = 1 shl 20

        /** A factory for one file: each source the player opens reads it. */
        fun factory(size: Long, fetch: (offset: Long, len: Int) -> ByteArray): DataSource.Factory =
            DataSource.Factory { SealedFileDataSource(size, fetch) }
    }
}

/**
 * TASK-335: a downloaded video as the in-app player reads it: [fetch] is one
 * core read of the sealed file, by range.
 */
class PlayableVideo(
    val fileIdHex: String,
    val mime: String,
    val size: Long,
    val fetch: (offset: Long, len: Int) -> ByteArray,
)
