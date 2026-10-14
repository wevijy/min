// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * TASK-334: serves reads of a sealed file of [size] plaintext bytes from one
 * decrypted block at a time. A viewer reads a file in small, mostly
 * sequential pieces; each [fetch] is one call into the core (open the
 * store, decrypt the chunks touched), so a block of [blockLen] bytes is
 * fetched once and the pieces inside it are copied out of memory.
 *
 * At most one block is held: memory does not grow with the file, and no
 * plaintext copy goes to disk.
 */
class BlockReader(
    private val size: Long,
    private val blockLen: Int,
    private val fetch: (offset: Long, len: Int) -> ByteArray,
) {
    private var blockStart = -1L
    private var block: ByteArray? = null

    /**
     * Copy up to [len] bytes at [offset] into [out] from [outOffset]; the
     * count copied, `0` at or past the end.
     */
    fun read(offset: Long, len: Int, out: ByteArray, outOffset: Int = 0): Int {
        require(offset >= 0 && len >= 0 && outOffset >= 0 && len <= out.size - outOffset) {
            "read($offset, $len) into ${out.size} at $outOffset"
        }
        var copied = 0
        while (copied < len) {
            val at = offset + copied
            if (at >= size) break
            val start = at - at % blockLen
            val bytes = blockAt(start)
            val inBlock = (at - start).toInt()
            val n = minOf(len - copied, bytes.size - inBlock)
            if (n <= 0) break
            System.arraycopy(bytes, inBlock, out, outOffset + copied, n)
            copied += n
        }
        return copied
    }

    /** Drop the held block: the file is closed. */
    fun release() {
        block = null
        blockStart = -1L
    }

    private fun blockAt(start: Long): ByteArray {
        val held = block
        if (held != null && blockStart == start) return held
        val want = minOf(blockLen.toLong(), size - start).toInt()
        val bytes = fetch(start, want)
        check(bytes.size == want) { "fetch($start, $want) gave ${bytes.size} bytes" }
        block = bytes
        blockStart = start
        return bytes
    }
}
