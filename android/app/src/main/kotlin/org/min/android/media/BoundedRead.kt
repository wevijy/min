// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * TASK-275: the ceiling on one file attachment, the same as the store's
 * `min_store::MAX_ATTACH_BYTES` (a JVM test ties the two). A larger file
 * would be refused by the store after it was read whole into the heap.
 */
const val MAX_FILE_ATTACH_BYTES = 8 * 1024 * 1024

/** Bytes in a mebibyte, for naming a ceiling to the user. */
const val BYTES_PER_MIB = 1024 * 1024

/**
 * TASK-275: read the stream, but no more than [limit] bytes. `null` when it
 * holds more: a picked video of hundreds of megabytes went into the heap whole
 * before any size check. Reads at most one buffer past [limit].
 */
fun InputStream.readAtMost(limit: Int): ByteArray? {
    val out = ByteArrayOutputStream()
    val buf = ByteArray(DEFAULT_BUFFER_SIZE)
    var total = 0L
    while (true) {
        val n = read(buf)
        if (n < 0) return out.toByteArray()
        total += n
        if (total > limit) return null
        out.write(buf, 0, n)
    }
}
