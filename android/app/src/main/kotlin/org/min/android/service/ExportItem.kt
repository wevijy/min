// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.media.ImageAttachment
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** What leaves the chat: its name, type and size, and its bytes by range. */
class ExportItem(
    val name: String,
    val mime: String,
    val size: Long,
    val read: suspend (offset: Long, len: Int) -> ByteArray,
)

/**
 * TASK-445: an inline picture, as "Share" and "Save" hand it out. It is the
 * bytes the bubble already holds, read in place — no copy is made here.
 * The name is the message's time, the type comes from the bytes' signature.
 */
fun pictureExport(bytes: ByteArray, timeMs: Long): ExportItem {
    val ext = ImageAttachment.typeOf(bytes)
    val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.ROOT).format(Date(timeMs))
    return ExportItem("Min_$stamp.$ext", PICTURE_MIME.getValue(ext), bytes.size.toLong()) { offset, len ->
        bytes.copyOfRange(offset.toInt(), offset.toInt() + len)
    }
}

private val PICTURE_MIME = mapOf("png" to "image/png", "webp" to "image/webp", "jpg" to "image/jpeg")
