// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import uniffi.min_ffi.ChatFilesUsage
import uniffi.min_ffi.FilesClearScope
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.FilesUsage

/**
 * TASK-813: what "Data and storage" shows, in three parts that do not
 * overlap. The files of chats are the person's data and go only by an
 * explicit delete; files waiting for recipients and notes in Saved are not
 * deleted there; the cache is what "Clear cache" frees, and nothing else.
 */
internal data class StorageParts(
    /** The files of chats a delete takes: received and sent. */
    val chats: FilesTally,
    /** Kept here: files waiting for recipients, files of notes in Saved. */
    val kept: FilesTally,
    /** "Clear cache": downloads stopped half-way and temporary files. */
    val cache: FilesTally,
) {
    /** All three: the size on top of the screen. */
    val total: FilesTally get() = chats + kept + cache

    /** The files on the phone the screen counts: the cache is not a file of anyone's. */
    val files: ULong get() = chats.files + kept.files
}

/** The parts of [usage], the core's count, and [temp], the app's temporary files. */
internal fun storageParts(usage: FilesUsage, temp: FilesTally) = StorageParts(
    chats = usage.received + usage.sent,
    kept = usage.pinned + usage.noted,
    cache = usage.partial + temp,
)

internal operator fun FilesTally.plus(other: FilesTally) = FilesTally(bytes + other.bytes, files + other.files)

/** What deleting the files of [this] chat takes: its received and sent files. */
internal val ChatFilesUsage.deletable: FilesTally get() = received + sent

/** The chats with files to delete, largest first. */
internal fun chatsWithFiles(usage: FilesUsage): List<ChatFilesUsage> =
    usage.chats.filter { it.deletable.files > 0uL }.sortedByDescending { it.deletable.bytes }

/**
 * The clear for the kinds ticked in the delete sheet: received, sent or
 * both; `null` with neither, when the sheet's button does nothing.
 */
internal fun chatFilesScope(received: Boolean, sent: Boolean): FilesClearScope? = when {
    received && sent -> FilesClearScope.CHAT_FILES
    received -> FilesClearScope.RECEIVED
    sent -> FilesClearScope.SENT
    else -> null
}
