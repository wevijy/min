// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uniffi.min_ffi.ChatFilesUsage
import uniffi.min_ffi.FilesClearScope
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.FilesUsage
import java.io.File

/**
 * TASK-813, the app's half of "Data and storage": what the screen shows as
 * cache is what "Clear cache" frees (the core's downloads stopped half-way
 * plus the app's temporary files), the files of chats are apart from it,
 * and the delete sheet runs the clear for the kinds ticked. The core's half
 * is `min-ffi` `api_files_tests`.
 */
class StoragePartsTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun t(bytes: Long, files: Int) = FilesTally(bytes.toULong(), files.toULong())

    private val zero = t(0, 0)

    private fun chat(peer: String, received: FilesTally, sent: FilesTally, pinned: FilesTally = zero) =
        ChatFilesUsage(peerHashHex = peer, held = received + sent + pinned, pinned = pinned, received = received, sent = sent)

    /** One of each the core counts, every size distinct so a mix-up shows. */
    private val usage = FilesUsage(
        held = t(1_000 + 300 + 50 + 7, 4),
        pinned = t(50, 1),
        noted = t(7, 1),
        received = t(1_000, 1),
        sent = t(300, 1),
        partial = t(4_321, 1),
        chats = listOf(
            chat("aa", received = zero, sent = t(300, 1), pinned = t(50, 1)),
            chat("bb", received = t(1_000, 1), sent = zero),
            chat("cc", received = zero, sent = zero),
        ),
    )

    /**
     * AC #4, the app's half: the cache on the screen is the core's partial
     * downloads and the app's temporary files, and neither the files of
     * chats nor what is kept here. Before TASK-813 the screen showed
     * held − pinned, which is the files of chats and the notes.
     */
    @Test
    fun the_cache_shown_is_partial_downloads_and_temp_files() {
        val temp = t(46, 3)
        val parts = storageParts(usage, temp)

        assertEquals(t(4_321 + 46, 4), parts.cache)
        assertEquals("the files of chats", t(1_300, 2), parts.chats)
        assertEquals("waiting and notes", t(57, 2), parts.kept)
        assertEquals("the three parts add up", t(1_300 + 57 + 4_367, 8), parts.total)
        assertEquals("the files counted are people's, not the cache's", 4uL, parts.files)
    }

    /**
     * AC #4: the temporary files counted are the ones the clear takes, file
     * for file; a copy a running send still reads is in neither.
     */
    @Test
    fun temp_files_counted_are_the_ones_cleared() {
        val dir = tmp.newFolder("cache")
        File(dir, "voice_1.m4a").writeBytes(ByteArray(40))
        File(dir, "backups").mkdirs()
        File(dir, "backups/min-backup.bin").writeBytes(ByteArray(6))
        val sending = OutgoingCopy(File(dir, OutgoingCopy.DIR), ByteArray(1_000))
        val live = sending.file()

        val shown = TempFiles.size(dir)
        val freed = TempFiles.clear(dir)

        assertEquals(t(46, 2), shown)
        assertEquals(shown, freed)
        assertEquals(t(0, 0), TempFiles.size(dir))
        assertTrue("a copy a send reads stays", live.exists())
        sending.deleteWhenDone(null)
    }

    /** AC #6, the wiring: the sheet runs the clear of the kinds ticked, and none with neither. */
    @Test
    fun the_sheet_deletes_the_kinds_ticked() {
        assertEquals(FilesClearScope.CHAT_FILES, chatFilesScope(received = true, sent = true))
        assertEquals(FilesClearScope.RECEIVED, chatFilesScope(received = true, sent = false))
        assertEquals(FilesClearScope.SENT, chatFilesScope(received = false, sent = true))
        assertEquals(null, chatFilesScope(received = false, sent = false))
    }

    /** The chats listed are those with files to delete, largest first. */
    @Test
    fun chats_with_files_to_delete_largest_first() {
        assertEquals(listOf("bb", "aa"), chatsWithFiles(usage).map { it.peerHashHex })
    }
}
