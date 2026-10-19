// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test
import uniffi.min_ffi.FilePull
import uniffi.min_ffi.FilePullState
import uniffi.min_ffi.FileRefusal
import uniffi.min_ffi.FileTransferStatus

/** TASK-334: what a file bubble shows, from history and from live events. */
class FileTransferReducerTest {

    @Test
    fun history_maps_every_stored_state() {
        assertEquals(FileLive(FilePhase.WHOLE), FileTransferReducer.fromPull(null))
        val expected = mapOf(
            FilePullState.OFFERED to FilePhase.DOWNLOADING,
            FilePullState.DOWNLOADING to FilePhase.DOWNLOADING,
            FilePullState.ASK_TO_DOWNLOAD to FilePhase.ASK,
            FilePullState.ASK_SLOW to FilePhase.ASK_SLOW,
            FilePullState.DONE to FilePhase.DONE,
            FilePullState.REFUSED to FilePhase.REFUSED,
        )
        assertEquals("every state is mapped", FilePullState.entries.toSet(), expected.keys)
        for ((state, phase) in expected) {
            assertEquals(state.name, FileLive(phase, 4096), FileTransferReducer.fromPull(FilePull(state, 4096uL)))
        }
    }

    @Test
    fun a_pause_keeps_what_is_here_and_the_bytes_never_go_back() {
        var live = FileTransferReducer.onStatus(null, FileTransferStatus.Progress(1000uL, 9000uL, 60uL))
        assertEquals(FileLive(FilePhase.DOWNLOADING, 1000, 60), live)
        live = FileTransferReducer.onStatus(live, FileTransferStatus.AskToDownload)
        assertEquals("the pause shows how much is here", FileLive(FilePhase.ASK, 1000), live)
        live = FileTransferReducer.onStatus(live, FileTransferStatus.Progress(500uL, 9000uL, null))
        assertEquals("a late, smaller count does not shrink it", FileLive(FilePhase.DOWNLOADING, 1000), live)
        live = FileTransferReducer.onStatus(live, FileTransferStatus.AskSlow(7200uL))
        assertEquals(FileLive(FilePhase.ASK_SLOW, 1000, 7200), live)
        live = FileTransferReducer.onStatus(live, FileTransferStatus.Refused(FileRefusal.NOT_SERVED))
        assertEquals(FileLive(FilePhase.REFUSED, 1000, refusal = FileRefusal.NOT_SERVED), live)
        assertEquals(FileLive(FilePhase.DONE, 1000), FileTransferReducer.onStatus(live, FileTransferStatus.Done))
    }

    /** TASK-420: a failed try keeps the download going and says when the next one is. */
    @Test
    fun a_failed_try_waits_with_the_bytes_kept_and_the_next_progress_clears_it() {
        val before = FileLive(FilePhase.DOWNLOADING, 1000, 60)
        var live = FileTransferReducer.onStatus(before, FileTransferStatus.Waiting(30uL))
        assertEquals(FileLive(FilePhase.DOWNLOADING, 1000, retryInSecs = 30), live)
        live = FileTransferReducer.onStatus(live, FileTransferStatus.Progress(2000uL, 9000uL, 40uL))
        assertEquals("a try that goes through drops the wait", FileLive(FilePhase.DOWNLOADING, 2000, 40), live)
    }

    /** TASK-338: a dropped file's bubble, from history. */
    @Test
    fun a_dropped_file_is_gone_when_mine_and_downloadable_again_when_a_peers() {
        assertEquals(FileLive(FilePhase.GONE), FileTransferReducer.fromStored(null, dropped = true))
        assertEquals(
            "a peer's file waits for the tap, marked as a second download",
            FileLive(FilePhase.ASK, dropped = true),
            FileTransferReducer.fromStored(FilePull(FilePullState.ASK_TO_DOWNLOAD, 0uL), dropped = true),
        )
        assertEquals(FileLive(FilePhase.WHOLE), FileTransferReducer.fromStored(null, dropped = false))
    }

    /** TASK-338: once the download starts again the bubble is a download like any. */
    @Test
    fun a_live_event_clears_the_dropped_mark() {
        val stored = FileTransferReducer.fromStored(FilePull(FilePullState.ASK_TO_DOWNLOAD, 0uL), dropped = true)
        val live = FileTransferReducer.onStatus(stored, FileTransferStatus.Progress(10uL, 100uL, null))
        assertEquals(FileLive(FilePhase.DOWNLOADING, 10), live)
    }

    /** TASK-338: a clear drops the live "done" entries, which no longer hold; downloads stay. */
    @Test
    fun a_clear_forgets_finished_downloads_only() {
        val before = mapOf(
            "a" to FileLive(FilePhase.DONE, 100),
            "b" to FileLive(FilePhase.DOWNLOADING, 50),
            "c" to FileLive(FilePhase.ASK, 20),
        )
        assertEquals(before - "a", FileTransferReducer.afterClear(before))
    }
}
