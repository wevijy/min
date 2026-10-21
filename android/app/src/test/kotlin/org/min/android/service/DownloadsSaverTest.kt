// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.security.DekHold
import uniffi.min_ffi.FfiException

/**
 * TASK-447: "Save to Downloads" of a big video took longer than the chat
 * stayed open. The copy ran in the chat's `rememberCoroutineScope`, so
 * leaving the chat cancelled it (`ForgottenCoroutineScopeException`, Redmi
 * log 2026-10-21) and the half-written copy was removed. The copy must
 * outlive the screen that asked for it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DownloadsSaverTest {

    /** Blocks of the item written so far, and what the saver reported. */
    private val written = mutableListOf<Long>()
    private val reported = mutableListOf<Boolean>()

    /** The second block waits here: the user leaves the chat meanwhile. */
    private val gate = CompletableDeferred<Unit>()

    private val item = ExportItem("clip.mp4", "video/mp4", size = BLOCKS * BLOCK) { offset, len ->
        if (offset == BLOCK) gate.await()
        ByteArray(len)
    }

    /** The copy loop of `FileActions.copyToDownloads`, into a list. */
    private suspend fun write(item: ExportItem) {
        var at = 0L
        while (at < item.size) {
            item.read(at, BLOCK.toInt())
            written += at
            at += BLOCK
        }
    }

    /** A scope on the test's clock: the chat's, or the app's. */
    private fun TestScope.scope() = CoroutineScope(Job() + StandardTestDispatcher(testScheduler))

    @Test
    fun leaving_the_screen_mid_copy_does_not_cut_the_copy() = runTest {
        val screen = scope()
        val saver = DownloadsSaver(scope(), ::write) { reported += it }
        // The tap, as the chat makes it.
        screen.launch { saver.save { item } }
        runCurrent()
        assertEquals("the copy has started and waits on the second block", listOf(0L), written)
        screen.cancel()
        gate.complete(Unit)
        advanceUntilIdle()
        assertEquals("every block written", (0 until BLOCKS).map { it * BLOCK }, written)
        assertEquals("saved, and said so once", listOf(true), reported)
    }

    @Test
    fun control_a_copy_run_in_the_screen_scope_dies_with_the_screen() = runTest {
        // The old wiring: `pickScope.launch { files.saveToDownloads(id) }`.
        val screen = scope()
        screen.launch { write(item) }
        runCurrent()
        assertEquals(listOf(0L), written)
        screen.cancel()
        gate.complete(Unit)
        advanceUntilIdle()
        assertEquals("the instrument sees the cut: the copy stopped at block one", listOf(0L), written)
    }

    @Test
    fun a_failed_copy_is_reported_as_not_saved() = runTest {
        val saver = DownloadsSaver(scope(), { error("MediaStore refused the row") }) { reported += it }
        saver.save { item }
        advanceUntilIdle()
        assertEquals(listOf(false), reported)
    }

    @Test
    fun an_unknown_file_is_reported_as_not_saved() = runTest {
        val saver = DownloadsSaver(scope(), ::write) { reported += it }
        saver.save { null }
        advanceUntilIdle()
        assertEquals(emptyList<Long>(), written)
        assertEquals(listOf(false), reported)
    }

    /** TASK-443: the store's rule — a read fails once the key is locked. */
    private var locked = false
    private val sealedItem = ExportItem("clip.mp4", "video/mp4", size = BLOCKS * BLOCK) { offset, len ->
        if (offset == BLOCK) gate.await()
        if (locked) throw FfiException.DekLocked("device DEK is locked")
        ByteArray(len)
    }

    /** Home mid-copy: the ON_STOP hook asks the hold to lock. */
    private fun TestScope.saveThenBackground(sealed: Boolean): DekHold {
        val hold = DekHold(scope()) { locked = true }
        DownloadsSaver(scope(), ::write, hold) { reported += it }.save(sealed) { sealedItem }
        runCurrent()
        hold.lockOrDefer()
        gate.complete(Unit)
        return hold
    }

    @Test
    fun going_to_the_background_mid_copy_does_not_cut_a_sealed_file() = runTest {
        saveThenBackground(sealed = true)
        runCurrent()
        assertEquals("every block written", (0 until BLOCKS).map { it * BLOCK }, written)
        assertEquals(listOf(true), reported)
        assertEquals("the lock owed to the background is done when the copy ends", true, locked)
    }

    @Test
    fun control_without_the_hold_the_background_lock_cuts_the_copy() = runTest {
        saveThenBackground(sealed = false)
        runCurrent()
        assertEquals("the instrument sees the cut", listOf(0L), written)
        assertEquals(listOf(false), reported)
    }

    private companion object {
        const val BLOCK = 1024L
        const val BLOCKS = 3
    }
}
