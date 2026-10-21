// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.net.Uri
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.security.DekHold
import org.robolectric.RobolectricTestRunner
import uniffi.min_ffi.FfiException

/**
 * TASK-443: "Share" of a video into Telegram gave "unavailable attachment".
 * Emulator, 2026-10-21: Messaging, the receiver, read the shared URI 32 s
 * after the tap, when Min had gone to the background and SEC-9 had locked
 * the key; every read failed `FfiException$DekLocked` (`FileProxyProvider`
 * answered EIO) and Messaging dropped the attachment ("Error while copying
 * content"). The same happens on the phones (`DekLocked` x12, Redmi log).
 *
 * The core here is a fake with the real rule: a read fails once the key is
 * locked. The lock is a real [DekHold], called the way the ON_STOP hook does.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class SealedFileHandOutTest {

    private var locked = false
    private val item = ExportItem("clip.mp4", "video/mp4", size = 16) { _, len ->
        if (locked) throw FfiException.DekLocked("device DEK is locked")
        ByteArray(len)
    }
    private val minted = Uri.parse("content://org.min.android.files/token/clip.mp4")

    private fun TestScope.hold() = DekHold(backgroundScope) { locked = true }

    /** The receiver's read: whether it got the bytes. */
    private suspend fun receiverReads(): Boolean = runCatching { item.read(0, 16) }.isSuccess

    @Test
    fun control_without_the_hold_a_read_after_backgrounding_fails() = runTest {
        val hold = hold()
        // The tap hands out the URI as before the fix, then Min goes to the background.
        hold.lockOrDefer()
        advanceTimeBy(RECEIVER_READS_AFTER_MS)
        assertTrue("the key is locked", locked)
        assertEquals("the receiver's read fails: the field defect", false, receiverReads())
    }

    @Test
    fun a_handed_out_file_stays_readable_in_the_background() = runTest {
        val hold = hold()
        val uri = SealedFileHandOut(hold) { minted }.uriFor(item)
        assertEquals(minted, uri)
        hold.lockOrDefer()
        advanceTimeBy(RECEIVER_READS_AFTER_MS)
        assertEquals("the receiver reads the whole file", true, receiverReads())
    }

    @Test
    fun the_key_locks_once_the_hold_runs_out() = runTest {
        val hold = hold()
        SealedFileHandOut(hold) { minted }.uriFor(item)
        hold.lockOrDefer()
        advanceTimeBy(SealedFileHandOut.HOLD_MS - 1)
        runCurrent()
        assertEquals("still open just before the limit", false, locked)
        advanceTimeBy(2)
        runCurrent()
        assertEquals("locked at the limit: the key never stays open longer", true, locked)
        assertEquals(false, receiverReads())
    }

    @Test
    fun in_the_foreground_the_hold_locks_nothing() = runTest {
        val hold = hold()
        SealedFileHandOut(hold) { minted }.uriFor(item)
        advanceTimeBy(SealedFileHandOut.HOLD_MS + 1)
        runCurrent()
        assertEquals("no lock was owed, so none is done", false, locked)
    }

    private companion object {
        /** Tap to read, measured on the emulator into Messaging (2026-10-21). */
        const val RECEIVER_READS_AFTER_MS = 32_000L
    }
}
