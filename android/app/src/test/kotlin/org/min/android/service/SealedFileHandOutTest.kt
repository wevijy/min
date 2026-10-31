// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.net.Uri
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.media.FileProxyProvider
import org.min.android.security.DekHold
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FfiException

/**
 * TASK-443: "Share" of a video into Telegram gave "unavailable attachment".
 * Emulator, 2026-10-21: Messaging, the receiver, read the shared URI 32 s
 * after the tap, when Min had gone to the background and SEC-9 had locked
 * the key; every read failed `FfiException$DekLocked` (`FileProxyProvider`
 * answered EIO) and Messaging dropped the attachment ("Error while copying
 * content"). The same happens on the phones (`DekLocked` x12, Redmi log).
 *
 * The key is held for the receiver's reads, not for the hand-out: a short
 * wait for the first open, then as long as a descriptor is open. The core
 * here is a fake with the real rule (a read fails once the key is locked);
 * the lock is a real [DekHold], called the way the ON_STOP hook does; the
 * descriptor is the provider's own callback ([FileProxyProvider.reader]),
 * opened and closed the way the system does for the receiver.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class SealedFileHandOutTest {

    private var locked = false
    private val item = ExportItem("clip.mp4", "video/mp4", size = 16) { _, len ->
        if (locked) throw FfiException.DekLocked("device DEK is locked")
        ByteArray(len)
    }

    @After
    fun forgetHandedOut() = FileProxyProvider.forgetAll()

    private fun TestScope.handOut(): Pair<DekHold, Uri> {
        val hold = DekHold(backgroundScope) { locked = true }
        val handOut = SealedFileHandOut(hold, { testScheduler.currentTime }) { item, grant ->
            FileProxyProvider.uriFor(RuntimeEnvironment.getApplication(), item, grant)
        }
        return hold to handOut.uriFor(item)
    }

    /** The system opens a descriptor of [uri] for the receiver. */
    private fun open(uri: Uri) = requireNotNull(FileProxyProvider.reader(uri))

    /** One read through the descriptor: whether it got the bytes. */
    private fun FileProxyProvider.Reader.reads(): Boolean =
        runCatching { onRead(0, 16, ByteArray(16)) }.isSuccess

    private fun TestScope.advance(ms: Long) {
        advanceTimeBy(ms)
        runCurrent()
    }

    /**
     * TASK-492 (2): the hold on the key ended at [SealedFileHandOut.HOLD_MS],
     * but the URI itself kept serving: any app it was granted to could read
     * the file again whenever the key was unlocked, for the whole process.
     * Past the hold it serves nothing.
     */
    @Test
    fun a_sealed_file_uri_is_revoked_after_its_hold() = runTest {
        val (_, uri) = handOut()
        val first = FileProxyProvider.reader(uri)
        assertTrue("control: served within the hold", first != null)
        first?.onRelease()
        advance(SealedFileHandOut.HOLD_MS)
        assertEquals("past the hold the URI serves nothing", null, FileProxyProvider.reader(uri))
    }

    @Test
    fun control_without_the_hold_a_read_after_backgrounding_fails() = runTest {
        val hold = DekHold(backgroundScope) { locked = true }
        // The tap hands out the URI as before the fix, then Min goes to the background.
        hold.lockOrDefer()
        advance(RECEIVER_OPENS_AFTER_MS)
        assertTrue("the key is locked", locked)
        assertEquals("the receiver's read fails: the field defect", false, runCatching { item.read(0, 16) }.isSuccess)
    }

    @Test
    fun a_receiver_that_opens_in_time_reads_in_the_background() = runTest {
        val (hold, uri) = handOut()
        hold.lockOrDefer()
        advance(RECEIVER_OPENS_AFTER_MS)
        assertEquals("the receiver reads the whole file", true, open(uri).reads())
    }

    @Test
    fun with_no_read_the_key_locks_once_the_wait_runs_out() = runTest {
        val (hold, _) = handOut()
        hold.lockOrDefer()
        advance(SealedFileHandOut.START_MS - 1)
        assertEquals("open just before the wait ends", false, locked)
        advance(2)
        assertEquals("a share nobody reads holds the key for the wait only", true, locked)
    }

    @Test
    fun a_read_past_the_wait_holds_the_key_while_the_descriptor_is_open() = runTest {
        val (hold, uri) = handOut()
        hold.lockOrDefer()
        advance(RECEIVER_OPENS_AFTER_MS)
        val pipe = open(uri)
        advance(2 * SealedFileHandOut.START_MS)
        assertEquals("the read outlives the wait", false, locked)
        assertEquals(true, pipe.reads())
    }

    @Test
    fun closing_the_descriptor_locks_once_the_reopen_wait_runs_out() = runTest {
        val (hold, uri) = handOut()
        hold.lockOrDefer()
        advance(RECEIVER_OPENS_AFTER_MS)
        val pipe = open(uri)
        assertEquals(true, pipe.reads())
        pipe.onRelease()
        advance(SealedFileHandOut.REOPEN_MS - 1)
        assertEquals("open just before the reopen wait ends", false, locked)
        advance(2)
        assertEquals("the reads are over, so is the hold", true, locked)
    }

    @Test
    fun a_second_open_within_the_reopen_wait_reads() = runTest {
        val (hold, uri) = handOut()
        hold.lockOrDefer()
        advance(RECEIVER_OPENS_AFTER_MS)
        // A probe (a preview), closed; then the copy.
        val probe = open(uri)
        assertEquals(true, probe.reads())
        probe.onRelease()
        advance(SealedFileHandOut.REOPEN_MS / 2)
        assertEquals("the key waits for the second open", false, locked)
        val copy = open(uri)
        assertEquals("the copy reads", true, copy.reads())
        advance(SealedFileHandOut.REOPEN_MS)
        assertEquals("the open copy holds the key past the wait", false, locked)
        assertEquals(true, copy.reads())
    }

    @Test
    fun the_reopen_wait_stops_at_the_bound() = runTest {
        val (hold, uri) = handOut()
        hold.lockOrDefer()
        val pipe = open(uri)
        advance(SealedFileHandOut.HOLD_MS - BOUND_LEFT_MS)
        pipe.onRelease()
        advance(BOUND_LEFT_MS - 1)
        assertEquals(false, locked)
        advance(2)
        assertEquals("locked at the bound, not a full reopen wait later", true, locked)
    }

    @Test
    fun an_open_descriptor_locks_at_the_bound_from_the_hand_out() = runTest {
        val (hold, uri) = handOut()
        hold.lockOrDefer()
        advance(RECEIVER_OPENS_AFTER_MS)
        val pipe = open(uri)
        advance(SealedFileHandOut.HOLD_MS - RECEIVER_OPENS_AFTER_MS - 1)
        assertEquals("still open just before the bound", false, locked)
        advance(2)
        assertEquals("locked at the bound: the key never stays open longer", true, locked)
        assertEquals(false, pipe.reads())
    }

    @Test
    fun forgetting_the_uri_ends_its_holds() = runTest {
        val (hold, uri) = handOut()
        open(uri)
        hold.lockOrDefer()
        assertEquals(false, locked)
        FileProxyProvider.forget(uri)
        runCurrent()
        assertEquals("a forgotten URI holds nothing", true, locked)
    }

    @Test
    fun forgetting_the_uri_ends_its_reopen_wait() = runTest {
        val (hold, uri) = handOut()
        open(uri).onRelease()
        hold.lockOrDefer()
        assertEquals("the reopen wait holds", false, locked)
        FileProxyProvider.forget(uri)
        runCurrent()
        assertEquals(true, locked)
    }

    @Test
    fun in_the_foreground_the_hold_locks_nothing() = runTest {
        val (_, uri) = handOut()
        open(uri).onRelease()
        advance(SealedFileHandOut.HOLD_MS + 1)
        assertEquals("no lock was owed, so none is done", false, locked)
    }

    private companion object {
        /** Tap to the receiver's open, measured on the emulator into Messaging (2026-10-21). */
        const val RECEIVER_OPENS_AFTER_MS = 32_000L

        /** Less than a reopen wait is left before the bound when the descriptor closes. */
        const val BOUND_LEFT_MS = 10_000L
    }
}
