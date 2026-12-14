// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Intent
import android.net.Uri
import android.provider.MediaStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.security.DekHold
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FfiException

/**
 * TASK-443, the decision of 2026-11-03: "Share" of a stored file no
 * longer hands the receiver a sealed file read through the key (which had to
 * stay open in the background for up to 90 s). It writes a plain copy into
 * `Download/Min/` and shares that copy; the key is not held for it.
 */
@RunWith(RobolectricTestRunner::class)
class PlainShareTest {

    private val app = RuntimeEnvironment.getApplication()
    private val media: FakeMediaStore = Robolectric.setupContentProvider(FakeMediaStore::class.java, MediaStore.AUTHORITY)
    private val holdScope = CoroutineScope(Dispatchers.Default + Job())

    @After
    fun stopTimers() = holdScope.cancel()

    private val bytes = ByteArray(5000) { (it * 7).toByte() }

    private fun item(name: String = "clip.mp4") = ExportItem(name, "video/mp4", bytes.size.toLong()) { offset, len ->
        bytes.copyOfRange(offset.toInt(), offset.toInt() + len)
    }

    private suspend fun share(item: ExportItem): Intent? = plainShareIntent(item) { MinDownloads.copy(app.contentResolver, it) }

    private fun Intent.stream(): Uri? = @Suppress("DEPRECATION") getParcelableExtra(Intent.EXTRA_STREAM)

    @Test
    fun shareWritesPlainCopyIntoDownloadsMin() = runBlocking {
        val intent = share(item())
        assertNotNull("shared", intent)
        intent!!
        val row = media.rows.values.single()
        assertEquals("Download/Min/", row.string(MediaStore.MediaColumns.RELATIVE_PATH))
        assertEquals("clip.mp4", row.string(MediaStore.MediaColumns.DISPLAY_NAME))
        assertEquals("video/mp4", row.string(MediaStore.MediaColumns.MIME_TYPE))
        assertEquals("published, so the receiver sees it", "0", row.string(MediaStore.MediaColumns.IS_PENDING))
        assertArrayEquals("the copy is the file, decrypted", bytes, row.bytes())

        assertEquals(Intent.ACTION_SEND, intent.action)
        assertEquals("video/mp4", intent.type)
        val uri = assertNotNullUri(intent.stream())
        assertEquals("the share points at the copy in Downloads", MediaStore.AUTHORITY, uri.authority)
        assertEquals(media.rows.keys.single(), android.content.ContentUris.parseId(uri))
        assertTrue(intent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
    }

    @Test
    fun aSecondShareOfTheSameNameKeepsTheFirstCopy() = runBlocking {
        val first = share(item())!!.stream()
        val firstBytes = media.rows.values.single().bytes()
        val second = share(item())!!.stream()
        assertNotEquals("a new row, not the old one overwritten", first, second)
        assertEquals(2, media.rows.size)
        assertArrayEquals("the first copy is untouched", firstBytes, media.rows.values.first().bytes())
    }

    /** The store's rule: a read fails once the key is locked. */
    @Volatile private var locked = false
    private val atSecondBlock = CompletableDeferred<Unit>()
    private val goOn = CompletableDeferred<Unit>()
    private val big = ExportItem("big.mp4", "video/mp4", 2 * MinDownloads.COPY_BLOCK + 1) { offset, len ->
        if (offset == MinDownloads.COPY_BLOCK) {
            atSecondBlock.complete(Unit)
            goOn.await()
        }
        if (locked) throw FfiException.DekLocked("device DEK is locked")
        ByteArray(len)
    }

    /** Home mid-copy: the ON_STOP hook asks the hold to lock. [held]: a lease is open, as the old hand-out kept. */
    private fun shareThenBackground(held: Boolean): Pair<Intent?, Boolean> = runBlocking {
        val hold = DekHold(holdScope) { locked = true }
        val lease = if (held) hold.acquire(SealedFileHandOut.HOLD_MS) else null
        val sharing = async(Dispatchers.Default) { share(big) }
        // Bounded: a share that never reads the second block fails here instead of hanging the run.
        withTimeout(WAIT_MS) { atSecondBlock.await() }
        hold.lockOrDefer()
        val lockedAtOnce = locked
        goOn.complete(Unit)
        val intent = withTimeout(WAIT_MS) { sharing.await() }
        lease?.release()
        intent to lockedAtOnce
    }

    @Test
    fun shareHoldsNoKeyInTheBackground() {
        val (intent, lockedAtOnce) = shareThenBackground(held = false)
        assertTrue("going to the background locks the key at once", lockedAtOnce)
        assertNull("nothing is shared", intent)
        assertEquals("the half-written copy is removed", 0, media.rows.size)
    }

    @Test
    fun control_a_held_key_would_let_the_copy_finish_in_the_background() {
        val (intent, lockedAtOnce) = shareThenBackground(held = true)
        assertFalse("the instrument sees a hold: the lock is put off", lockedAtOnce)
        assertNotNull(intent)
        assertEquals(1, media.rows.size)
    }

    /**
     * Source scan of `FileActions.shareIntent(fileIdHex)`: no sealed hand-out,
     * no provider, no key lease on the path. Live control: `openIntent`
     * (TASK-443 left it on the hand-out) does name `handOut`, so a scan that
     * reads nothing cannot pass.
     */
    @Test
    fun shareNeverHandsOutTheSealedFile() {
        val text = MainSourceTree.file("service/FileActions.kt").readText()
        val masked = MainSourceTree.masked(text)
        fun body(signature: String): String {
            val at = masked.indexOf(signature)
            assertTrue("no '$signature' in FileActions.kt — the probe is looking in the wrong place", at >= 0)
            val open = masked.indexOf('{', at)
            val close = MainSourceTree.matching(masked, open)
            assertTrue("no body for '$signature'", close > open)
            return masked.substring(open, close + 1)
        }
        val forbidden = listOf("handOut", "FileProxyProvider", "dekHold", "acquire(")
        val open = body("fun openIntent(fileIdHex: String)")
        assertTrue("control: the open path is read and names the hand-out", "handOut" in open)
        val share = body("fun shareIntent(fileIdHex: String)")
        val found = forbidden.filter { it in share }
        assertEquals("the share path holds no key and hands out no sealed file", emptyList<String>(), found)
        assertTrue("the share path writes the plain copy", "MinDownloads.copy" in share)
    }

    private fun assertNotNullUri(uri: Uri?): Uri {
        assertNotNull("the share carries a stream", uri)
        return uri!!
    }

    private companion object {
        /** Ample for a 2 MiB copy on a loaded machine; only a broken share waits this long. */
        const val WAIT_MS = 60_000L
    }
}
