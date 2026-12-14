// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import android.content.Intent
import android.content.pm.PackageInstaller
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.security.DekHold
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import uniffi.min_ffi.FfiException
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream

/**
 * TASK-420 (b): a received APK goes from the sealed store straight into a
 * `PackageInstaller` session; the key stays open for the write and only for it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ApkInstallTest {

    private val payload = ByteArray(BLOCK * 2 + 123) { (it * 31).toByte() }
    private val file = ApkFile("me", "ab", "app.apk", payload.size.toLong())
    private val sessions = FakeSessions()
    private var locks = 0
    private var canInstall = true
    private val reads = mutableListOf<Pair<Long, Long>>()

    /** Reads, and what the session had already received when each was made. */
    private val sessionBytesAtRead = mutableListOf<Int>()
    private var failAt: Long? = null
    private var gate: CompletableDeferred<Unit>? = null

    private fun TestScope.install(hold: DekHold = DekHold(backgroundScope) { locks++ }) = ApkInstall(
        scope = backgroundScope,
        canInstall = { canInstall },
        sessions = sessions,
        read = { _, offset, len ->
            reads += offset to len
            sessionBytesAtRead += sessions.last?.out?.size() ?: 0
            gate?.await()
            if (failAt == offset) throw FfiException.DekLocked("device DEK is locked")
            payload.copyOfRange(offset.toInt(), (offset + len).toInt())
        },
        hold = hold,
        awaitUnlock = {},
        blockBytes = BLOCK.toLong(),
    ).also { this@ApkInstallTest.hold = hold }

    private lateinit var hold: DekHold

    @Test
    fun the_apk_is_streamed_into_the_session_block_by_block() = runTest {
        val install = install()
        install.start(file)
        runCurrent()

        val session = sessions.last!!
        assertArrayEquals("every byte reaches the installer", payload, session.out.toByteArray())
        assertTrue("committed", session.committed)
        assertEquals(listOf(0L to 1024L, 1024L to 1024L, 2048L to 123L), reads)
        assertEquals(
            "each block is in the session before the next is read: nothing is buffered whole",
            listOf(0, BLOCK, BLOCK * 2),
            sessionBytesAtRead,
        )
        assertEquals(ApkInstallState.Writing(file, payload.size.toLong()), install.state.value)
    }

    @Test
    fun nothing_lands_on_disk_while_streaming() = runTest {
        val app = ApplicationProvider.getApplicationContext<Application>()
        val dirs = listOfNotNull(app.filesDir, app.cacheDir, app.externalCacheDir, app.getExternalFilesDir(null))
        fun count() = dirs.sumOf { d -> d.walkTopDown().count { it.isFile } }
        val before = count()
        // Control: the counter sees a file written where a copy would go.
        File(app.cacheDir, "control.apk").writeBytes(byteArrayOf(1))
        assertEquals("the detector sees a copy", before + 1, count())
        File(app.cacheDir, "control.apk").delete()

        install().start(file)
        runCurrent()

        assertTrue(sessions.last!!.committed)
        assertEquals("no plaintext copy beside the session", before, count())
    }

    @Test
    fun the_key_stays_open_through_backgrounding_and_locks_on_success() = runTest {
        gate = CompletableDeferred()
        val install = install()
        install.start(file)
        runCurrent()
        hold.lockOrDefer() // Home mid-write
        assertEquals("the key stays open for the write", 0, locks)
        gate!!.complete(Unit)
        runCurrent()
        assertTrue(sessions.last!!.committed)
        assertEquals("the owed lock is done once the write ends", 1, locks)
    }

    @Test
    fun control_after_the_write_backgrounding_locks_at_once() = runTest {
        gate = CompletableDeferred()
        val install = install()
        install.start(file)
        runCurrent()
        gate!!.complete(Unit)
        runCurrent()
        // The write is over, so nothing holds the key any more.
        hold.lockOrDefer()
        assertEquals(1, locks)
    }

    @Test
    fun a_failed_read_abandons_the_session_says_why_and_locks() = runTest {
        failAt = BLOCK.toLong()
        gate = CompletableDeferred()
        val install = install()
        install.start(file)
        runCurrent()
        hold.lockOrDefer()
        gate!!.complete(Unit)
        runCurrent()

        val session = sessions.last!!
        assertTrue("abandoned", session.abandoned)
        assertTrue("never committed", !session.committed)
        assertEquals(ApkInstallState.Failed(ApkInstallFailure.LOCKED, "device DEK is locked"), install.state.value)
        assertEquals("the owed lock is done on failure too", 1, locks)
    }

    @Test
    fun cancel_abandons_the_session_clears_the_state_and_locks() = runTest {
        gate = CompletableDeferred()
        val install = install()
        install.start(file)
        runCurrent()
        hold.lockOrDefer()
        install.cancel()
        runCurrent()

        val session = sessions.last!!
        assertTrue("abandoned", session.abandoned)
        assertTrue("never committed", !session.committed)
        assertNull(install.state.value)
        assertEquals("the owed lock is done on cancel too", 1, locks)
    }

    @Test
    fun without_the_permission_nothing_is_read_until_it_is_given() = runTest {
        canInstall = false
        val install = install()
        install.start(file)
        runCurrent()
        assertEquals(ApkInstallState.NeedsPermission(file, refused = false), install.state.value)
        assertTrue("no session opened", sessions.opened.isEmpty())

        // Back from the settings without the switch: the dialog says so.
        install.openedSettings()
        install.onResumed()
        runCurrent()
        assertEquals(ApkInstallState.NeedsPermission(file, refused = true), install.state.value)
        assertTrue("still nothing read", reads.isEmpty())

        // Back again with the switch on: the install goes on by itself.
        canInstall = true
        install.onResumed()
        runCurrent()
        assertTrue(sessions.last!!.committed)
    }

    @Test
    fun a_refusal_dismissed_reads_nothing() = runTest {
        canInstall = false
        val install = install()
        install.start(file)
        install.dismiss()
        install.onResumed()
        runCurrent()
        assertNull(install.state.value)
        assertTrue(reads.isEmpty())
        assertTrue(sessions.opened.isEmpty())
    }

    @Test
    fun installer_statuses_map_to_what_the_user_sees() = runTest {
        val install = install()
        val confirm = Intent("confirm")
        install.onStatus(PackageInstaller.STATUS_PENDING_USER_ACTION, null, confirm)
        assertEquals(ApkInstallState.Confirm(confirm), install.state.value)
        install.confirmLaunched()
        assertNull(install.state.value)

        install.onStatus(PackageInstaller.STATUS_SUCCESS, null, null)
        assertEquals(ApkInstallState.Installed, install.state.value)

        install.onStatus(PackageInstaller.STATUS_FAILURE_ABORTED, null, null)
        assertNull("the user said no in the system dialog: nothing to report", install.state.value)

        install.onStatus(PackageInstaller.STATUS_FAILURE_CONFLICT, "sig", null)
        assertEquals(ApkInstallState.Failed(ApkInstallFailure.CONFLICT, "sig"), install.state.value)
        install.onStatus(PackageInstaller.STATUS_FAILURE_INVALID, null, null)
        assertEquals(ApkInstallState.Failed(ApkInstallFailure.INVALID, null), install.state.value)
        install.onStatus(PackageInstaller.STATUS_FAILURE_STORAGE, null, null)
        assertEquals(ApkInstallState.Failed(ApkInstallFailure.STORAGE, null), install.state.value)
        install.onStatus(PackageInstaller.STATUS_FAILURE_INCOMPATIBLE, null, null)
        assertEquals(ApkInstallState.Failed(ApkInstallFailure.INCOMPATIBLE, null), install.state.value)
        install.onStatus(PackageInstaller.STATUS_FAILURE_BLOCKED, "policy", null)
        assertEquals(ApkInstallState.Failed(ApkInstallFailure.INSTALLER, "policy"), install.state.value)
    }

    /**
     * TASK-641 (10, the rest): the sender states the type, and may call an
     * app `photo.jpg` with the APK type. «Open» on it must not install: the
     * chat shows the name, not the type. Nor may it go out with the APK type
     * to another app, where the system installer would take it. A file
     * named `.apk` is the control, whatever type it came with.
     */
    @Test
    fun an_apk_type_under_another_name_is_not_installed() {
        assertTrue("photo.jpg of the APK type is not installed", !isApk("photo.jpg"))
        assertEquals("nor handed out as an APK", "application/octet-stream", handOutMime("photo.jpg", APK_MIME))
        assertEquals(
            "in any spelling of the type",
            "application/octet-stream",
            handOutMime("photo.jpg", "Application/Vnd.Android.Package-Archive; x=1"),
        )
        assertEquals("control: a named .apk is installed", true, isApk("Yasno-1.12.apk"))
        assertEquals("control: other types keep theirs", "image/jpeg", handOutMime("photo.jpg", "image/jpeg"))
    }

    @Test
    fun only_apks_take_this_path() {
        assertTrue(isApk("Yasno-1.12.APK"))
        assertTrue("control: other types keep their app", !isApk("note.txt"))
        assertTrue(!isApk("photo.png"))
    }

    private class FakeSession : InstallSession {
        val out = ByteArrayOutputStream()
        var committed = false
        var abandoned = false

        override suspend fun write(sink: suspend (OutputStream) -> Unit) = sink(out)

        override fun commit() {
            committed = true
        }

        override fun abandon() {
            abandoned = true
        }
    }

    private class FakeSessions : InstallSessions {
        val opened = mutableListOf<FakeSession>()
        val last get() = opened.lastOrNull()

        override fun open(size: Long): InstallSession = FakeSession().also { opened += it }
    }

    private companion object {
        const val BLOCK = 1024
    }
}
