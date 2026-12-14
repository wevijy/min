// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Intent
import android.content.pm.PackageInstaller
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.min.android.security.DekHold
import timber.log.Timber
import uniffi.min_ffi.FfiException
import java.io.IOException
import java.io.OutputStream

/** The MIME type Android gives an APK. */
const val APK_MIME = "application/vnd.android.package-archive"

/**
 * A received file is installed by Min, not handed to another app. TASK-641:
 * by its name, which the chat shows, not by the type the sender stated: an
 * app sent as `photo.jpg` with the APK type is not offered for install.
 */
fun isApk(name: String): Boolean = name.endsWith(".apk", ignoreCase = true)

/**
 * TASK-641: the type a file leaves Min with, on every way out: "Open" (the
 * intent and `FileProxyProvider.getType`), "Share" and "Save to Downloads".
 * A file whose name is not `.apk` ([isApk]) but whose stated type is the
 * APK one goes out as plain bytes, or the system installer would take it.
 */
fun handOutMime(name: String, mime: String): String =
    if (!isApk(name) && Intent.normalizeMimeType(mime) == APK_MIME) OCTET_STREAM else mime

private const val OCTET_STREAM = "application/octet-stream"

/** The received APK being installed. */
data class ApkFile(val identity: String, val fileIdHex: String, val name: String, val size: Long)

/** Why an install did not happen, in words the dialog can say. */
enum class ApkInstallFailure {
    /** Min stayed in the background past the hold, and the key locked. */
    LOCKED,

    /** The sealed file could not be read. */
    READ,

    /** Writing into the installer failed (space, I/O). */
    WRITE,

    /** Signed by someone else than the installed app. */
    CONFLICT,

    /** Not an app, or damaged. */
    INVALID,

    /** No room for the app. */
    STORAGE,

    /** Not for this device. */
    INCOMPATIBLE,

    /** Any other refusal of the system installer. */
    INSTALLER,
}

/** What the install dialog shows; `null` in [ApkInstall.state] shows nothing. */
sealed interface ApkInstallState {
    /** "Install unknown apps" is off for Min; [refused] once the user came back without it. */
    data class NeedsPermission(val file: ApkFile, val refused: Boolean) : ApkInstallState

    /** [written] of `file.size` bytes are in the installer. */
    data class Writing(val file: ApkFile, val written: Long) : ApkInstallState

    /** The system asks the user to confirm; the UI launches [intent]. */
    data class Confirm(val intent: Intent) : ApkInstallState

    data object Installed : ApkInstallState

    data class Failed(val reason: ApkInstallFailure, val detail: String?) : ApkInstallState
}

/** One `PackageInstaller` session, behind a seam for the tests. */
interface InstallSession {
    /** Stream the APK into the session; the stream is flushed to the installer after [sink]. */
    suspend fun write(sink: suspend (OutputStream) -> Unit)

    /** Hand the session to the installer; the answer comes to [ApkInstall.onStatus]. */
    fun commit()

    fun abandon()
}

/** Opens [InstallSession]s. */
fun interface InstallSessions {
    fun open(size: Long): InstallSession
}

/**
 * TASK-420 (b), the decision of 2026-10-20: a received APK is
 * installed by Min itself. The decrypted bytes go from the sealed store
 * straight into a `PackageInstaller` session, a block at a time, and no
 * plaintext copy lands on disk. The device key is held open for the write
 * only ([DekHold]); leaving Min mid-write no longer breaks it.
 *
 * The first time, "install unknown apps" is off for Min: the dialog sends the
 * user to the system switch, and the install goes on when they come back
 * with it on ([onResumed]).
 */
class ApkInstall(
    private val scope: CoroutineScope,
    private val canInstall: () -> Boolean,
    private val sessions: InstallSessions,
    private val read: suspend (ApkFile, Long, Long) -> ByteArray,
    private val hold: DekHold,
    private val awaitUnlock: suspend () -> Unit,
    private val blockBytes: Long = BLOCK_BYTES,
) {
    private val _state = MutableStateFlow<ApkInstallState?>(null)
    val state: StateFlow<ApkInstallState?> = _state.asStateFlow()

    private var job: Job? = null

    /** The tap on "Open" of a received APK. */
    fun start(file: ApkFile) {
        if (_state.value is ApkInstallState.Writing) return
        if (canInstall()) write(file) else _state.value = ApkInstallState.NeedsPermission(file, refused = false)
    }

    /** The user left for the system switch. */
    fun openedSettings() {
        val asking = _state.value as? ApkInstallState.NeedsPermission ?: return
        _state.value = asking.copy(refused = true)
    }

    /** The UI is on screen again: go on if the switch is now on. */
    fun onResumed() {
        val asking = _state.value as? ApkInstallState.NeedsPermission ?: return
        if (canInstall()) write(asking.file)
    }

    /** The cross on the progress: the session is abandoned. */
    fun cancel() {
        val running = job
        if (running != null && running.isActive) running.cancel() else _state.value = null
    }

    /** The dialog is closed. */
    fun dismiss() {
        if (_state.value !is ApkInstallState.Writing) _state.value = null
    }

    /** The system confirmation was launched. */
    fun confirmLaunched() {
        if (_state.value is ApkInstallState.Confirm) _state.value = null
    }

    /** The installer's answer to [InstallSession.commit] (`ApkInstallReceiver`). */
    fun onStatus(status: Int, message: String?, confirm: Intent?) {
        Timber.i("apk install status %d", status)
        _state.value = when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION ->
                confirm?.let { ApkInstallState.Confirm(it) }
                    ?: ApkInstallState.Failed(ApkInstallFailure.INSTALLER, message)
            PackageInstaller.STATUS_SUCCESS -> ApkInstallState.Installed
            PackageInstaller.STATUS_FAILURE_ABORTED -> null
            else -> ApkInstallState.Failed(failureOf(status), message)
        }
    }

    private fun write(file: ApkFile) {
        _state.value = ApkInstallState.Writing(file, 0)
        job = scope.launch {
            awaitUnlock()
            val lease = hold.acquire(HOLD_LIMIT_MS)
            var session: InstallSession? = null
            try {
                session = sessions.open(file.size)
                session.write { out -> copy(file, out) }
                session.commit()
            } catch (e: CancellationException) {
                session?.abandon()
                _state.value = null
                throw e
            } catch (e: Exception) {
                Timber.w(e, "apk install write failed")
                session?.abandon()
                _state.value = ApkInstallState.Failed(failureOf(e), e.message)
            } finally {
                lease.release()
            }
        }
    }

    private suspend fun copy(file: ApkFile, out: OutputStream) {
        var at = 0L
        while (at < file.size) {
            currentCoroutineContext().ensureActive()
            val bytes = read(file, at, minOf(blockBytes, file.size - at))
            if (bytes.isEmpty()) throw IOException("short read at $at of ${file.size}")
            out.write(bytes)
            at += bytes.size
            _state.value = ApkInstallState.Writing(file, at)
        }
    }

    private companion object {
        /** One core read per block: 1 MiB, as for "Save". */
        const val BLOCK_BYTES = 1L shl 20

        /**
         * The longest the key stays open for one write. 100 MB took 27 s on
         * a loaded emulator (3.7 MB/s, 2026-10-20); five minutes covers an
         * APK of any real size several times over.
         */
        const val HOLD_LIMIT_MS = 5L * 60 * 1000

        fun failureOf(e: Exception): ApkInstallFailure = when (e) {
            is FfiException.DekLocked -> ApkInstallFailure.LOCKED
            is FfiException -> ApkInstallFailure.READ
            else -> ApkInstallFailure.WRITE
        }

        fun failureOf(status: Int): ApkInstallFailure = when (status) {
            PackageInstaller.STATUS_FAILURE_CONFLICT -> ApkInstallFailure.CONFLICT
            PackageInstaller.STATUS_FAILURE_INVALID -> ApkInstallFailure.INVALID
            PackageInstaller.STATUS_FAILURE_STORAGE -> ApkInstallFailure.STORAGE
            PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> ApkInstallFailure.INCOMPATIBLE
            else -> ApkInstallFailure.INSTALLER
        }
    }
}
