// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.coroutine.launchFfi
import org.min.android.media.FileProxyProvider
import org.min.android.media.ImageAttachment
import org.min.android.media.LocalFrame
import org.min.android.media.LocalVideoFrames
import org.min.android.media.PlayableVideo
import org.min.android.media.isPictureFile
import org.min.android.media.isVideoFile
import org.min.android.media.localFrameOf
import timber.log.Timber
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.FileKind
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FileTransferStatus
import uniffi.min_ffi.FileUploadMode
import uniffi.min_ffi.FileUploadStatus
import uniffi.min_ffi.FilesClearScope
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.FilesUsage
import uniffi.min_ffi.NodeEvent

/**
 * TASK-334: files sent by reference, the bubble's side. Download, pause
 * and continue go to the node; open hands another app a virtual file
 * ([FileProxyProvider]); save, and since TASK-443 share, write a copy into
 * `Download/Min/`.
 * Every one of them is an explicit tap. Live progress lands in
 * [NodeUiState.fileTransfers] and [NodeUiState.filePeerProgress].
 */
class FileActions internal constructor(
    private val app: MinApp,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<NodeUiState>,
    /**
     * TASK-858: a clear freed something; the chats read the store again, so
     * a picture or voice note freed inside its message shows as freed in
     * a chat that is open now.
     */
    private val onFreed: () -> Unit = {},
) {
    /** Name, type, size and where the download stands; `null` when unknown. */
    suspend fun info(fileIdHex: String): FileMeta? {
        val identity = app.activeIdentity ?: return null
        return withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.fileInfo(identity, fileIdHex) }
                .onFailure { Timber.w(it, "fileInfo failed") }
                .getOrNull()
        }
    }

    /** The tap on "download", or "continue" on a slow one with [acceptSlow]. */
    fun download(fileIdHex: String, acceptSlow: Boolean = false) {
        scope.launchFfi("fileDownload") {
            try {
                app.nodeRepository.fileDownload(fileIdHex, acceptSlow)
            } catch (_: FfiException.NotRunning) {
                withContext(Dispatchers.Main) { app.notice(R.string.file_needs_network) }
            }
        }
    }

    /** The cross on a running download: it waits for the tap again. */
    fun pause(fileIdHex: String) {
        stopTransfer(
            "filePause",
            { s ->
                val paused = FileTransferReducer.onStatus(s.fileTransfers[fileIdHex], FileTransferStatus.AskToDownload)
                s.copy(fileTransfers = s.fileTransfers + (fileIdHex to paused))
            },
        ) { identity -> app.nodeRepository.filePause(identity, fileIdHex) }
    }

    /** TASK-336: the bubble's "upload to node" button. */
    fun upload(fileIdHex: String) {
        scope.launchFfi("fileUpload") {
            try {
                app.nodeRepository.fileUpload(fileIdHex)
            } catch (_: FfiException.NotRunning) {
                withContext(Dispatchers.Main) { app.notice(R.string.file_upload_needs_network) }
            }
        }
    }

    /** TASK-336: the cross on a running upload; the recipient pulls from this device. */
    fun cancelUpload(fileIdHex: String) {
        stopTransfer(
            "fileUploadCancel",
            { s -> s.copy(fileUploads = s.fileUploads + (fileIdHex to FileUploadStatus.Cancelled)) },
        ) { identity -> app.nodeRepository.fileUploadCancel(identity, fileIdHex) }
    }

    /**
     * TASK-502 (3): the cross on a transfer. With no node the core writes
     * the store and no event follows, so the bubble takes the state the
     * node's event would give it ([stopped]); a refusal (a locked key) is
     * said, not only logged.
     */
    private fun stopTransfer(
        label: String,
        stopped: (NodeUiState) -> NodeUiState,
        call: suspend (String) -> Unit,
    ) {
        val identity = app.activeIdentity ?: return
        scope.launch(Dispatchers.IO) {
            runCatching { call(identity) }
                .onSuccess { state.update(stopped) }
                .onFailure { e ->
                    Timber.tag(label).w(e, "FFI call failed")
                    state.update { it.copy(error = newerAppNotice(e, R.string.err_transfer_stop_failed)) }
                }
        }
    }

    /** TASK-336: uploads go only by the bubble's button. */
    fun uploadByHand(): Boolean = app.fileLimitsStore.limits.upload == FileUploadMode.BUTTON_ONLY

    /**
     * TASK-338: the space files take; `null` without an identity. TASK-518
     * (6): a failed read is [StorageRead.Failed], not "no files". TASK-813:
     * with the app's temporary files ([TempFiles]), the other half of the
     * cache.
     */
    suspend fun usage(): StorageRead? {
        val identity = app.activeIdentity ?: return null
        return withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.filesUsage(identity, app.fileLimitsStore.limits) }
                .onFailure { Timber.w(it, "filesUsage failed") }
                .fold({ StorageRead.Read(it, TempFiles.size(app.cacheDir)) }, { StorageRead.Failed })
        }
    }

    /**
     * TASK-338: free the files [scope] takes, in the chat with [peerHashHex]
     * or in every chat. The bubbles read the store again. `null` on failure.
     * TASK-813: [FilesClearScope.CACHE] takes the app's temporary files too,
     * once the core's part has gone. Step 2: with [kinds], only the files
     * of chats of those kinds.
     */
    suspend fun clear(scope: FilesClearScope, peerHashHex: String? = null, kinds: List<FileKind>? = null): FilesTally? {
        val identity = app.activeIdentity ?: return null
        val freed = withContext(Dispatchers.IO) {
            runCatching {
                val limits = app.fileLimitsStore.limits
                // TASK-813 step 2: the files of chats of some kinds only.
                val core = if (kinds != null) {
                    app.nodeRepository.filesClearKinds(identity, scope, kinds, peerHashHex, limits)
                } else {
                    app.nodeRepository.filesClear(identity, scope, peerHashHex, limits)
                }
                if (scope == FilesClearScope.CACHE) core + TempFiles.clear(app.cacheDir) else core
            }
                .onFailure { Timber.w(it, "filesClear failed") }
                .getOrNull()
        }
        state.update { s -> clearedState(s, freed) }
        if (freed != null && freed.files > 0uL) onFreed()
        return freed
    }

    /**
     * `ACTION_VIEW` of the file as a virtual file; `null` when unknown.
     * TASK-420 (b): an APK is installed by Min instead ([ApkInstall]), and
     * the answer is `null` too.
     */
    suspend fun openIntent(fileIdHex: String): Intent? {
        val identity = app.activeIdentity ?: return null
        val item = fileItem(fileIdHex) ?: return null
        if (isApk(item.name)) {
            app.apkInstall.start(ApkFile(identity, fileIdHex, item.name, item.size))
            return null
        }
        return fileViewIntent(handOut.uriFor(item), handOutMime(item.name, item.mime))
    }

    /**
     * TASK-335: the file for the in-app player, read from the core by range
     * on the player's loader thread; `null` unless it is a video.
     */
    suspend fun playable(fileIdHex: String): PlayableVideo? {
        val identity = app.activeIdentity ?: return null
        val meta = info(fileIdHex) ?: return null
        if (!isVideoFile(meta.name, meta.mime)) return null
        val repo = app.nodeRepository
        return PlayableVideo(fileIdHex, meta.mime, meta.size.toLong()) { offset, len ->
            runBlocking { repo.fileRead(identity, fileIdHex, offset.toULong(), len.toULong()) }
        }
    }

    /**
     * TASK-759: the frame a downloaded video's bubble draws, [edgePx] wide,
     * and its length, from the file itself ([localFrameOf]: one fenced parse
     * at a time, bounded in time, kept by [LocalVideoFrames]). TASK-763: a
     * video whose reference brought no preview (TASK-634) takes its length
     * from this parse too. `null` keeps the preview that came on the wire.
     */
    suspend fun localFrame(fileIdHex: String, edgePx: Int): LocalFrame? {
        // No account open: nothing is parsed, and nothing is remembered as failed.
        app.activeIdentity ?: return null
        return localFrameOf(fileIdHex, edgePx, ::playable)
    }

    /**
     * TASK-710: the bytes of a picture file that is here whole, for its
     * bubble and the in-app viewer; `null` unless it is a picture
     * ([isPictureFile]) of at most [ImageAttachment.MAX_SOURCE_BYTES] (the
     * picker's ceiling) that reads to its end.
     */
    suspend fun pictureBytes(fileIdHex: String): ByteArray? {
        val identity = app.activeIdentity ?: return null
        val meta = info(fileIdHex) ?: return null
        val size = meta.size.toLong()
        if (!isPictureFile(meta.mime) || size <= 0 || size > ImageAttachment.MAX_SOURCE_BYTES) return null
        // Off the caller's thread, the node read inside the job (TASK-566).
        return withContext(Dispatchers.IO) {
            val out = ByteArray(size.toInt())
            var at = 0
            try {
                while (at < out.size) {
                    val len = minOf(SAVE_BLOCK, (out.size - at).toLong())
                    val block = app.nodeRepository.fileRead(identity, fileIdHex, at.toULong(), len.toULong())
                    if (block.isEmpty()) return@withContext null
                    block.copyInto(out, at)
                    at += block.size
                }
            } catch (e: FfiException) {
                Timber.w(e, "picture file read failed")
                return@withContext null
            }
            out
        }
    }

    /**
     * TASK-443 (decided 2026-11-03): `ACTION_SEND` of a plain copy of the file
     * written into `Download/Min/` ([plainShareIntent]); the key is not held
     * for it. `null` when the file is unknown, or when the copy failed —
     * which is said. A copy that takes a while says so first.
     */
    suspend fun shareIntent(fileIdHex: String): Intent? {
        val item = fileItem(fileIdHex) ?: return null
        val slow = app.exportScope.launch {
            delay(SHARE_PREPARING_NOTICE_MS)
            app.notice(R.string.file_share_preparing)
        }
        val intent = try {
            plainShareIntent(item) { MinDownloads.copy(app.contentResolver, it) }
        } finally {
            slow.cancel()
        }
        if (intent == null) app.notice(R.string.file_share_failed)
        return intent
    }

    /** TASK-443: "Open in another app" hands out the sealed file, the key held while it is read. */
    private val handOut = SealedFileHandOut(app.dekHold, SystemClock::elapsedRealtime) { item, grant ->
        FileProxyProvider.uriFor(app, item, grant)
    }

    /**
     * TASK-445: `ACTION_SEND` of an inline picture ([pictureExport]) as a
     * virtual file served from the bytes in memory. Nothing is written; the
     * URI lets the bytes go after [PICTURE_URI_LIFETIME_MS].
     */
    fun shareIntent(picture: ExportItem): Intent {
        val uri = FileProxyProvider.uriFor(app, picture)
        app.exportScope.launch {
            delay(PICTURE_URI_LIFETIME_MS)
            FileProxyProvider.forget(uri)
        }
        return fileSendIntent(uri, handOutMime(picture.name, picture.mime))
    }

    /**
     * Save a copy into `Download/Min/` through MediaStore (no permission on
     * API 29+). Streamed a block at a time, never whole in memory; a
     * failed copy is removed. TASK-447: the copy runs in the app's scope,
     * not the screen's, and a toast says how it ended.
     */
    fun save(fileIdHex: String): Job = saver.save(sealed = true) { fileItem(fileIdHex) }

    /** TASK-445: an inline picture ([pictureExport]) the same way as a file. */
    fun save(picture: ExportItem): Job = saver.save { picture }

    private val saver = DownloadsSaver(app.exportScope, ::copyToDownloads, app.dekHold) { saved ->
        app.notice(if (saved) R.string.file_saved else R.string.file_not_saved)
    }

    /** The sealed file as the copy reads it; `null` when unknown. */
    private suspend fun fileItem(fileIdHex: String): ExportItem? {
        val identity = app.activeIdentity ?: return null
        val meta = info(fileIdHex) ?: return null
        val repo = app.nodeRepository
        return ExportItem(meta.name, meta.mime, meta.size.toLong()) { offset, len ->
            repo.fileRead(identity, fileIdHex, offset.toULong(), len.toULong())
        }
    }

    private suspend fun copyToDownloads(item: ExportItem) {
        MinDownloads.copy(app.contentResolver, item)
    }

    /** Live file events; `true` when the event was one. */
    fun onEvent(ev: NodeEvent): Boolean {
        when (ev) {
            is NodeEvent.FileTransfer -> state.update { s ->
                val next = FileTransferReducer.onStatus(s.fileTransfers[ev.fileIdHex], ev.status)
                s.copy(fileTransfers = s.fileTransfers + (ev.fileIdHex to next))
            }
            is NodeEvent.FilePeerProgress -> state.update { s ->
                val held = maxOf(s.filePeerProgress[ev.fileIdHex] ?: 0L, ev.received.toLong())
                s.copy(filePeerProgress = s.filePeerProgress + (ev.fileIdHex to held))
            }
            is NodeEvent.FileDownloadedByPeer -> state.update { s ->
                s.copy(filesPeerHas = s.filesPeerHas + ev.fileIdHex)
            }
            is NodeEvent.FileUpload -> state.update { s ->
                s.copy(fileUploads = s.fileUploads + (ev.fileIdHex to ev.status))
            }
            // TASK-492 (3): the keep-files period dropped files; as after a clear,
            // a live "downloaded" no longer holds and the bubbles read the store.
            is NodeEvent.FilesDropped -> state.update { s ->
                s.copy(
                    fileTransfers = FileTransferReducer.afterClear(s.fileTransfers),
                    filesEpoch = s.filesEpoch + 1,
                )
            }
            else -> return false
        }
        return true
    }

    private companion object {
        /**
         * TASK-445: how long a shared picture's URI serves its bytes. The
         * receiving app reads after the user picks where to send it — 32 s
         * on the emulator into Messaging (2026-10-21) — so minutes, not
         * seconds; the same bound as the install's key hold
         * (`ApkInstall.HOLD_LIMIT_MS`).
         */
        const val PICTURE_URI_LIFETIME_MS = 5L * 60 * 1000

        /**
         * TASK-443: a share copy still running after this says "Preparing";
         * a quicker one goes straight to the chooser without a flash. One
         * second, the bound past which an action wants feedback (`ux-ui`
         * states-and-feedback).
         */
        const val SHARE_PREPARING_NOTICE_MS = 1_000L

        /** One core read per block while reading a picture whole. */
        const val SAVE_BLOCK: Long = MinDownloads.COPY_BLOCK
    }
}

/**
 * TASK-518 (6): what reading the space files take gave. TASK-813: [temp]
 * is the app's temporary files, counted beside the core's [usage].
 */
sealed interface StorageRead {
    data class Read(val usage: FilesUsage, val temp: FilesTally = FilesTally(0uL, 0uL)) : StorageRead

    data object Failed : StorageRead
}

/**
 * TASK-518 (6): the storage section's headline when it is not a size: a
 * read still running (TASK-813), a read that failed, or nothing on the
 * phone. `null` when the screen names a size.
 */
@androidx.annotation.StringRes
internal fun storageNotice(read: StorageRead?): Int? = when (read) {
    null -> R.string.data_counting
    StorageRead.Failed -> R.string.data_usage_failed
    is StorageRead.Read -> if (storageParts(read.usage, read.temp).total.bytes == 0uL) R.string.data_nothing else null
}

/**
 * TASK-338: the state after a clear that freed [freed]: the live "done"
 * entries go and the bubbles read the store again. TASK-518 (6): a clear
 * that failed (`null`) freed nothing and changes nothing.
 */
internal fun clearedState(s: NodeUiState, freed: FilesTally?): NodeUiState =
    if (freed == null) {
        s
    } else {
        s.copy(
            fileTransfers = FileTransferReducer.afterClear(s.fileTransfers),
            filesEpoch = s.filesEpoch + 1,
        )
    }

/**
 * A short notice; chat screens show no `NodeUiState.error`. TASK-719 (design
 * audit №7): a Min snackbar ([org.min.android.ui.components.MinNotices]),
 * not a system toast; any thread.
 */
internal fun MinApp.notice(@androidx.annotation.StringRes text: Int) {
    org.min.android.ui.components.MinNotices.say(getString(text))
}

/** `ACTION_SEND` of the file at [uri]: the chosen app may read it, nothing more. */
internal fun fileSendIntent(uri: Uri, mime: String): Intent = Intent(Intent.ACTION_SEND)
    .setType(mime)
    .putExtra(Intent.EXTRA_STREAM, uri)
    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)

/** `ACTION_VIEW` of the file at [uri]: the chosen app may read it, nothing more. */
internal fun fileViewIntent(uri: Uri, mime: String): Intent =
    Intent(Intent.ACTION_VIEW)
        .setDataAndType(uri, mime)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
