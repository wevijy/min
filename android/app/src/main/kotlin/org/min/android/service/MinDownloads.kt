// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.DownloadManager
import android.content.ContentResolver
import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.MediaStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.io.File

/**
 * Min's folder in Downloads, `Download/Min/`, written through MediaStore (no
 * permission on API 29+): "Save to Downloads" puts copies there, and so does
 * "Share" (TASK-443).
 */
internal object MinDownloads {
    /** The folder under Downloads. */
    const val SUBDIR = "Min"

    /** The system's provider of the phone's shared storage. */
    private const val EXTERNAL_STORAGE = "com.android.externalstorage.documents"

    /** One core read per block while copying: 1 MiB. */
    const val COPY_BLOCK: Long = 1L shl 20

    /**
     * Copy [item] into `Download/Min/` under its own name and return the
     * row's URI. Streamed a block at a time, never whole in memory; a failed
     * or cancelled copy is removed. A name already taken there is not
     * overwritten: every copy is a new row, and MediaStore picks the next
     * free name for it.
     */
    suspend fun copy(cr: ContentResolver, item: ExportItem): Uri = withContext(Dispatchers.IO) {
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, item.name)
            put(MediaStore.Downloads.MIME_TYPE, handOutMime(item.name, item.mime))
            put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/$SUBDIR")
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val target = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: error("MediaStore refused the row")
        try {
            val out = cr.openOutputStream(target) ?: error("no output stream")
            out.use {
                var at = 0L
                while (at < item.size) {
                    val len = minOf(COPY_BLOCK, item.size - at).toInt()
                    it.write(item.read(at, len))
                    at += len
                }
            }
            cr.update(target, ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }, null, null)
            target
        } catch (e: Exception) {
            cr.delete(target, null, null)
            throw e
        }
    }

    /**
     * TASK-443 (decided 2026-11-03): "Delete all data" with the box ticked
     * erases the copies [ownerPackage] (Min) wrote in `Download/Min/` and
     * returns how many went. A file another app put there is not Min's to
     * erase and stays; so do other folders of Downloads, and a copy whose
     * owner MediaStore has dropped — it does so when Min is uninstalled or
     * its data is cleared (emulator API 35, 2026-12-14: an unticked "Delete
     * all data" left the copies with no owner).
     */
    fun eraseOwn(cr: ContentResolver, ownerPackage: String): Int =
        own(cr, ownerPackage).sumOf { erase(cr, it.id) }

    /** The folder itself. */
    fun folder(): File = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), SUBDIR)

    /**
     * TASK-879: remove the [dir] Min made, once it is empty; whether it is gone.
     * A folder with files in it stays: `delete` takes only an empty one, and what
     * [eraseOwn] left there is not Min's to erase.
     */
    fun removeFolder(dir: File = folder()): Boolean = dir.delete() || !dir.exists()

    /** Show the folder in the phone's file app; where it cannot open a folder, Downloads. */
    fun open(ctx: Context) {
        val dir = DocumentsContract.buildDocumentUri(EXTERNAL_STORAGE, "primary:${Environment.DIRECTORY_DOWNLOADS}/$SUBDIR")
        val folder = Intent(Intent.ACTION_VIEW).setDataAndType(dir, DocumentsContract.Document.MIME_TYPE_DIR)
        runCatching { ctx.startActivity(folder) }
            .recoverCatching { ctx.startActivity(Intent(DownloadManager.ACTION_VIEW_DOWNLOADS)) }
            .onFailure { Timber.w(it, "downloads: no app opens the folder") }
    }

    /**
     * TASK-748: the copies [ownerPackage] (Min) wrote in `Download/Min/`, as
     * [eraseOwn] finds them, with their size and when they were added.
     */
    fun own(cr: ContentResolver, ownerPackage: String): List<DownloadCopies.Copy> =
        cr.query(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            arrayOf(MediaStore.MediaColumns._ID, MediaStore.MediaColumns.SIZE, MediaStore.MediaColumns.DATE_ADDED),
            "${MediaStore.MediaColumns.RELATIVE_PATH} = ? AND ${MediaStore.MediaColumns.OWNER_PACKAGE_NAME} = ?",
            // MediaStore keeps the folder with a trailing slash.
            arrayOf("${Environment.DIRECTORY_DOWNLOADS}/$SUBDIR/", ownerPackage),
            null,
        )?.use { c ->
            buildList { while (c.moveToNext()) add(DownloadCopies.Copy(c.getLong(0), c.getLong(1), c.getLong(2) * 1000)) }
        }.orEmpty()

    /** TASK-748: erase the copies of [ids] Min wrote there; how many went. */
    fun eraseCopies(cr: ContentResolver, ids: Collection<Long>): Int = ids.sumOf { erase(cr, it) }

    private fun erase(cr: ContentResolver, id: Long): Int =
        cr.delete(ContentUris.withAppendedId(MediaStore.Downloads.EXTERNAL_CONTENT_URI, id), null, null)
}

/**
 * TASK-443 (decided 2026-11-03): "Share" of a stored file. The receiver used
 * to get the sealed file through `FileProxyProvider`, read with the key —
 * and it reads after Min has gone to the background, so the key had to stay
 * open there for up to 90 s. Now [write] decrypts a plain copy
 * ([MinDownloads.copy]) while Min is in front, and the receiver gets that
 * copy; nothing holds the key for it. Going to the background mid-copy
 * locks the key as usual, the read fails, the half copy is removed and
 * `null` comes back: nothing is shared.
 */
internal suspend fun plainShareIntent(item: ExportItem, write: suspend (ExportItem) -> Uri): Intent? {
    val copy = try {
        write(item)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Timber.w(e, "share: plain copy failed")
        return null
    }
    return fileSendIntent(copy, handOutMime(item.name, item.mime))
}
