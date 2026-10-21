// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.OsConstants
import java.io.FileNotFoundException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.runBlocking
import org.min.android.service.ExportItem
import timber.log.Timber

/**
 * TASK-334: "Open" and "Share" hand another app a virtual file — a
 * `content://` URI whose descriptor ([StorageManager.openProxyFileDescriptor])
 * is served by reading the sealed file through the core, a block at a time
 * ([BlockReader]). No decrypted copy is written anywhere; reads fail once
 * the database key is locked. TASK-445: an inline picture is served the
 * same way, from the bytes its bubble already holds ([ExportItem.read]).
 *
 * A URI is minted per tap ([uriFor]) under an unguessable token, and only
 * the app it is granted to can open it (the provider is not exported; the
 * intent carries `FLAG_GRANT_READ_URI_PERMISSION`). Read-only.
 */
class FileProxyProvider : ContentProvider() {

    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String? = entry(uri)?.mime

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? {
        val entry = entry(uri) ?: return null
        val columns = projection ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        val row = columns.map { column ->
            when (column) {
                OpenableColumns.DISPLAY_NAME -> entry.name
                OpenableColumns.SIZE -> entry.size
                else -> null
            }
        }
        return MatrixCursor(columns, 1).apply { addRow(row) }
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r") throw SecurityException("read-only: $mode")
        val entry = entry(uri) ?: throw FileNotFoundException(uri.toString())
        val ctx = context ?: throw FileNotFoundException("no context")
        val storage = ctx.getSystemService(StorageManager::class.java)
        return storage.openProxyFileDescriptor(
            ParcelFileDescriptor.MODE_READ_ONLY,
            Reader(entry),
            handler,
        )
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? =
        throw UnsupportedOperationException("read-only")

    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException("read-only")

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException("read-only")

    /** Serves one open descriptor from [entry]'s reads. */
    private class Reader(private val entry: ExportItem) : ProxyFileDescriptorCallback() {
        private val blocks = BlockReader(entry.size, BLOCK_LEN) { offset, len ->
            runBlocking { entry.read(offset, len) }
        }

        override fun onGetSize(): Long = entry.size

        override fun onRead(offset: Long, size: Int, data: ByteArray): Int =
            try {
                blocks.read(offset, size, data)
            } catch (e: Exception) {
                Timber.w(e, "virtual file read failed")
                throw ErrnoException("onRead", OsConstants.EIO)
            }

        override fun onRelease() = blocks.release()
    }

    companion object {
        /** A read from the core: 1 MiB, a quarter of `FILE_READ_MAX`. */
        private const val BLOCK_LEN = 1 shl 20

        private val entries = ConcurrentHashMap<String, ExportItem>()
        private val random = SecureRandom()

        /** One thread serves every open virtual file. */
        private val handler: Handler by lazy {
            Handler(HandlerThread("min-file-proxy").apply { start() }.looper)
        }

        private fun authority(ctx: Context) = "${ctx.packageName}.files"

        /** A fresh URI that serves [entry]; the last path segment is its name. */
        fun uriFor(ctx: Context, entry: ExportItem): Uri {
            val token = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
            entries[token] = entry
            return Uri.Builder()
                .scheme("content")
                .authority(authority(ctx))
                .appendPath(token)
                .appendPath(entry.name)
                .build()
        }

        /** TASK-445: [uri] no longer serves anything, and its bytes are let go. */
        fun forget(uri: Uri) {
            uri.pathSegments.firstOrNull()?.let(entries::remove)
        }

        /** Logout: nothing the old account handed out stays readable. */
        fun forgetAll() = entries.clear()

        private fun entry(uri: Uri): ExportItem? = uri.pathSegments.firstOrNull()?.let(entries::get)
    }
}
