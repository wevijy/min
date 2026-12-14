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
import org.min.android.security.DekHold
import org.min.android.service.ExportItem
import org.min.android.service.SealedFileHandOut
import org.min.android.service.handOutMime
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
 *
 * TASK-443: a sealed file's URI carries its [SealedFileHandOut.Grant], told
 * of each descriptor's open and close, so the key is held while it is read.
 */
class FileProxyProvider : ContentProvider() {

    override fun onCreate(): Boolean = true

    // TASK-641: the type every way out publishes, not the sender's as stated.
    override fun getType(uri: Uri): String? = served(uri)?.item?.let { handOutMime(it.name, it.mime) }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? {
        val entry = served(uri)?.item ?: return null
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
        val ctx = context ?: throw FileNotFoundException("no context")
        val reader = reader(uri) ?: throw FileNotFoundException(uri.toString())
        val storage = ctx.getSystemService(StorageManager::class.java)
        return try {
            storage.openProxyFileDescriptor(ParcelFileDescriptor.MODE_READ_ONLY, reader, handler)
        } catch (e: Exception) {
            reader.onRelease()
            throw e
        }
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? =
        throw UnsupportedOperationException("read-only")

    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException("read-only")

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException("read-only")

    /** What a URI serves, and for a sealed file the key's hold for its reads. */
    private class Served(val item: ExportItem, val grant: SealedFileHandOut.Grant?)

    /** Serves one open descriptor from [entry]'s reads; its close ends [lease]. */
    internal class Reader(
        private val entry: ExportItem,
        private val grant: SealedFileHandOut.Grant?,
        private val lease: DekHold.Lease?,
    ) : ProxyFileDescriptorCallback() {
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

        override fun onRelease() {
            blocks.release()
            grant?.closed(lease)
        }
    }

    companion object {
        /** A read from the core: 1 MiB, a quarter of `FILE_READ_MAX`. */
        private const val BLOCK_LEN = 1 shl 20

        private val entries = ConcurrentHashMap<String, Served>()
        private val random = SecureRandom()

        /** One thread serves every open virtual file. */
        private val handler: Handler by lazy {
            Handler(HandlerThread("min-file-proxy").apply { start() }.looper)
        }

        private fun authority(ctx: Context) = "${ctx.packageName}.files"

        /**
         * A fresh URI that serves [entry]; the last path segment is its name.
         * [grant]: a sealed file's hold on the key, told of every descriptor.
         */
        fun uriFor(ctx: Context, entry: ExportItem, grant: SealedFileHandOut.Grant? = null): Uri {
            // TASK-492 (2): the URIs past their hold leave the map here too,
            // so it does not grow for the life of the process.
            entries.forEach { (old, served) ->
                if (served.grant?.expired() == true) entries.remove(old)?.grant?.forget()
            }
            val token = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
            entries[token] = Served(entry, grant)
            return Uri.Builder()
                .scheme("content")
                .authority(authority(ctx))
                .appendPath(token)
                .appendPath(entry.name)
                .build()
        }

        /** TASK-445: [uri] no longer serves anything, and its bytes are let go. */
        fun forget(uri: Uri) {
            uri.pathSegments.firstOrNull()?.let(entries::remove)?.grant?.forget()
        }

        /** Logout: nothing the old account handed out stays readable, nor holds the key. */
        fun forgetAll() {
            entries.keys.toList().forEach { entries.remove(it)?.grant?.forget() }
        }

        /** The callback one descriptor of [uri] is served by: a read of it begins. */
        internal fun reader(uri: Uri): Reader? =
            served(uri)?.let { Reader(it.item, it.grant, it.grant?.opened()) }

        /** What [uri] serves; TASK-492 (2): nothing once its sealed file's hold is over. */
        private fun served(uri: Uri): Served? {
            val token = uri.pathSegments.firstOrNull() ?: return null
            val served = entries[token] ?: return null
            if (served.grant?.expired() != true) return served
            entries.remove(token)?.grant?.forget()
            return null
        }
    }
}
