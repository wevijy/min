// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.ContentProvider
import android.content.ContentUris
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.MediaStore
import java.io.File
import java.nio.file.Files

/**
 * TASK-443: the `media` authority for a Robolectric test, as much of
 * MediaProvider as Min's `Download/Min` copies touch: insert into the
 * Downloads collection (the relative path gets its trailing slash and the
 * row its owner, as MediaProvider does), write through `openFile`, update,
 * query and delete by id or by a `col = ? AND col = ?` selection. Anything
 * else throws, so a call the fake does not model fails the test instead of
 * passing it.
 */
class FakeMediaStore : ContentProvider() {

    /** One row: its columns and the bytes written to it. */
    class Row(val values: ContentValues, val file: File) {
        fun string(column: String): String? = values.getAsString(column)
        fun bytes(): ByteArray = file.readBytes()
    }

    val rows = linkedMapOf<Long, Row>()
    private var nextId = 1L
    private val dir: File by lazy { Files.createTempDirectory("fake-media").toFile() }

    override fun onCreate(): Boolean = true

    override fun getType(uri: Uri): String? = rows[ContentUris.parseId(uri)]?.string(MediaStore.MediaColumns.MIME_TYPE)

    /** A row another app (or an earlier install) put there: Min does not own it. */
    fun putForeign(relativePath: String, name: String, owner: String?): Long =
        add(
            ContentValues().apply {
                put(MediaStore.MediaColumns.RELATIVE_PATH, relativePath)
                put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                put(MediaStore.MediaColumns.OWNER_PACKAGE_NAME, owner)
            },
        )

    override fun insert(uri: Uri, values: ContentValues?): Uri {
        require(uri == MediaStore.Downloads.EXTERNAL_CONTENT_URI) { "insert into $uri is not modelled" }
        val row = ContentValues(requireNotNull(values))
        row.getAsString(MediaStore.MediaColumns.RELATIVE_PATH)?.let {
            row.put(MediaStore.MediaColumns.RELATIVE_PATH, if (it.endsWith("/")) it else "$it/")
        }
        row.put(MediaStore.MediaColumns.OWNER_PACKAGE_NAME, requireNotNull(context).packageName)
        return ContentUris.withAppendedId(MediaStore.Downloads.EXTERNAL_CONTENT_URI, add(row))
    }

    private fun add(values: ContentValues): Long {
        val id = nextId++
        rows[id] = Row(values, File(dir, "row-$id").apply { createNewFile() })
        return id
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        val row = rows[ContentUris.parseId(uri)] ?: throw java.io.FileNotFoundException("$uri")
        return ParcelFileDescriptor.open(row.file, ParcelFileDescriptor.parseMode(mode))
    }

    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int {
        val row = rows[ContentUris.parseId(uri)] ?: return 0
        row.values.putAll(requireNotNull(values))
        return 1
    }

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int {
        require(selection == null) { "delete by selection is not modelled" }
        return if (rows.remove(ContentUris.parseId(uri)) != null) 1 else 0
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        require(uri == MediaStore.Downloads.EXTERNAL_CONTENT_URI) { "query of $uri is not modelled" }
        val columns = requireNotNull(projection) { "a query names its columns" }
        val wanted = parse(selection, selectionArgs)
        val cursor = MatrixCursor(columns)
        rows.filter { (_, row) -> wanted.all { (col, value) -> row.string(col) == value } }
            .forEach { (id, row) ->
                cursor.addRow(columns.map { if (it == MediaStore.MediaColumns._ID) id else row.string(it) })
            }
        return cursor
    }

    /** `a = ? AND b = ?` into pairs; any other form is refused. */
    private fun parse(selection: String?, args: Array<out String>?): List<Pair<String, String>> {
        if (selection == null) return emptyList()
        val terms = selection.split(" AND ").map { it.trim() }
        require(terms.size == (args?.size ?: 0)) { "selection $selection does not match its args" }
        return terms.mapIndexed { i, term ->
            val col = term.removeSuffix("= ?").trim()
            require(col != term && col.matches(Regex("[a-z_]+"))) { "selection term '$term' is not modelled" }
            col to requireNotNull(args)[i]
        }
    }
}
