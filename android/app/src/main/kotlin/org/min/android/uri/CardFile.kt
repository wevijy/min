// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import java.io.File
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import timber.log.Timber

/**
 * TASK-928: the contact card as a file, for a friend who is far away. The card
 * link is about 9.5k characters: a messenger cuts it into several messages
 * (Telegram's limit is 4096) and none of the pieces opens. The file carries
 * the same link as text, so [IntroUri] stays the only owner of the format.
 *
 * The file holds the secret of the first contact, like the link. It lives in
 * the app's cache, one at a time, and goes at a later start ([sweep]).
 */
internal object CardFile {
    /** Under the cache directory; `res/xml/file_paths.xml` opens exactly this folder. */
    const val DIR = "cards"
    const val EXTENSION = "mincard"

    /** What a messenger keeps for a file it does not know; the manifest filter names the same. */
    const val MIME = "application/octet-stream"

    /** A card is ~9.5k characters; a longer file is somebody else's. */
    private const val MAX_BYTES = 64 * 1024
    private const val MAX_NAME = 40
    private const val KEEP_MS = 60L * 60 * 1000

    /** The file's name: [owner]'s name without what a file system or a manifest pattern trips over. */
    fun fileName(owner: String): String {
        val safe = owner.map { if (it.isLetterOrDigit() || it == '-') it else ' ' }.joinToString("")
            .trim().replace(Regex(" +"), "_").take(MAX_NAME)
        return "${safe.ifEmpty { "min" }}.$EXTENSION"
    }

    /** Writes [link] under [cacheDir], in place of the card written before. */
    fun write(cacheDir: File, owner: String, link: String): File {
        val dir = File(cacheDir, DIR)
        dir.listFiles().orEmpty().forEach { it.delete() }
        dir.mkdirs()
        return File(dir, fileName(owner)).apply { writeText(link) }
    }

    /** The card link a file holds, or `null`: too long, or not a card. */
    fun read(input: InputStream): String? {
        val bytes = ByteArray(MAX_BYTES + 1)
        var size = 0
        while (size < bytes.size) {
            val n = input.read(bytes, size, bytes.size - size)
            if (n < 0) break
            size += n
        }
        if (size > MAX_BYTES) return null
        val text = String(bytes, 0, size, Charsets.UTF_8).trim()
        return text.takeIf { IntroUri.parse(it) != null }
    }

    /** Deletes a card shared over an hour before [nowMs]: whoever it was given to has read it. */
    fun sweep(cacheDir: File, nowMs: Long): Int = File(cacheDir, DIR).listFiles().orEmpty()
        .count { it.lastModified() < nowMs - KEEP_MS && it.delete() }

    /** Hands [file] to an app the person picks, with a line that says what to do with it. */
    fun share(context: Context, file: File) {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = MIME
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_TEXT, context.getString(R.string.card_file_message))
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(
            Intent.createChooser(send, context.getString(R.string.card_send)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }
}

/**
 * The card link in the file at [uri], picked in the system's file list or
 * opened from another app; `null` when it is not a card or cannot be read.
 */
internal suspend fun readCardFile(context: Context, uri: Uri): String? = withContext(Dispatchers.IO) {
    runCatching { context.contentResolver.openInputStream(uri)?.use(CardFile::read) }
        .onFailure { Timber.w(it, "card file not read") }
        .getOrNull()
}
