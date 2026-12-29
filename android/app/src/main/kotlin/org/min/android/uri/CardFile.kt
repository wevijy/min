// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import android.content.Context
import android.content.Intent
import android.net.Uri
import java.io.InputStream
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.media.FileProxyProvider
import org.min.android.service.ExportItem
import timber.log.Timber

/**
 * TASK-928: the contact card as a file, for a friend who is far away. The card
 * link is about 9.5k characters: a messenger cuts it into several messages
 * (Telegram's limit is 4096) and none of the pieces opens. The file carries
 * the same link as text, so [IntroUri] stays the only owner of the format.
 *
 * The file holds the secret of the first contact, like the link, so it is
 * never written: the other app reads it from memory through
 * [FileProxyProvider], under an address no earlier share had. One address
 * serves at a time, for [SERVE_MS] at most ([letGo]).
 */
internal object CardFile {
    const val EXTENSION = "mincard"

    /** What a messenger keeps for a file it does not know; the manifest filter names the same. */
    const val MIME = "application/octet-stream"

    /** A card is ~9.5k characters; a longer file is somebody else's. */
    private const val MAX_BYTES = 64 * 1024
    private const val MAX_NAME = 40

    /** How long the app it was given to may read it; as long as a shared picture. */
    private const val SERVE_MS = 5L * 60 * 1000

    private val served = AtomicReference<Uri?>(null)

    /** The file's name: [owner]'s name without what a file system or a manifest pattern trips over. */
    fun fileName(owner: String): String {
        val safe = owner.map { if (it.isLetterOrDigit() || it == '-') it else ' ' }.joinToString("")
            .trim().replace(Regex(" +"), "_").take(MAX_NAME)
        return "${safe.ifEmpty { "min" }}.$EXTENSION"
    }

    /** [link] as a file named after [owner]. */
    fun item(owner: String, link: String): ExportItem {
        val bytes = link.toByteArray(Charsets.UTF_8)
        return ExportItem(fileName(owner), MIME, bytes.size.toLong()) { offset, len ->
            bytes.copyOfRange(offset.toInt(), offset.toInt() + len)
        }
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

    /** A fresh address that serves [card]; the one given out before serves nothing from here on. */
    fun serve(context: Context, card: ExportItem): Uri {
        val uri = FileProxyProvider.uriFor(context, card)
        served.getAndSet(uri)?.let(FileProxyProvider::forget)
        return uri
    }

    /** The card given out last is not served any more: its time is over, or it was revoked. */
    fun letGo(uri: Uri? = served.get()) {
        if (uri == null) return
        served.compareAndSet(uri, null)
        FileProxyProvider.forget(uri)
    }

    /** Hands [card] to an app the person picks, with a line that says what to do with it. */
    fun share(context: Context, card: ExportItem) {
        val uri = serve(context, card)
        MinApp.from(context).exportScope.launch {
            delay(SERVE_MS)
            letGo(uri)
        }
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
