// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.media.MediaDataSource
import android.media.MediaPlayer
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import timber.log.Timber

/**
 * `VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE`: how many bytes to hand to the buffer
 * of `MediaDataSource` when reading from position [position]. `-1` — end of stream
 * (the `MediaDataSource.readAt` contract).
 *
 * As a separate function, not the body of an anonymous class: `MediaDataSource` itself is
 * an Android class, plain JVM will not create it, while the bounds arithmetic is checked.
 * An error here is silent — the player simply "does not play".
 */
internal fun voiceReadAt(
    data: ByteArray,
    position: Long,
    buffer: ByteArray,
    offset: Int,
    size: Int,
): Int {
    if (position < 0 || position >= data.size) return -1
    if (size <= 0) return 0
    val available = (data.size - position).coerceAtMost(size.toLong()).toInt()
    val n = available.coerceAtMost(buffer.size - offset)
    if (n <= 0) return 0
    System.arraycopy(data, position.toInt(), buffer, offset, n)
    return n
}

/** A source for [MediaPlayer] straight from memory — nothing is written to disk. */
private class ByteArrayMediaSource(private val data: ByteArray) : MediaDataSource() {
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int =
        voiceReadAt(data, position, buffer, offset, size)

    override fun getSize(): Long = data.size.toLong()

    override fun close() = Unit
}

/**
 * MSGR-VOICE: the chip player for an incoming voice note.
 *
 * **Bytes never leave memory.** Previously the decrypted body was written to
 * `<cache>/voice_<hashcode>.<ext>` in plaintext and removed only in
 * `onDispose` — a process death with the chat open left the file on disk, bypassing
 * Tier-2 (bodies sealed under the DEK), and the file name itself, being a deterministic
 * fingerprint of the content, confirmed the presence of a *known* clip from a single
 * directory listing (`VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE`).
 * `MediaPlayer` can read from [MediaDataSource] since API 23 (minSdk 29).
 *
 * Minimal: ▶ / ⏸ toggle + duration (replaced by the size in KB —
 * MediaPlayer.duration requires a prepared callback, so we keep a plain
 * display).
 */
@Composable
fun VoicePlayerChip(
    filename: String,
    bytes: ByteArray,
    size: String,
    modifier: Modifier = Modifier,
) {
    var playing by remember { mutableStateOf(false) }
    // TASK-190: the player is prepared on the first tap and off the main
    // thread (prepareAsync), not in composition; a failure is shown, not
    // swallowed into a pause button with no sound.
    var failed by remember(bytes) { mutableStateOf(false) }
    var prepared by remember(bytes) { mutableStateOf(false) }
    var preparing by remember(bytes) { mutableStateOf(false) }
    val fail: (Throwable?) -> Unit = { cause ->
        Timber.w(cause, "voice note cannot be played")
        failed = true
        playing = false
        preparing = false
    }
    // MEDIA-VOICE-OPUS: the MediaPlayer container is detected from the content, not
    // from the name — the extension affects nothing here and so is not
    // used (it used to set the temp file name).
    val player = remember(bytes) {
        runCatching {
            MediaPlayer().apply {
                setDataSource(ByteArrayMediaSource(bytes))
                setOnCompletionListener { playing = false }
                setOnErrorListener { _, what, extra ->
                    fail(IllegalStateException("MediaPlayer error $what/$extra"))
                    true
                }
                setOnPreparedListener {
                    prepared = true
                    preparing = false
                    runCatching { it.start() }
                        .onSuccess { playing = true }
                        .onFailure(fail)
                }
            }
        }.onFailure { Timber.w(it, "voice note cannot be played") }.getOrNull()
    }
    val unplayable = failed || player == null
    DisposableEffect(player) {
        onDispose { runCatching { player?.release() } }
    }

    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = modifier
            .clip(MinShapes.inBubbleChip)
            .background(MaterialTheme.minColors.surface2)
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        val cd = stringResource(if (playing) R.string.voice_pause else R.string.voice_play)
        IconButton(
            onClick = {
                when {
                    player == null -> Unit
                    playing -> {
                        runCatching { player.pause() }
                        playing = false
                    }
                    prepared -> runCatching { player.start() }
                        .onSuccess { playing = true }
                        .onFailure(fail)
                    !preparing -> {
                        preparing = true
                        runCatching { player.prepareAsync() }.onFailure(fail)
                    }
                }
            },
            enabled = !unplayable,
            modifier = Modifier
                .size(36.dp)
                .semantics { contentDescription = cd },
        ) {
            // ▶ / ⏸ unicode symbols — reliably available without material-icons-extended.
            Text(
                text = if (playing) "⏸" else "▶",
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.titleLarge,
            )
        }
        if (unplayable) {
            Text(
                text = stringResource(R.string.voice_failed),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium,
            )
        } else {
            // TASK-190: a long name is cut in the middle, so the size stays.
            Text(
                text = "$filename  ·  $size",
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 1,
                overflow = TextOverflow.MiddleEllipsis,
            )
        }
    }
}
