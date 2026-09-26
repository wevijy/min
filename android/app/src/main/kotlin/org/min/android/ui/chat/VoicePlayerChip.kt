// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.media.MediaDataSource
import android.media.MediaPlayer
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.minColors

/**
 * `VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE`: сколько байт отдать в буфер
 * `MediaDataSource` при чтении с позиции [position]. `-1` — конец потока
 * (контракт `MediaDataSource.readAt`).
 *
 * Отдельной функцией, а не телом анонимного класса: сам `MediaDataSource` —
 * Android-класс, plain-JVM его не создаст, а арифметика границ проверяется.
 * Ошибка здесь тихая — плеер просто «не играет».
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

/** Источник для [MediaPlayer] прямо из памяти — на диск ничего не ложится. */
private class ByteArrayMediaSource(private val data: ByteArray) : MediaDataSource() {
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int =
        voiceReadAt(data, position, buffer, offset, size)

    override fun getSize(): Long = data.size.toLong()

    override fun close() = Unit
}

/**
 * MSGR-VOICE: chip-плеер для входящего voice-note.
 *
 * **Байты не покидают память.** Раньше расшифрованное тело писалось в
 * `<cache>/voice_<hashcode>.<ext>` открытым текстом, а удалялось только в
 * `onDispose` — смерть процесса с открытым чатом оставляла файл на диске в
 * обход Tier-2 (тела запечатаны под DEK), и само имя файла, будучи
 * детерминированным отпечатком содержимого, подтверждало наличие *известного*
 * клипа по одному листингу каталога (`VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE`).
 * `MediaPlayer` умеет читать из [MediaDataSource] с API 23 (minSdk 29).
 *
 * Минимально: ▶ / ⏸ переключатель + длительность (заменена размером KB —
 * MediaPlayer.duration требует prepared callback, оставляем простое
 * отображение).
 */
@Composable
fun VoicePlayerChip(
    filename: String,
    bytes: ByteArray,
    sizeKb: Int,
    modifier: Modifier = Modifier,
) {
    var playing by remember { mutableStateOf(false) }
    // MEDIA-VOICE-OPUS: контейнер MediaPlayer определяет по содержимому, а не
    // по имени — расширение здесь больше ни на что не влияет и потому не
    // участвует (прежде оно задавало имя временного файла).
    val player = remember(bytes) {
        MediaPlayer().apply {
            setDataSource(ByteArrayMediaSource(bytes))
            setOnCompletionListener { playing = false }
            runCatching { prepare() }
        }
    }
    DisposableEffect(player) {
        onDispose { runCatching { player.release() } }
    }

    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.minColors.surface2)
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        val cd = stringResource(if (playing) R.string.voice_pause else R.string.voice_play)
        IconButton(
            onClick = {
                if (playing) {
                    runCatching { player.pause() }
                    playing = false
                } else {
                    runCatching { player.start() }
                    playing = true
                }
            },
            modifier = Modifier
                .size(36.dp)
                .semantics { contentDescription = cd },
        ) {
            // ▶ / ⏸ unicode-символы — устойчиво доступны без material-icons-extended.
            Text(
                text = if (playing) "⏸" else "▶",
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.titleLarge,
            )
        }
        Text(
            text = "$filename  ·  $sizeKb KB",
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}
