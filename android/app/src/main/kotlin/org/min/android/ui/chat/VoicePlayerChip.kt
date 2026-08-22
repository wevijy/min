package org.min.android.ui.chat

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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.minColors
import java.io.File

/**
 * MSGR-VOICE: chip-плеер для входящего voice-note.
 *
 * Файл в SHARED-cache (`<cache>/voice_<hashcode>.<ext>`) на время
 * composition'а; MediaPlayer держит open до dispose. Минимально:
 * ▶ / ⏸ переключатель + длительность (заменена размером KB —
 * MediaPlayer.duration требует prepared callback, оставляем
 * простое отображение).
 */
@Composable
fun VoicePlayerChip(
    filename: String,
    bytes: ByteArray,
    sizeKb: Int,
    modifier: Modifier = Modifier,
) {
    val ctx = LocalContext.current
    var playing by remember { mutableStateOf(false) }
    // MEDIA-VOICE-OPUS: расширение берём из имени вложения, а не литералом.
    // MediaPlayer определяет контейнер по содержимому, поэтому `.m4a` на
    // ogg-файле проигрался бы и так — но имя, врущее о формате, переживает
    // свой контекст и потом читается как факт.
    val ext = filename.substringAfterLast('.', "m4a")
    val tempFile = remember(bytes.contentHashCode(), ext) {
        File(ctx.cacheDir, "voice_${bytes.contentHashCode()}.$ext").apply {
            if (!exists() || length() != bytes.size.toLong()) {
                writeBytes(bytes)
            }
        }
    }
    val player = remember(tempFile.absolutePath) {
        MediaPlayer().apply {
            setDataSource(tempFile.absolutePath)
            setOnCompletionListener { playing = false }
            runCatching { prepare() }
        }
    }
    DisposableEffect(player) {
        onDispose {
            runCatching { player.release() }
            tempFile.delete()
        }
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
