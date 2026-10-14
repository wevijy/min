// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.annotation.OptIn
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.media3.common.MediaItem
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.compose.ContentFrame
import androidx.media3.ui.compose.state.rememberPlayPauseButtonState
import androidx.media3.ui.compose.state.rememberProgressStateWithTickInterval
import org.min.android.R
import org.min.android.media.PlayableVideo
import org.min.android.media.SealedFileDataSource
import org.min.android.media.durationText
import org.min.android.ui.components.MinIcons
import timber.log.Timber

/**
 * TASK-335: the in-app player, full screen. It reads the sealed file
 * through the core by range ([SealedFileDataSource]); nothing decrypted
 * goes to disk. A video Media3 cannot play calls [onUnplayable], and the
 * chat hands the file to another app instead.
 */
@OptIn(UnstableApi::class)
@Composable
fun VideoPlayerDialog(video: PlayableVideo, onClose: () -> Unit, onUnplayable: () -> Unit) {
    val ctx = LocalContext.current
    val unplayable by rememberUpdatedState(onUnplayable)
    val player = remember(video) {
        val source = ProgressiveMediaSource.Factory(SealedFileDataSource.factory(video.size, video.fetch))
            .createMediaSource(
                MediaItem.Builder()
                    .setUri("min-file:///${video.fileIdHex}")
                    .setMimeType(video.mime)
                    .build(),
            )
        ExoPlayer.Builder(ctx).build().apply {
            setMediaSource(source)
            playWhenReady = true
            prepare()
        }
    }
    DisposableEffect(player) {
        val listener = object : Player.Listener {
            override fun onPlayerError(error: PlaybackException) {
                Timber.w(error, "video playback failed: %s", error.errorCodeName)
                unplayable()
            }
        }
        player.addListener(listener)
        onDispose {
            player.removeListener(listener)
            player.release()
        }
    }
    Dialog(
        onDismissRequest = onClose,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        Box(modifier = Modifier.fillMaxSize().background(Color.Black)) {
            ContentFrame(player, Modifier.fillMaxSize().align(Alignment.Center))
            IconButton(
                onClick = onClose,
                modifier = Modifier.align(Alignment.TopStart).statusBarsPadding().padding(8.dp),
            ) {
                Icon(MinIcons.X, stringResource(R.string.video_close), tint = Color.White)
            }
            PlayerControls(player, Modifier.align(Alignment.BottomCenter).navigationBarsPadding())
        }
    }
}

/** Play/pause, the position, a seek slider and the length. */
@OptIn(UnstableApi::class)
@Composable
private fun PlayerControls(player: Player, modifier: Modifier) {
    val playPause = rememberPlayPauseButtonState(player)
    val progress = rememberProgressStateWithTickInterval(player, PROGRESS_TICK_MS)
    val durationMs = progress.durationMs.coerceAtLeast(0L)
    var dragged by remember { mutableStateOf<Float?>(null) }
    val fraction = if (durationMs > 0) progress.currentPositionMs.toFloat() / durationMs else 0f
    val shownMs = dragged?.let { (it * durationMs).toLong() } ?: progress.currentPositionMs
    val seekLabel = stringResource(R.string.video_seek)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = modifier
            .fillMaxWidth()
            .background(Color.Black.copy(alpha = 0.5f))
            .padding(horizontal = 8.dp, vertical = 4.dp),
    ) {
        IconButton(onClick = playPause::onClick, enabled = playPause.isEnabled) {
            Icon(
                if (playPause.showPlay) MinIcons.Play else MinIcons.Pause,
                stringResource(if (playPause.showPlay) R.string.video_play else R.string.video_pause),
                tint = Color.White,
            )
        }
        Text(durationText(shownMs), color = Color.White, style = MaterialTheme.typography.labelMedium)
        Slider(
            value = (dragged ?: fraction).coerceIn(0f, 1f),
            onValueChange = { dragged = it },
            onValueChangeFinished = {
                dragged?.let { player.seekTo((it * durationMs).toLong()) }
                dragged = null
            },
            enabled = durationMs > 0,
            colors = SliderDefaults.colors(
                thumbColor = Color.White,
                activeTrackColor = Color.White,
                inactiveTrackColor = Color.White.copy(alpha = 0.3f),
            ),
            modifier = Modifier
                .weight(1f)
                .padding(horizontal = 8.dp)
                .semantics { contentDescription = seekLabel },
        )
        Text(durationText(durationMs), color = Color.White, style = MaterialTheme.typography.labelMedium)
    }
}

/** How often the position under the slider moves. */
private const val PROGRESS_TICK_MS = 250L
