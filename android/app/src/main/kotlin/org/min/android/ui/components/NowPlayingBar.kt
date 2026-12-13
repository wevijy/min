// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.media.PlaybackSpeeds
import org.min.android.media.VoiceChat
import org.min.android.media.VoiceNow
import org.min.android.ui.chat.LocalVoicePlayback
import org.min.android.ui.chat.voicePositionText
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes

/**
 * TASK-415: the "now playing" strip across the whole app (decided 2026-10-20:
 * as in Telegram, a voice keeps playing outside its chat). It shows while a
 * voice holds [LocalVoicePlayback]; the title leads back to the chat, ✕ stops.
 *
 * TASK-665: the mini-player sits on the glass of the bottom bars (TASK-644),
 * a capsule over the top of every screen. Nothing scrolls under it, so it
 * shows the glass's backing, not a blur. A tap on the title opens the chat at
 * the voice's own row ([VoicePlayback.requestFocus]).
 */
@Composable
fun NowPlayingBar(onOpenChat: (VoiceChat) -> Unit, modifier: Modifier = Modifier) {
    val playback = LocalVoicePlayback.current ?: return
    val now = playback.now.collectAsState().value ?: return
    val speed = playback.speed.collectAsState().value
    NowPlayingContent(
        now = now,
        speed = speed,
        onToggle = { if (now.playing) playback.pause() else playback.resume() },
        onSpeed = playback::cycleSpeed,
        onStop = playback::stop,
        onOpen = {
            now.chat?.let(onOpenChat)
            playback.requestFocus()
        },
        modifier = modifier,
    )
}

@Composable
internal fun NowPlayingContent(
    now: VoiceNow,
    speed: Float,
    onToggle: () -> Unit,
    onSpeed: () -> Unit,
    onStop: () -> Unit,
    onOpen: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val region = stringResource(R.string.voice_now_playing)
    val fraction = if (now.durationMs > 0) (now.positionMs.toFloat() / now.durationMs).coerceIn(0f, 1f) else 0f
    val glass = currentGlass()
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s8, end = MinSpacing.s8, top = MinSpacing.s4, bottom = MinSpacing.s4)
            .glassPanel(glass, backdrop = null, shape = MinShapes.inputBar)
            .semantics { paneTitle = region },
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
            // TASK-555: a minimum, not a fixed height — two lines at a large
            // system font outgrew 52 dp and were cut.
            modifier = Modifier
                .heightIn(min = 52.dp)
                .padding(start = MinSpacing.s2, end = MinSpacing.s4),
        ) {
            IconButton(onClick = onToggle) {
                Icon(
                    if (now.playing) MinIcons.PauseSolid else MinIcons.PlaySolid,
                    contentDescription = stringResource(if (now.playing) R.string.voice_pause else R.string.voice_play),
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
            }
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clickable(
                        enabled = now.chat != null,
                        onClickLabel = stringResource(R.string.voice_open_chat),
                        role = Role.Button,
                        onClick = onOpen,
                    ),
            ) {
                Text(
                    text = now.title,
                    color = glass.ink,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = stringResource(
                        R.string.voice_now_playing_line,
                        voicePositionText(now.positionMs, now.durationMs),
                    ),
                    color = glass.ink2,
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1,
                )
            }
            // TASK-662: the same app-wide voice speed as the bubble's chip.
            val speedInk = if (speed == PlaybackSpeeds.NORMAL) glass.ink2 else MaterialTheme.colorScheme.primary
            SpeedChip(
                speed = speed,
                ink = speedInk,
                ground = speedInk.copy(alpha = SPEED_GROUND_ALPHA),
                onClickLabel = stringResource(R.string.playback_speed_change),
                onClick = onSpeed,
            )
            IconButton(onClick = onStop) {
                Icon(
                    MinIcons.X,
                    contentDescription = stringResource(R.string.voice_stop),
                    tint = glass.ink2,
                    modifier = Modifier.size(20.dp),
                )
            }
        }
        // Inset from the rounded ends, so the line is not cut by the capsule.
        Box(
            modifier = Modifier
                .padding(start = MinSpacing.s20, end = MinSpacing.s20, bottom = MinSpacing.s4)
                .fillMaxWidth()
                .height(2.dp)
                .clip(MinShapes.bar)
                .background(glass.edge),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth(fraction)
                    .height(2.dp)
                    .background(MaterialTheme.colorScheme.primary),
            )
        }
    }
}

@MinPreviews
@Composable
private fun NowPlayingPreview() {
    MinPreviewSurface {
        NowPlayingContent(
            now = VoiceNow(
                key = "k",
                title = "Alexandra",
                chat = VoiceChat("ab", "Alexandra"),
                positionMs = 41_000,
                durationMs = 94_000,
                playing = true,
            ),
            speed = 1.5f,
            onToggle = {},
            onSpeed = {},
            onStop = {},
            onOpen = {},
        )
    }
}
