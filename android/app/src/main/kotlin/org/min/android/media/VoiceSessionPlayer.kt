// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.os.Looper
import androidx.annotation.OptIn
import androidx.media3.common.MediaItem
import androidx.media3.common.MediaMetadata
import androidx.media3.common.PlaybackParameters
import androidx.media3.common.Player
import androidx.media3.common.SimpleBasePlayer
import androidx.media3.common.util.UnstableApi
import com.google.common.util.concurrent.Futures
import com.google.common.util.concurrent.ListenableFuture
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlin.math.abs

/**
 * TASK-665: the voice player as the media session sees it — the shade, the
 * lock screen, a car over Bluetooth, apps with notification access. It holds
 * no audio: its state is read from [playback] and its buttons call it, so the
 * bubbles, the mini-player and the session never disagree.
 *
 * What it shows names nothing: [title] ("Voice message"), no sender, no
 * picture, and a constant media id instead of the clip's key. The sender stays
 * in the app (the mini-player), behind the app lock.
 *
 * Main thread only; [scope] follows [playback] and is cancelled by [release].
 */
@OptIn(UnstableApi::class)
class VoiceSessionPlayer(
    looper: Looper,
    private val playback: VoicePlayback,
    private val title: String,
    scope: CoroutineScope,
) : SimpleBasePlayer(looper) {

    /** The position the last state reported, to tell a seek from the clock moving. */
    private var reportedMs = 0L
    private var reportedAtMs = 0L

    private val follow: Job = scope.launch {
        combine(playback.now, playback.speed) { now, speed -> now to speed }.collect { invalidateState() }
    }

    override fun getState(): State {
        val now = playback.now.value
        val speed = playback.speed.value
        val builder = State.Builder().setAvailableCommands(COMMANDS)
        if (now == null) {
            reportedMs = 0
            return builder.setPlaybackState(Player.STATE_IDLE).setPlaylist(emptyList()).build()
        }
        val item = MediaItemData.Builder(ITEM_UID)
            .setMediaItem(MediaItem.Builder().setMediaId(MEDIA_ID).build())
            .setMediaMetadata(MediaMetadata.Builder().setTitle(title).build())
            .setDurationUs(if (now.durationMs > 0) now.durationMs * US_PER_MS else androidx.media3.common.C.TIME_UNSET)
            .setIsSeekable(now.durationMs > 0)
            .build()
        builder
            .setPlaylist(listOf(item))
            .setPlayWhenReady(now.playing, Player.PLAY_WHEN_READY_CHANGE_REASON_USER_REQUEST)
            .setPlaybackState(Player.STATE_READY)
            .setPlaybackParameters(PlaybackParameters(speed))
            .setContentPositionMs(
                if (now.playing) {
                    PositionSupplier.getExtrapolating(now.positionMs, speed)
                } else {
                    PositionSupplier.getConstant(now.positionMs)
                },
            )
        // A seek from a bubble moves the position by more than the clock does:
        // the session is told, or the shade keeps drawing the old place.
        val clock = android.os.SystemClock.elapsedRealtime()
        val expected = reportedMs + ((clock - reportedAtMs) * speed).toLong()
        if (abs(now.positionMs - expected) > SEEK_SLACK_MS) {
            builder.setPositionDiscontinuity(Player.DISCONTINUITY_REASON_SEEK, now.positionMs)
        }
        reportedMs = now.positionMs
        reportedAtMs = clock
        return builder.build()
    }

    override fun handleSetPlayWhenReady(playWhenReady: Boolean): ListenableFuture<*> {
        if (playWhenReady) playback.resume() else playback.pause()
        return Futures.immediateVoidFuture()
    }

    override fun handleStop(): ListenableFuture<*> {
        playback.stop()
        return Futures.immediateVoidFuture()
    }

    override fun handleSeek(mediaItemIndex: Int, positionMs: Long, seekCommand: Int): ListenableFuture<*> {
        playback.seekTo(positionMs)
        return Futures.immediateVoidFuture()
    }

    override fun handleSetPlaybackParameters(playbackParameters: PlaybackParameters): ListenableFuture<*> =
        Futures.immediateVoidFuture()

    override fun handleRelease(): ListenableFuture<*> {
        follow.cancel()
        return Futures.immediateVoidFuture()
    }

    private companion object {
        val COMMANDS: Player.Commands = Player.Commands.Builder()
            .addAll(
                Player.COMMAND_PLAY_PAUSE,
                Player.COMMAND_STOP,
                Player.COMMAND_SEEK_IN_CURRENT_MEDIA_ITEM,
                Player.COMMAND_GET_CURRENT_MEDIA_ITEM,
                Player.COMMAND_GET_TIMELINE,
                Player.COMMAND_GET_METADATA,
                Player.COMMAND_RELEASE,
            )
            .build()

        /** In-process only, the same for every clip. */
        const val ITEM_UID = "voice"

        /** What the platform session publishes as the media id: the same for every clip. */
        const val MEDIA_ID = "voice"

        const val US_PER_MS = 1_000L

        /** More than a tick of the clock and less than any seek a finger makes. */
        const val SEEK_SLACK_MS = 1_500L
    }
}
