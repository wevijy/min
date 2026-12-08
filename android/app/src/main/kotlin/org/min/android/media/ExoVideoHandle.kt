// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.content.Context
import androidx.annotation.OptIn
import androidx.media3.common.AudioAttributes
import androidx.media3.common.C
import androidx.media3.common.MediaItem
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource

/**
 * TASK-335 / TASK-415: the in-app video player. It reads the sealed file
 * through the core by range ([SealedFileDataSource]); nothing decrypted
 * goes to disk. It takes audio focus for media, so a voice note (whose
 * engine holds focus too) or another app's music pauses instead of sounding
 * under the video, and it pauses when the headphones are pulled out.
 *
 * Starts playing on creation at [start] (TASK-662: the position it was left
 * at and the chosen speed); [MediaViewer] owns it and [release]s it.
 */
@OptIn(UnstableApi::class)
class ExoVideoHandle(
    context: Context,
    video: PlayableVideo,
    start: VideoStart = VideoStart(),
) : VideoHandle {
    override val player: ExoPlayer = ExoPlayer.Builder(context.applicationContext)
        .setAudioAttributes(
            AudioAttributes.Builder()
                .setUsage(C.USAGE_MEDIA)
                .setContentType(C.AUDIO_CONTENT_TYPE_MOVIE)
                .build(),
            /* handleAudioFocus = */ true,
        )
        .setHandleAudioBecomingNoisy(true)
        .build()
        .apply {
            // TASK-577: the instrument that names where a picture is lost.
            addAnalyticsListener(VideoTrace())
            setMediaSource(
                ProgressiveMediaSource.Factory(SealedFileDataSource.factory(video.size, video.fetch))
                    .createMediaSource(
                        MediaItem.Builder()
                            .setUri("min-file:///${video.fileIdHex}")
                            .setMimeType(video.mime)
                            .build(),
                    ),
                    start.positionMs,
            )
            // Speed only: the pitch stays at 1.
            setPlaybackSpeed(start.speed)
            playWhenReady = true
            prepare()
        }

    /** TASK-663: read through the same core read as the player; memory only. */
    override val seekFrames = SeekFrames(video.size, video.fetch)

    override fun pause() {
        player.pause()
    }

    override fun release() {
        seekFrames.release()
        player.release()
    }

    override fun positionMs(): Long = player.currentPosition

    override fun durationMs(): Long = player.duration.takeIf { it != C.TIME_UNSET } ?: 0

    override fun setSpeed(speed: Float) {
        player.setPlaybackSpeed(speed)
    }
}
