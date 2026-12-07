// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.content.Context
import androidx.annotation.OptIn
import androidx.annotation.VisibleForTesting
import androidx.media3.common.AudioAttributes
import androidx.media3.common.C
import androidx.media3.common.MediaItem
import androidx.media3.common.PlaybackException
import androidx.media3.common.PlaybackParameters
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.ByteArrayDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource

/**
 * TASK-415: the voice engine on Media3 ExoPlayer, already in the app for
 * video (TASK-335). The clip is read from memory ([ByteArrayDataSource]):
 * the decrypted body never reaches disk (`VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE`).
 *
 * The player takes audio focus for speech and pauses when the headphones are
 * pulled out; both reach [VoicePlayback] through [VoiceEngine.Listener].
 * It is created on the first clip and released when the clip ends or stops,
 * so an idle app holds no decoder.
 */
@OptIn(UnstableApi::class)
class ExoVoiceEngine(context: Context) : VoiceEngine {
    private val appContext = context.applicationContext
    private var listener: VoiceEngine.Listener? = null
    private var player: ExoPlayer? = null

    /** The decrypted clip; dropped on [stop], so a released engine holds no voice. */
    @Volatile
    private var clip: ByteArray? = null

    /** TASK-662: kept across clips; a new player takes it in [build]. */
    private var speed = PlaybackSpeeds.NORMAL

    override fun listen(listener: VoiceEngine.Listener) {
        this.listener = listener
    }

    override fun start(bytes: ByteArray, fromMs: Long) {
        val p = player ?: build().also { player = it }
        clip = bytes
        val factory = DataSource.Factory { ByteArrayDataSource(checkNotNull(clip) { "voice clip released" }) }
        val source = ProgressiveMediaSource.Factory(factory)
            .createMediaSource(MediaItem.fromUri(VOICE_URI))
        p.setMediaSource(source, fromMs)
        p.playWhenReady = true
        p.prepare()
    }

    override fun resume() {
        player?.play()
    }

    override fun pause() {
        player?.pause()
    }

    override fun seekTo(ms: Long) {
        player?.seekTo(ms)
    }

    override fun setSpeed(speed: Float) {
        this.speed = speed
        player?.setPlaybackSpeed(speed)
    }

    /** What the player plays at, for the test that reads the pitch back; `null` with no clip. */
    @VisibleForTesting
    internal fun playbackParameters(): PlaybackParameters? = player?.playbackParameters

    override fun stop() {
        player?.release()
        player = null
        clip = null
    }

    override fun positionMs(): Long = player?.currentPosition ?: 0

    override fun durationMs(): Long =
        player?.duration?.takeIf { it != C.TIME_UNSET } ?: 0

    private fun build(): ExoPlayer =
        ExoPlayer.Builder(appContext)
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(C.USAGE_MEDIA)
                    .setContentType(C.AUDIO_CONTENT_TYPE_SPEECH)
                    .build(),
                /* handleAudioFocus = */ true,
            )
            .setHandleAudioBecomingNoisy(true)
            .build()
            .also {
                it.addListener(Events())
                // Speed only: the pitch stays at 1, so a fast voice does not turn into a cartoon.
                it.setPlaybackSpeed(speed)
            }

    private inner class Events : Player.Listener {
        override fun onPlayWhenReadyChanged(playWhenReady: Boolean, reason: Int) {
            listener?.onPlayingChanged(playWhenReady)
        }

        override fun onPlaybackStateChanged(playbackState: Int) {
            if (playbackState == Player.STATE_ENDED) listener?.onEnded()
        }

        override fun onPlayerError(error: PlaybackException) {
            listener?.onError(error)
        }
    }

    private companion object {
        /** Only a label: the bytes come from memory, the URI opens nothing. */
        const val VOICE_URI = "min-voice:///clip"
    }
}
