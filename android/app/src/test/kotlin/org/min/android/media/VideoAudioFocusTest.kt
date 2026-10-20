// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioManager
import android.os.Looper
import androidx.media3.common.MediaItem
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowAudioManager

/**
 * TASK-415: the video player took no audio focus, so a voice note and a
 * video sounded together, and so did another app's music. With focus the
 * system pauses whoever held it (the voice engine holds it too and pauses
 * on the loss). A real ExoPlayer runs here; Robolectric's audio manager
 * records the request.
 */
@RunWith(RobolectricTestRunner::class)
class VideoAudioFocusTest {

    private val ctx: Context = RuntimeEnvironment.getApplication()
    private val audio = shadowOf(ctx.getSystemService(AudioManager::class.java))
    private val video = PlayableVideo("ab".repeat(16), "video/mp4", 4_096) { _, len -> ByteArray(len) }

    /** Run the main looper until a focus request lands or the budget is spent. */
    private fun awaitFocusRequest(): ShadowAudioManager.AudioFocusRequest? {
        repeat(POLLS) {
            shadowOf(Looper.getMainLooper()).idle()
            audio.lastAudioFocusRequest?.let { return it }
            Thread.sleep(POLL_MS)
        }
        return null
    }

    @Test
    fun the_video_player_takes_audio_focus_for_media() {
        val handle = ExoVideoHandle(ctx, video)
        try {
            val request = awaitFocusRequest()
            assertNotNull("the video started without audio focus", request)
            assertEquals(
                AudioAttributes.USAGE_MEDIA,
                request!!.audioFocusRequest.audioAttributes.usage,
            )
        } finally {
            handle.release()
        }
    }

    @Test
    fun control_a_player_without_focus_handling_asks_for_none() {
        // The instrument: a player that does not handle focus leaves no
        // request behind, so the request above is the handle's own.
        val player = ExoPlayer.Builder(ctx).build()
        try {
            player.setMediaSource(
                ProgressiveMediaSource.Factory(SealedFileDataSource.factory(video.size, video.fetch))
                    .createMediaSource(MediaItem.fromUri("min-file:///control")),
            )
            player.playWhenReady = true
            player.prepare()
            assertNull(awaitFocusRequest())
        } finally {
            player.release()
        }
    }

    private companion object {
        const val POLLS = 50
        const val POLL_MS = 20L
    }
}
