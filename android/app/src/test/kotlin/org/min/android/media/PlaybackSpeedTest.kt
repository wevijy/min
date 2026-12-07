// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-662: the real players get the speed and the start position. A speed
 * through `setPlaybackSpeed` keeps the pitch at 1 (media3 stretches the time,
 * not the frequency), so a fast voice does not turn into a cartoon; the pitch
 * is read back from the player, not assumed. A real ExoPlayer runs here.
 */
@RunWith(RobolectricTestRunner::class)
class PlaybackSpeedTest {

    private val ctx: Context = RuntimeEnvironment.getApplication()
    private val video = PlayableVideo("ab".repeat(16), "video/mp4", 4_096) { _, len -> ByteArray(len) }

    @Test
    fun the_video_starts_where_asked_at_the_speed_asked_with_the_pitch_kept() {
        val handle = ExoVideoHandle(ctx, video, VideoStart(positionMs = 40_000, speed = 1.5f))
        try {
            assertEquals(40_000L, handle.player.currentPosition)
            assertEquals(1.5f, handle.player.playbackParameters.speed)
            assertEquals(1f, handle.player.playbackParameters.pitch)
            handle.setSpeed(0.5f)
            assertEquals(0.5f, handle.player.playbackParameters.speed)
            assertEquals(1f, handle.player.playbackParameters.pitch)
        } finally {
            handle.release()
        }
    }

    @Test
    fun the_voice_plays_at_the_speed_it_was_given_with_the_pitch_kept() {
        val engine = ExoVoiceEngine(ctx)
        try {
            engine.setSpeed(2f)
            engine.start(ByteArray(64), fromMs = 0)
            val params = engine.playbackParameters()
            assertNotNull("no player after start", params)
            assertEquals(2f, params!!.speed)
            assertEquals(1f, params.pitch)
            engine.setSpeed(1.5f)
            assertEquals(1.5f, engine.playbackParameters()!!.speed)
        } finally {
            engine.stop()
        }
    }
}
