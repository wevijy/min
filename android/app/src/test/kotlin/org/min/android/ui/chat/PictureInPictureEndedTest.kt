// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.annotation.OptIn
import androidx.media3.common.Player
import androidx.media3.common.SimpleBasePlayer
import androidx.media3.common.VideoSize
import androidx.media3.common.util.UnstableApi
import com.google.common.util.concurrent.Futures
import com.google.common.util.concurrent.ListenableFuture
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-664, emulator 2026-12-09: a video that has played to its end gave a
 * black window, and the window's play did nothing. A finished player sits in
 * STATE_ENDED with playWhenReady still true: `play()` changes nothing, and a
 * fresh surface gets no frame until something seeks.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [30])
class PictureInPictureEndedTest {

    private val app = RuntimeEnvironment.getApplication()

    @Before
    fun theDeviceHasTheWindow() {
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_PICTURE_IN_PICTURE, true)
        shadowOf(app).grantPermissions("${app.packageName}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")
    }

    @Test
    fun the_window_play_restarts_a_finished_video() {
        val player = RecordingPlayer(Player.STATE_ENDED)
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        VideoPictureInPicture(activity).update(player, playing = false, size = VideoSize(1280, 720), locked = false)

        activity.sendBroadcast(Intent("org.min.android.action.PIP_PLAY_PAUSE").setPackage(app.packageName))
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals("the window's play did not go back to the start of a finished video", 1, player.seeks)
        assertTrue("the window's play left a finished video paused", player.playWhenReadyNow)
    }

    @Test
    fun the_window_play_pauses_a_playing_video() {
        // Control: the ordinary toggle is unchanged.
        val player = RecordingPlayer(Player.STATE_READY, playWhenReady = true)
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        VideoPictureInPicture(activity).update(player, playing = true, size = VideoSize(1280, 720), locked = false)

        activity.sendBroadcast(Intent("org.min.android.action.PIP_PLAY_PAUSE").setPackage(app.packageName))
        shadowOf(Looper.getMainLooper()).idle()

        assertFalse("the window's pause left a playing video playing", player.playWhenReadyNow)
        assertEquals("the window's pause seeked a playing video", 0, player.seeks)
    }

    @Test
    fun entering_the_window_with_a_finished_video_shows_its_start_paused() {
        val player = RecordingPlayer(Player.STATE_ENDED)
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        VideoPictureInPicture(activity).update(player, playing = false, size = VideoSize(1280, 720), locked = false)

        activity.onPictureInPictureModeChanged(true, Configuration(activity.resources.configuration))

        assertEquals("a finished video entered the window with no seek, so no frame to show", 1, player.seeks)
        assertFalse("a finished video started playing by itself in the window", player.playWhenReadyNow)
    }

    /** A player that records seeks and play/pause, in [initial] state. */
    @OptIn(UnstableApi::class)
    private class RecordingPlayer(
        initial: Int,
        playWhenReady: Boolean = true,
    ) : SimpleBasePlayer(Looper.getMainLooper()) {
        var seeks = 0
        var playWhenReadyNow = playWhenReady
        private var playbackState = initial

        override fun getState(): State = State.Builder()
            .setAvailableCommands(Player.Commands.Builder().addAllCommands().build())
            .setPlaylist(listOf(MediaItemData.Builder("video").setDurationUs(90_000_000).build()))
            .setPlaybackState(playbackState)
            .setPlayWhenReady(playWhenReadyNow, Player.PLAY_WHEN_READY_CHANGE_REASON_USER_REQUEST)
            .build()

        override fun handleSetPlayWhenReady(playWhenReady: Boolean): ListenableFuture<*> {
            playWhenReadyNow = playWhenReady
            return Futures.immediateVoidFuture()
        }

        override fun handleSeek(mediaItemIndex: Int, positionMs: Long, seekCommand: Int): ListenableFuture<*> {
            seeks++
            playbackState = Player.STATE_READY
            return Futures.immediateVoidFuture()
        }
    }
}
