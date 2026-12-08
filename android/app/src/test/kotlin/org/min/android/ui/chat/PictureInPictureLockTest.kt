// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.pm.PackageManager
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.annotation.OptIn
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.media3.common.Player
import androidx.media3.common.SimpleBasePlayer
import androidx.media3.common.VideoSize
import androidx.media3.common.util.UnstableApi
import androidx.startup.InitializationProvider
import com.google.common.util.concurrent.Futures
import com.google.common.util.concurrent.ListenableFuture
import java.time.Duration
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.di.AppContainer
import org.min.android.security.AppLockVault
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/**
 * TASK-664 security review: the app lock locks the session only when the
 * whole process goes to the background (`ProcessLifecycleOwner.ON_STOP`,
 * `MinApp`). An activity in the picture-in-picture window is paused, not
 * stopped, so with the PIN on, "home" during a video left Min in the window
 * with its session open: whoever picked the phone up expanded it into the
 * whole app without the PIN.
 *
 * API 30: the window opens on the user-leave hint (`onUserLeaveHint`); the
 * system pauses the activity it puts there. The real `MinApp` and its
 * process observer run here, so the session's state is the app's own.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [30])
class PictureInPictureLockTest {

    private val app = RuntimeEnvironment.getApplication()

    @Before
    fun theDeviceHasTheWindow() {
        shadowOf(app.packageManager).setSystemFeature(PackageManager.FEATURE_PICTURE_IN_PICTURE, true)
        // Below API 33 the window's action receiver needs this permission of
        // Min's own; a device grants it at install, Robolectric does not.
        shadowOf(app).grantPermissions("${app.packageName}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")
    }

    @After
    fun reset() {
        AppContainer.lock()
        lockSetting(false)
    }

    /**
     * The control and the defect share one test on purpose: `AppInitializer`
     * and `ProcessLifecycleOwner` are process singletons, attached once to
     * the first test's Application; a second test's activities would not
     * reach them, and its control would read a stale "started" process.
     */
    @Test
    fun home_with_the_app_lock_on_leaves_no_open_session_in_the_window() {
        // On a device androidx.startup's provider attaches the process lifecycle
        // at launch; Robolectric does not start it, and without it MinApp's
        // relock observer never hears ON_STOP.
        Robolectric.setupContentProvider(InitializationProvider::class.java, "${app.packageName}.androidx-startup")
        lockSetting(true)

        // Live control of the instrument: a real backgrounding locks the session here.
        AppContainer.setUnlocked(true)
        val first = playingVideo()
        first.pause().stop()
        idlePastTheRelockDelay()
        val stopped = ProcessLifecycleOwner.get().lifecycle.currentState
        assertFalse("control: the session is still unlocked after a backgrounding (process $stopped)", AppContainer.unlocked.value)
        first.destroy()

        // The person unlocks, plays a video, goes home.
        AppContainer.setUnlocked(true)
        val activity = playingVideo()
        activity.userLeaving()
        // The system pauses the activity it puts in the window; it does not stop it.
        activity.pause()
        idlePastTheRelockDelay()
        val inWindow = activity.get().isInPictureInPictureMode
        val open = AppContainer.unlocked.value
        val process = ProcessLifecycleOwner.get().lifecycle.currentState
        assertFalse(
            "PIN on: Min is in the window ($inWindow) with its session unlocked ($open), process $process",
            inWindow && open,
        )
    }

    /** With the lock off nothing changes: home during a video still opens the window. */
    @Test
    fun home_with_the_app_lock_off_still_goes_to_the_window() {
        lockSetting(false)
        val activity = playingVideo()
        activity.userLeaving()
        assertTrue("lock off: the playing video did not go to the window", activity.get().isInPictureInPictureMode)
    }

    private fun lockSetting(on: Boolean) {
        MinApp.from(app).prefs.edit().putBoolean(AppLockVault.KEY_ENABLED, on).commit()
    }

    private fun playingVideo(): ActivityController<ComponentActivity> {
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        val pip = VideoPictureInPicture(controller.get())
        pip.update(PlayingPlayer(), playing = true, size = VideoSize(1920, 1080), locked = false)
        return controller
    }

    /** `ProcessLifecycleOwner` dispatches ON_STOP 700 ms after the last activity stops. */
    private fun idlePastTheRelockDelay() {
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
    }

    /** A player that plays: what the window's play/pause reads. */
    @OptIn(UnstableApi::class)
    private class PlayingPlayer : SimpleBasePlayer(Looper.getMainLooper()) {
        override fun getState(): State = State.Builder()
            .setAvailableCommands(Player.Commands.Builder().addAllCommands().build())
            .setPlaylist(listOf(MediaItemData.Builder("video").build()))
            .setPlaybackState(Player.STATE_READY)
            .setPlayWhenReady(true, Player.PLAY_WHEN_READY_CHANGE_REASON_USER_REQUEST)
            .build()

        override fun handleSetPlayWhenReady(playWhenReady: Boolean): ListenableFuture<*> = Futures.immediateVoidFuture()
    }
}
