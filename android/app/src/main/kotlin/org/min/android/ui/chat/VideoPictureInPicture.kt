// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.app.AppOpsManager
import android.app.PendingIntent
import android.app.PictureInPictureParams
import android.app.RemoteAction
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Rect
import android.graphics.drawable.Icon
import android.os.Build
import android.os.Process
import android.util.Rational
import androidx.activity.ComponentActivity
import androidx.annotation.OptIn
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.media3.common.Player
import androidx.media3.common.VideoSize
import androidx.media3.common.util.UnstableApi
import androidx.media3.common.util.Util
import androidx.media3.ui.compose.ContentFrame
import androidx.media3.ui.compose.SURFACE_TYPE_TEXTURE_VIEW
import org.min.android.MinApp
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.media.MediaViewer
import org.min.android.media.PictureInPicturePolicy
import org.min.android.security.AppLockVault
import org.min.android.ui.theme.ViewerGround
import timber.log.Timber
import kotlin.math.roundToInt

/**
 * TASK-664: the open video in the picture-in-picture window. Min is one
 * activity, so the window is MainActivity itself, shrunk: while it is in
 * the window the root shows only the video ([PictureInPictureVideo]) and the
 * player dialog steps aside ([MediaViewerHost]); the player itself belongs
 * to [MediaViewer] and plays on through the switch.
 *
 * - The player's button goes to the window ([enter]); so does leaving Min
 *   while the video plays — `setAutoEnterEnabled` on Android 12+, the
 *   user-leave hint below it. The decision is [PictureInPicturePolicy].
 * - In the window: play/pause (a [RemoteAction]) and the system's close.
 *   Closing stops the activity, and the video closes with it.
 * - The app lock: while it is on (the setting, [AppLockVault.isEnabled])
 *   the window is not offered at all — no button, no move on leaving,
 *   [PictureInPicturePolicy.offered]. An activity in the window is paused,
 *   not stopped, so the lock that comes with the process's ON_STOP would
 *   never come, and the window would expand into the whole app without the
 *   PIN (security review). Should the window open with the lock on anyway
 *   (parameters published before the lock was turned on), the session locks
 *   there and then and the video closes.
 * - A lock while the window is up without the setting's change (the screen
 *   goes off, the session locks, the viewer is purged) leaves it blank.
 */
class VideoPictureInPicture(private val activity: ComponentActivity) {

    /** Whether the activity is in the window now. */
    var inWindow by mutableStateOf(false)
        private set

    /** The device has the window at all (some TVs and Go phones do not). */
    val supported: Boolean by lazy {
        activity.packageManager.hasSystemFeature(PackageManager.FEATURE_PICTURE_IN_PICTURE)
    }

    private var player: Player? = null

    /** `null`: nothing may go to the window now. */
    private var params: PictureInPictureParams? = null
    private var enterOnLeave = false

    /** What the window's close does: set by [PictureInPictureVideo]. */
    internal var onClosed: () -> Unit = {}

    private val actions = object : BroadcastReceiver() {
        @OptIn(UnstableApi::class)
        override fun onReceive(context: Context, intent: Intent) {
            val p = player ?: return
            // media3's own rule, as the player's button: a finished video starts over.
            Util.handlePlayPauseButtonAction(p)
        }
    }

    /** [actions] listens only while the window may show a video. */
    private var listening = false

    private var playing = false
    private var size = VideoSize.UNKNOWN
    private var locked = false

    /** Where the player draws the video on screen, for the window's opening animation. */
    private var frame: Rect? = null

    /** The app lock's setting, read at every decision: it can change between two. */
    private val vault by lazy { AppLockVault.real(MinApp.from(activity).prefs) }

    /**
     * Whether the window may be offered now: the device has it, the person
     * has not turned it off for Min in the system settings, and the app lock
     * is off. TASK-719 (design audit №6): with the system's switch off the
     * button did nothing — the refusal went only to the log — so it is not
     * offered then.
     */
    val offered: Boolean get() = supported && allowedBySystem() && PictureInPicturePolicy.offered(vault.isEnabled())

    /** The system's per-app switch for the window (Settings → Apps → Special access). */
    private fun allowedBySystem(): Boolean {
        val ops = activity.getSystemService(AppOpsManager::class.java) ?: return true
        val mode = ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_PICTURE_IN_PICTURE, Process.myUid(), activity.packageName)
        return mode == AppOpsManager.MODE_ALLOWED || mode == AppOpsManager.MODE_DEFAULT
    }

    init {
        activity.addOnPictureInPictureModeChangedListener { info ->
            inWindow = info.isInPictureInPictureMode
            // A finished video has no frame for the window's new surface: show its start, paused.
            if (inWindow) player?.takeIf { it.playbackState == Player.STATE_ENDED }?.let {
                it.pause()
                it.seekToDefaultPosition()
            }
            if (inWindow && vault.isEnabled()) {
                Timber.w("picture-in-picture opened under the app lock: locking")
                AppContainer.lock()
                onClosed()
            }
            // Out of the window and stopped, not started: closed with its ✕, not expanded.
            if (!inWindow && activity.lifecycle.currentState == Lifecycle.State.CREATED) onClosed()
        }
        activity.addOnUserLeaveHintListener {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S && enterOnLeave) enter()
        }
        activity.lifecycle.addObserver(
            object : DefaultLifecycleObserver {
                override fun onCreate(owner: LifecycleOwner) {
                    // Recreated while in the window: the mode-change call came to the old activity.
                    inWindow = activity.isInPictureInPictureMode
                }

                override fun onDestroy(owner: LifecycleOwner) {
                    listen(false)
                }
            },
        )
    }

    /** The open video's state, from [PictureInPictureVideo]: what the window and the leave may do. */
    fun update(player: Player?, playing: Boolean, size: VideoSize, locked: Boolean) {
        this.player = player
        this.playing = playing
        this.size = size
        this.locked = locked
        publish()
    }

    /** The player's video frame in the window, from [VideoPlayerDialog]. */
    fun frameBounds(bounds: Rect) {
        if (bounds == frame) return
        frame = bounds
        publish()
    }

    private fun publish() {
        if (!supported) return
        val open = player != null
        val lockEnabled = vault.isEnabled()
        enterOnLeave = PictureInPicturePolicy.entersOnLeave(open, playing, locked, lockEnabled)
        val builder = PictureInPictureParams.Builder()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) builder.setAutoEnterEnabled(enterOnLeave)
        val shown = PictureInPicturePolicy.offered(lockEnabled) && PictureInPicturePolicy.showsPicture(open, locked)
        if (shown) {
            builder.setActions(listOf(playPause(playing)))
            val width = (size.width * size.pixelWidthHeightRatio).toInt()
            PictureInPicturePolicy.aspect(width, size.height)?.let { (w, h) ->
                builder.setAspectRatio(Rational(w, h))
                frame?.let { builder.setSourceRectHint(fitted(it, w, h)) }
            }
        }
        val built = builder.build()
        params = built.takeIf { shown }
        listen(shown)
        activity.setPictureInPictureParams(built)
    }

    /** The [w]:[h] rectangle centred inside [bounds], as the player letterboxes the video. */
    private fun fitted(bounds: Rect, w: Int, h: Int): Rect {
        val scale = minOf(bounds.width().toFloat() / w, bounds.height().toFloat() / h)
        val fw = (w * scale).roundToInt()
        val fh = (h * scale).roundToInt()
        val left = bounds.left + (bounds.width() - fw) / 2
        val top = bounds.top + (bounds.height() - fh) / 2
        return Rect(left, top, left + fw, top + fh)
    }

    private fun listen(on: Boolean) {
        if (on == listening) return
        listening = on
        if (on) {
            ContextCompat.registerReceiver(activity, actions, IntentFilter(ACTION_PLAY_PAUSE), ContextCompat.RECEIVER_NOT_EXPORTED)
        } else {
            activity.unregisterReceiver(actions)
        }
    }

    /** The player's button: the video goes to the window. */
    fun enter() {
        if (!offered) return
        val p = params ?: return
        runCatching { activity.enterPictureInPictureMode(p) }
            // The person turned the window off for Min in the system settings.
            .onFailure { Timber.w(it, "picture-in-picture refused") }
    }

    private fun playPause(playing: Boolean): RemoteAction {
        val title = activity.getString(if (playing) R.string.video_pause else R.string.video_play)
        return RemoteAction(
            Icon.createWithResource(activity, if (playing) R.drawable.ic_pip_pause else R.drawable.ic_pip_play),
            title,
            title,
            PendingIntent.getBroadcast(
                activity,
                REQUEST_PLAY_PAUSE,
                Intent(ACTION_PLAY_PAUSE).setPackage(activity.packageName),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            ),
        )
    }

    private companion object {
        const val ACTION_PLAY_PAUSE = "org.min.android.action.PIP_PLAY_PAUSE"
        const val REQUEST_PLAY_PAUSE = 1
    }
}

/** TASK-664: [VideoPictureInPicture] for the player's button; `null` outside MainActivity. */
val LocalVideoPictureInPicture = staticCompositionLocalOf<VideoPictureInPicture?> { null }

/**
 * TASK-664: feeds [pip] the open video's state and, while the activity is
 * in the window, covers the app with the video alone. [locked]: a gate
 * (the app lock, the recovery) stands over the app.
 */
@OptIn(UnstableApi::class)
@Composable
fun PictureInPictureVideo(pip: VideoPictureInPicture, viewer: MediaViewer, locked: Boolean) {
    val open by viewer.video.collectAsState()
    val player = open?.handle?.player
    var playing by remember(player) { mutableStateOf(player?.isPlaying == true) }
    var size by remember(player) { mutableStateOf(player?.videoSize ?: VideoSize.UNKNOWN) }
    DisposableEffect(player) {
        val listener = object : Player.Listener {
            override fun onIsPlayingChanged(isPlaying: Boolean) {
                playing = isPlaying
            }

            override fun onVideoSizeChanged(videoSize: VideoSize) {
                size = videoSize
            }
        }
        player?.addListener(listener)
        onDispose { player?.removeListener(listener) }
    }
    LaunchedEffect(pip, player, playing, size, locked) { pip.update(player, playing, size, locked) }
    DisposableEffect(pip, viewer) {
        pip.onClosed = viewer::closeVideo
        onDispose { pip.onClosed = {} }
    }
    if (!pip.inWindow) return
    Box(Modifier.fillMaxSize().background(ViewerGround)) {
        if (player != null && PictureInPicturePolicy.showsPicture(videoOpen = true, locked = locked)) {
            ContentFrame(player, Modifier.fillMaxSize(), surfaceType = SURFACE_TYPE_TEXTURE_VIEW)
        }
    }
}
