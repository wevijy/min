// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.annotation.OptIn
import androidx.media3.common.util.UnstableApi
import androidx.media3.session.DefaultMediaNotificationProvider
import androidx.media3.session.MediaSession
import androidx.media3.session.MediaSessionService
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import timber.log.Timber

/**
 * TASK-665: voice notes play on when the user leaves the app or the screen
 * goes off — a media3 [MediaSessionService] (`mediaPlayback`) over the app's
 * one voice player. media3 puts the notification up while a voice plays
 * (play/pause, seek, stop in the shade and on the lock screen) and keeps the
 * service in the foreground; [VoiceSessionPlayer] decides what it shows,
 * and that names nothing.
 *
 * Started by [start] when a voice begins; stops itself once no voice has
 * held the player for [IDLE_STOP_MS], so a purge (app lock, logout) takes the
 * notification down with the voice.
 */
@OptIn(UnstableApi::class)
class VoicePlaybackService : MediaSessionService() {

    private val scope = MainScope()
    private var session: MediaSession? = null
    private var idleStop: Job? = null

    override fun onCreate() {
        super.onCreate()
        running = true
        val playback = MinApp.from(this).voicePlayback
        val player = VoiceSessionPlayer(mainLooper, playback, getString(R.string.voice_session_title), scope)
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        setMediaNotificationProvider(
            DefaultMediaNotificationProvider.Builder(this)
                .setChannelName(R.string.voice_channel)
                .build()
                .apply { setSmallIcon(R.drawable.ic_launcher_monochrome) },
        )
        // media3 adds a session to the service when a controller binds; this
        // service is private and nothing binds it, so the session is added here,
        // or no notification ever goes up.
        session = MediaSession.Builder(this, player).setSessionActivity(open).build().also(::addSession)
        scope.launch {
            playback.now.collect { now ->
                idleStop?.cancel()
                if (now == null) {
                    idleStop = launch {
                        delay(IDLE_STOP_MS)
                        stopSelf()
                    }
                }
            }
        }
    }

    override fun onGetSession(controllerInfo: MediaSession.ControllerInfo): MediaSession? = session

    override fun onDestroy() {
        running = false
        scope.cancel()
        session?.run {
            player.release()
            release()
        }
        session = null
        super.onDestroy()
    }

    companion object {
        /**
         * How long the service outlives the last voice. The queue moves from one
         * voice to the next without a gap, so this only has to ride out a
         * playback stopped and started again by hand.
         */
        const val IDLE_STOP_MS = 2_000L

        /** Main thread only, like the player it serves. */
        @Volatile
        private var running = false

        /**
         * A voice began: bring the session up if it is not. Called from the
         * app's own process while a screen of Min starts the voice, so the
         * background start limits do not apply; a refused start leaves the voice
         * playing in the app without the shade's controls.
         */
        fun start(context: Context) {
            if (running) return
            runCatching { context.startService(Intent(context, VoicePlaybackService::class.java)) }
                .onFailure { Timber.w(it, "voice session not started") }
        }
    }
}
