// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.content.Context
import android.os.Looper
import androidx.media3.common.Player
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-665: what the media session shows of a voice note. The session's
 * metadata reaches the lock screen, a car over Bluetooth and every app with
 * notification access, so it names nothing: "Voice message", no sender, no
 * picture, no id of the clip. Its buttons drive the app's one voice player.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class VoiceSessionPlayerTest {

    private val ctx: Context = RuntimeEnvironment.getApplication()
    private val engine = FakeVoiceEngine()
    private val title = ctx.getString(R.string.voice_session_title)

    private fun voice(key: String) = VoiceSource(
        key = key,
        bytes = key.toByteArray(),
        durationMs = 94_000,
        title = "Alexandra Konstantinopolskaya",
        chat = VoiceChat(hash = "ab".repeat(16), name = "Alexandra Konstantinopolskaya"),
        messageId = "msg-$key",
    )

    @Test
    fun the_session_names_neither_the_sender_nor_the_clip() = runTest {
        val playback = VoicePlayback(engineFactory = { engine }, scope = backgroundScope)
        val player = VoiceSessionPlayer(Looper.getMainLooper(), playback, title, backgroundScope)
        runCurrent()
        assertEquals("control: no voice, nothing in the session", 0, player.mediaItemCount)
        playback.toggle(voice("secret-key"))
        runCurrent()
        assertEquals(1, player.mediaItemCount)
        val meta = player.mediaMetadata
        assertEquals(title, meta.title?.toString())
        assertNull("the sender reached the session", meta.artist)
        assertNull(meta.albumTitle)
        assertNull(meta.subtitle)
        assertNull("a picture reached the session", meta.artworkData)
        assertNull(meta.artworkUri)
        val mediaId = player.currentMediaItem!!.mediaId
        assertFalse("the clip's key reached the session: $mediaId", "secret" in mediaId || "msg" in mediaId)
        assertEquals(94_000L, player.duration)
        player.release()
    }

    @Test
    fun the_session_buttons_drive_the_voice_player() = runTest {
        val playback = VoicePlayback(engineFactory = { engine }, scope = backgroundScope)
        val player = VoiceSessionPlayer(Looper.getMainLooper(), playback, title, backgroundScope)
        playback.toggle(voice("a"))
        runCurrent()
        assertTrue("control: the session sees the voice play", player.playWhenReady)
        assertEquals(Player.STATE_READY, player.playbackState)
        player.pause()
        runCurrent()
        assertFalse(playback.now.value!!.playing)
        assertFalse(engine.playing)
        player.play()
        runCurrent()
        assertTrue(playback.now.value!!.playing)
        player.seekTo(30_000)
        runCurrent()
        assertEquals(30_000L, engine.position)
        player.stop()
        runCurrent()
        assertNull(playback.now.value)
        assertEquals(0, player.mediaItemCount)
        player.release()
    }

    /** The service is the media kind, its permission is asked, and it is not exported. */
    @Test
    fun the_manifest_declares_a_private_media_playback_service() {
        val manifest = MainSourceTree.file("../../../../AndroidManifest.xml").readText()
        val service = Regex("""<service[^>]*VoicePlaybackService[^>]*>""").find(manifest)?.value
        assertTrue("VoicePlaybackService not declared", service != null)
        assertTrue(service!!, "foregroundServiceType=\"mediaPlayback\"" in service)
        assertTrue(service, "android:exported=\"false\"" in service)
        assertTrue("android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK" in manifest)
    }
}
