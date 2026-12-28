// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import timber.log.Timber

/** The chat a voice belongs to: where the "now playing" bar leads back to. */
data class VoiceChat(val hash: String, val name: String)

/**
 * One voice note as the player gets it. [key] names the clip by its content
 * ([voiceKey]), so the same clip is recognised whether its bytes came live or
 * from history; [durationMs] is the receiver's own measure, `0` if unknown.
 * [onStart] runs each time the clip starts from rest (TASK-426: the moment a
 * voice note counts as heard), not on a resume and not on a failed start.
 *
 * TASK-665: [messageId] is the chat row the mini-player leads back to; with
 * [key] it names the voice that plays (TASK-902, [VoiceNow.isOf]). [next]
 * loads the voice that plays after this one (the next unheard voice of the
 * same chat), `null` when there is none.
 */
class VoiceSource(
    val key: String,
    val bytes: ByteArray,
    val durationMs: Long,
    val title: String,
    val chat: VoiceChat?,
    val onStart: () -> Unit = {},
    val messageId: String? = null,
    val next: (suspend () -> VoiceSource?)? = null,
)

/** The voice that holds the player: playing, or paused and still resumable. */
data class VoiceNow(
    val key: String,
    val title: String,
    val chat: VoiceChat?,
    val positionMs: Long,
    val durationMs: Long,
    val playing: Boolean,
    /** TASK-665: the chat row of this voice, see [VoiceSource.messageId]. */
    val messageId: String? = null,
) {
    /**
     * TASK-902: whether this is the voice of the row [messageId] with the clip
     * [key]. The clip alone does not tell: forwarded copies share it.
     */
    fun isOf(key: String, messageId: String?): Boolean = this.key == key && this.messageId == messageId
}

/**
 * The audio half of [VoicePlayback]: the real one is [ExoVoiceEngine], tests
 * use a fake. Called on the main thread only.
 */
interface VoiceEngine {
    interface Listener {
        /** The engine paused or resumed by itself (audio focus, headphones out). */
        fun onPlayingChanged(playing: Boolean)
        fun onEnded()
        fun onError(cause: Throwable)
    }

    fun listen(listener: Listener)

    /** Load [bytes] (replacing any clip) and play from [fromMs]. */
    fun start(bytes: ByteArray, fromMs: Long)
    fun resume()
    fun pause()
    fun seekTo(ms: Long)

    /** Play at [speed] from now on, this clip and the next ones; the pitch stays. */
    fun setSpeed(speed: Float)

    /** Drop the clip and free the decoder. */
    fun stop()
    fun positionMs(): Long

    /** `<= 0` while unknown. */
    fun durationMs(): Long
}

/**
 * TASK-415: the one voice player of the app. It used to live in the bubble's
 * composition, so rotation and scrolling the chat started a clip over and two
 * bubbles could play at once. Living in the process (`MinApp.voicePlayback`),
 * it outlives any screen: a clip keeps playing while the user leaves the chat,
 * and the "now playing" bar and the bubbles all read [now].
 *
 * One engine for all clips, so starting a voice stops the previous one by
 * construction; the engine takes audio focus for the clip it plays.
 *
 * TASK-665: a voice with a [VoiceSource.next] loads the next one as soon as it
 * starts — one ahead, so the bytes are in memory before the key is locked in
 * the background — and plays it when it ends, without dropping [now] between
 * the two. A stop, a purge or another voice started by hand drops the queue.
 *
 * TASK-662: one [speed] for every voice of the app, cycled by [cycleSpeed]
 * from the bubble or the "now playing" bar. It says nothing about any clip,
 * so it is a plain preference: [initialSpeed] is the stored one, [saveSpeed]
 * stores a new one.
 */
class VoicePlayback(
    engineFactory: () -> VoiceEngine,
    private val scope: CoroutineScope,
    private val tickMs: Long = 100,
    initialSpeed: Float = PlaybackSpeeds.NORMAL,
    private val saveSpeed: (Float) -> Unit = {},
) {
    private val _now = MutableStateFlow<VoiceNow?>(null)
    val now: StateFlow<VoiceNow?> = _now.asStateFlow()

    private val _speed = MutableStateFlow(PlaybackSpeeds.voiceOrNormal(initialSpeed))
    val speed: StateFlow<Float> = _speed.asStateFlow()

    /** Clips whose last attempt failed; a new attempt clears the mark. */
    private val _failed = MutableStateFlow<Set<String>>(emptySet())
    val failed: StateFlow<Set<String>> = _failed.asStateFlow()

    private var ticker: Job? = null

    /**
     * TASK-665: the row the mini-player was tapped for; the chat that holds it
     * scrolls there and calls [focusDone].
     */
    private val _focus = MutableStateFlow<String?>(null)
    val focus: StateFlow<String?> = _focus.asStateFlow()

    /** TASK-665: the next voice of the queue, loading or loaded. */
    private var upNext: Deferred<VoiceSource?>? = null

    /** TASK-665: waits for [upNext] after the end of a voice. */
    private var queueJob: Job? = null

    private val engineLazy = lazy { engineFactory().also { it.listen(EngineEvents()) } }
    private val engine: VoiceEngine by engineLazy

    /** Play [voice], or pause / resume it when it is the current one. */
    fun toggle(voice: VoiceSource) {
        val cur = _now.value
        when {
            cur == null || !cur.isOf(voice.key, voice.messageId) -> begin(voice, fromMs = 0)
            cur.playing -> pause()
            else -> resume()
        }
    }

    /**
     * Move [voice] to [fraction] of its length. A voice that is not current
     * starts from there; a paused one resumes — a seek is a request to listen.
     */
    fun seek(voice: VoiceSource, fraction: Float) {
        val f = fraction.coerceIn(0f, 1f)
        val cur = _now.value
        if (cur == null || !cur.isOf(voice.key, voice.messageId)) {
            begin(voice, fromMs = (voice.durationMs * f).toLong())
            return
        }
        val length = cur.durationMs.takeIf { it > 0 } ?: voice.durationMs
        val ms = (length * f).toLong()
        engine.seekTo(ms)
        _now.value = cur.copy(positionMs = ms)
        if (!cur.playing) resume()
    }

    /** TASK-665: lead the current voice's chat to its row ([focus]). */
    fun requestFocus() {
        _focus.value = _now.value?.messageId
    }

    fun focusDone(messageId: String) {
        if (_focus.value == messageId) _focus.value = null
    }

    /** TASK-665: move the current voice to [ms], as the shade's seek bar asks; a pause stays a pause. */
    fun seekTo(ms: Long) {
        val cur = _now.value ?: return
        val at = if (cur.durationMs > 0) ms.coerceIn(0, cur.durationMs) else ms.coerceAtLeast(0)
        engine.seekTo(at)
        _now.value = cur.copy(positionMs = at)
    }

    fun pause() {
        val cur = _now.value ?: return
        engine.pause()
        stopTicker()
        _now.value = cur.copy(playing = false, positionMs = engine.positionMs())
    }

    /** Drop the current voice: the bar goes, its bubble returns to rest. */
    fun stop() {
        stopTicker()
        dropQueue()
        if (_now.value == null) return
        _now.value = null
        engine.stop()
    }

    /**
     * Logout, restore and the DEK lock: drop the current voice, release the
     * engine with its clip bytes and forget which clips failed.
     */
    fun purge() {
        stop()
        // stop() skips the engine when no voice is current: a failed start may still hold its clip.
        if (engineLazy.isInitialized()) engine.stop()
        _failed.value = emptySet()
        _focus.value = null
    }

    /** 1× → 1.5× → 2× → 1×: the voice that plays speeds up at once, and so does every next one. */
    fun cycleSpeed() {
        val next = PlaybackSpeeds.nextVoice(_speed.value)
        _speed.value = next
        if (engineLazy.isInitialized()) engine.setSpeed(next)
        saveSpeed(next)
    }

    fun resume() {
        val cur = _now.value ?: return
        engine.resume()
        _now.value = cur.copy(playing = true)
        startTicker()
    }

    private fun begin(voice: VoiceSource, fromMs: Long) {
        _failed.update { it - voice.key }
        stopTicker()
        dropQueue()
        val started = runCatching {
            engine.setSpeed(_speed.value)
            engine.start(voice.bytes, fromMs)
        }
        if (started.isFailure) {
            fail(voice.key, started.exceptionOrNull())
            return
        }
        _now.value = VoiceNow(
            key = voice.key,
            title = voice.title,
            chat = voice.chat,
            positionMs = fromMs,
            durationMs = voice.durationMs,
            playing = true,
            messageId = voice.messageId,
        )
        startTicker()
        voice.onStart()
        upNext = voice.next?.let { load ->
            scope.async {
                runCatching { load() }
                    .onFailure { if (it is CancellationException) throw it else Timber.w(it, "next voice not loaded") }
                    .getOrNull()
            }
        }
    }

    /**
     * The voice ended: the loaded next one plays, or playback ends. While the
     * next one still loads, the ended voice stays on the bar at its end.
     */
    private fun ended() {
        val pending = upNext ?: return stop()
        upNext = null
        stopTicker()
        _now.value?.let { _now.value = it.copy(playing = false, positionMs = it.durationMs) }
        queueJob = scope.launch {
            val next = pending.await()
            queueJob = null
            if (next != null) begin(next, fromMs = 0) else stop()
        }
    }

    private fun dropQueue() {
        upNext?.cancel()
        upNext = null
        queueJob?.cancel()
        queueJob = null
    }

    private fun fail(key: String, cause: Throwable?) {
        Timber.w(cause, "voice note cannot be played")
        stop()
        _failed.update { it + key }
    }

    private fun startTicker() {
        if (ticker?.isActive == true) return
        ticker = scope.launch {
            while (isActive) {
                delay(tickMs)
                val cur = _now.value ?: break
                val length = engine.durationMs().takeIf { it > 0 } ?: cur.durationMs
                _now.value = cur.copy(positionMs = engine.positionMs(), durationMs = length)
            }
        }
    }

    private fun stopTicker() {
        ticker?.cancel()
        ticker = null
    }

    private inner class EngineEvents : VoiceEngine.Listener {
        override fun onPlayingChanged(playing: Boolean) {
            val cur = _now.value ?: return
            if (cur.playing == playing) return
            if (playing) startTicker() else stopTicker()
            _now.value = cur.copy(playing = playing, positionMs = engine.positionMs())
        }

        override fun onEnded() = ended()

        override fun onError(cause: Throwable) {
            val key = _now.value?.key ?: return
            fail(key, cause)
        }
    }
}
