// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * A [VoiceEngine] that plays nothing: it records what it was asked to do and
 * lets a test move its clock and fire the events a real player would.
 */
class FakeVoiceEngine : VoiceEngine {
    var listener: VoiceEngine.Listener? = null
    var loaded: ByteArray? = null
    var playing = false
    var position = 0L
    var duration = 0L
    var starts = 0
    var stops = 0
    val seeks = mutableListOf<Long>()

    /** Set ⇒ [start] throws it, as a clip the decoder refuses. */
    var startFails: Throwable? = null

    override fun listen(listener: VoiceEngine.Listener) {
        this.listener = listener
    }

    override fun start(bytes: ByteArray, fromMs: Long) {
        startFails?.let { throw it }
        loaded = bytes
        position = fromMs
        playing = true
        starts++
        startSpeeds += lastSpeed
    }

    override fun resume() {
        playing = true
    }

    override fun pause() {
        playing = false
    }

    override fun seekTo(ms: Long) {
        position = ms
        seeks += ms
    }

    override fun stop() {
        loaded = null
        playing = false
        stops++
    }

    /** The playback speed the engine was last given. */
    var lastSpeed = 1f

    /** The speed the clip of each [start] began at, in order. */
    val startSpeeds = mutableListOf<Float>()

    override fun setSpeed(speed: Float) {
        lastSpeed = speed
    }

    override fun positionMs(): Long = position

    override fun durationMs(): Long = duration
}
