// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.media.VOICE_RECORD_LIMIT_MS

/** What [VoiceRecording] needs of [VoiceRecorder]; a fake in tests. */
internal interface VoiceCapture {
    fun start(): Result<Unit>

    /** The clip as `(filename, bytes)`, or `null` if nothing was recorded. */
    fun stop(): Pair<String, ByteArray>?

    fun cancel()
}

internal fun VoiceRecorder.asCapture(): VoiceCapture = object : VoiceCapture {
    override fun start() = this@asCapture.start()
    override fun stop() = this@asCapture.stop()
    override fun cancel() = this@asCapture.cancel()
}

/**
 * TASK-415: one voice note being recorded, under [limitMs]. The dialog calls
 * [tick] on its clock; the tick that reaches the limit stops the recording
 * and hands the clip to [onSend], exactly as «Send» ([finish]) does.
 */
internal class VoiceRecording(
    private val capture: VoiceCapture,
    private val nowMs: () -> Long,
    private val onSend: (String, ByteArray) -> Unit,
    val limitMs: Long = VOICE_RECORD_LIMIT_MS,
) {
    /** Whether the microphone is on. */
    var recording: Boolean = false
        private set

    private var startedAt = 0L
    private var elapsed = 0L
    private var over = false

    /** Start the recorder; `true` if it is recording. */
    fun begin(): Boolean {
        if (recording || over) return recording
        capture.start().onSuccess {
            startedAt = nowMs()
            recording = true
        }
        return recording
    }

    /** The time recorded, never past [limitMs]; reaching it sends the clip. */
    fun tick(): Long {
        if (!recording) return elapsed
        elapsed = (nowMs() - startedAt).coerceIn(0L, limitMs)
        if (elapsed >= limitMs) finish()
        return elapsed
    }

    /** «Send»: stop and hand the clip to [onSend], once. */
    fun finish() {
        if (!recording) return
        recording = false
        over = true
        capture.stop()?.let { (name, bytes) -> onSend(name, bytes) }
    }

    /** The dialog went away: drop the clip. */
    fun cancel() {
        recording = false
        over = true
        capture.cancel()
    }
}

/** Whole seconds left before the limit, rounded up: "0:01" until the very end. */
internal fun secondsLeft(elapsedMs: Long, limitMs: Long): Long =
    ((limitMs - elapsedMs).coerceAtLeast(0L) + 999L) / 1000L
