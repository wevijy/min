// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.Manifest
import android.content.pm.PackageManager
import android.os.SystemClock
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinHapticPlayer
import org.min.android.ui.theme.rememberMinHaptics

/** TASK-670: where a hold-to-record voice note stands. */
internal enum class VoiceHoldPhase {
    /** The microphone is off. */
    Idle,

    /** The finger is on the mic and the note records; letting go sends it. */
    Holding,

    /** Slid up: the note records hands-free until «Send» or «Delete». */
    Locked,
}

/** TASK-670: what the bar says over the mic when a press recorded nothing. */
internal enum class VoiceTip {
    /** The tap was too short to be a recording. */
    HoldToRecord,

    /** The microphone permission was refused. */
    NoPermission,

    /** The recorder would not start. */
    MicBusy,

    /** The recorder stopped with nothing in the file. */
    NothingRecorded,
}

/** A hold shorter than this is a tap: no note, a [VoiceTip.HoldToRecord] instead. */
internal const val SHORT_HOLD_MS = 500L

/** How far toward the start edge the finger slides to throw the note away. */
internal val VOICE_CANCEL_DRAG: Dp = 120.dp

/** How far up the finger slides to lock the note: about to the lock above the mic. */
internal val VOICE_LOCK_DRAG: Dp = 72.dp

/** How many microphone levels the live wave keeps, one per tick. */
internal const val VOICE_WAVE_SAMPLES = 64

/**
 * TASK-670: the hold-to-record gesture of the input bar's mic, Telegram's
 * way. [press] starts the microphone at once, so the first word is not lost;
 * letting go ([release]) sends, unless the hold was shorter than
 * [SHORT_HOLD_MS] — then the clip is dropped and the bar says how to record.
 * Sliding toward the start edge drops the note ([drag] past 1 of the cancel
 * way), sliding up locks it to record without the finger until [send] or
 * [drop]. The 10-minute limit still sends by itself ([tick], TASK-415).
 *
 * Feedback goes through [haptics] (TASK-658 vocabulary): start, lock, the stop
 * that sends, the cancel, and a failure.
 */
@Stable
internal class VoiceHold(
    private val capture: VoiceCapture,
    private val nowMs: () -> Long,
    private val hasMic: () -> Boolean,
    private val haptics: MinHapticPlayer,
    private val onSend: (String, ByteArray) -> Unit,
) {
    /** Asks for the microphone permission; set by [rememberVoiceHold]. */
    var askMic: () -> Unit = {}

    var phase by mutableStateOf(VoiceHoldPhase.Idle)
        private set

    /** The time recorded so far. */
    var elapsedMs by mutableLongStateOf(0L)
        private set

    /** How far the finger went toward the start edge, as a share of the cancel way. */
    var cancelPull by mutableFloatStateOf(0f)
        private set

    /** How far the finger went up, as a share of the lock way. */
    var lockPull by mutableFloatStateOf(0f)
        private set

    /** What the bar says over the mic, until [clearTip]. */
    var tip by mutableStateOf<VoiceTip?>(null)
        private set

    /** Microphone levels 0..1 of the last [VOICE_WAVE_SAMPLES] ticks, oldest first. */
    var levels by mutableStateOf<List<Float>>(emptyList())
        private set

    private var session: VoiceRecording? = null
    private var pressedAt = 0L

    /** The finger came down on the mic. */
    fun press() {
        if (phase != VoiceHoldPhase.Idle) return
        tip = null
        if (!hasMic()) {
            askMic()
            return
        }
        val rec = VoiceRecording(capture, nowMs, onSend)
        if (!rec.begin()) {
            fail(rec.failure ?: VoiceFailure.MIC_BUSY)
            return
        }
        session = rec
        pressedAt = nowMs()
        elapsedMs = 0L
        levels = emptyList()
        phase = VoiceHoldPhase.Holding
        haptics.play(MinHaptic.RecordStart)
    }

    /**
     * The finger moved while holding: [cancelPull] toward the start edge and
     * [lockPull] up, each as a share of its way. Reaching 1 acts.
     */
    fun drag(cancelPull: Float, lockPull: Float) {
        if (phase != VoiceHoldPhase.Holding) return
        this.cancelPull = cancelPull.coerceAtLeast(0f)
        this.lockPull = lockPull.coerceAtLeast(0f)
        when {
            cancelPull >= 1f -> drop()
            lockPull >= 1f -> lock()
        }
    }

    /** The finger lifted: send, or for a tap, drop and say how to record. */
    fun release() {
        if (phase != VoiceHoldPhase.Holding) return
        if (nowMs() - pressedAt < SHORT_HOLD_MS) {
            session?.cancel()
            end()
            tip = VoiceTip.HoldToRecord
            return
        }
        send()
    }

    /** «Send»: stop and hand the clip on. */
    fun send() {
        val rec = session ?: return
        haptics.play(MinHaptic.RecordStop)
        rec.finish()
        ended(rec)
    }

    /** «Delete», or a slide past the cancel way: the clip is thrown away. */
    fun drop() {
        val rec = session ?: return
        haptics.play(MinHaptic.RecordCancel)
        rec.cancel()
        end()
    }

    /** TalkBack's double tap: record hands-free at once, as after sliding up. */
    fun startLocked() {
        press()
        if (phase == VoiceHoldPhase.Holding) lock()
    }

    /** The clock of the bar: time, the live wave, and the limit that sends. */
    fun tick() {
        val rec = session ?: return
        elapsedMs = rec.tick()
        levels = (levels + capture.level()).takeLast(VOICE_WAVE_SAMPLES)
        if (!rec.recording) {
            haptics.play(MinHaptic.RecordStop)
            ended(rec)
        }
    }

    /** The answer to [askMic]: granted asks for the hold again, refused says so. */
    fun permission(granted: Boolean) {
        tip = if (granted) VoiceTip.HoldToRecord else VoiceTip.NoPermission
    }

    fun clearTip() {
        tip = null
    }

    /** The bar went away: a recording in progress is dropped without a word. */
    fun dispose() {
        session?.cancel()
        end()
    }

    private fun lock() {
        phase = VoiceHoldPhase.Locked
        cancelPull = 0f
        lockPull = 0f
        haptics.play(MinHaptic.RecordLock)
    }

    private fun ended(rec: VoiceRecording) {
        end()
        rec.failure?.let(::fail)
    }

    private fun fail(failure: VoiceFailure) {
        tip = when (failure) {
            VoiceFailure.MIC_BUSY -> VoiceTip.MicBusy
            VoiceFailure.NOTHING_RECORDED -> VoiceTip.NothingRecorded
        }
        haptics.play(MinHaptic.Failure)
    }

    private fun end() {
        session = null
        phase = VoiceHoldPhase.Idle
        cancelPull = 0f
        lockPull = 0f
    }
}

/**
 * The [VoiceHold] of a chat: the real recorder, the permission asked the way
 * the old dialog asked it, and a recording dropped when the chat goes away.
 */
@Composable
internal fun rememberVoiceHold(onSend: (String, ByteArray) -> Unit): VoiceHold {
    val ctx = LocalContext.current
    val send by rememberUpdatedState(onSend)
    val haptics = rememberMinHaptics()
    val hold = remember {
        VoiceHold(
            capture = VoiceRecorder(ctx).asCapture(),
            nowMs = SystemClock::elapsedRealtime,
            hasMic = {
                ctx.checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
            },
            haptics = haptics,
            onSend = { name, bytes -> send(name, bytes) },
        )
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        hold.permission(granted)
    }
    SideEffect { hold.askMic = { ask.launch(Manifest.permission.RECORD_AUDIO) } }
    DisposableEffect(hold) { onDispose { hold.dispose() } }
    return hold
}
