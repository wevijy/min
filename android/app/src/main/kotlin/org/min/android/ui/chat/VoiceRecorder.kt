// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Context
import android.media.MediaRecorder
import android.os.Build
import org.min.android.media.OggOpusPack
import timber.log.Timber
import java.io.File
import kotlin.math.sqrt

/**
 * MSGR-VOICE: a thin wrapper over `MediaRecorder` for voice notes.
 *
 * **MEDIA-VOICE-OPUS.** Previously it wrote M4A/AAC at 32 kbps: 30 seconds ≈ 120 KB,
 * i.e. ≈290 packets over `min-packet::LINK_MDU` (414 B). Opus at 16 kbps gives
 * the same to the ear for speech at 16 kHz mono, at half the cost — ≈145 packets.
 * `OutputFormat.OGG` and `AudioEncoder.OPUS` appeared in API 29, so the change
 * became possible only after raising `minSdk` 26 → 29 (the decision
 * of 2026-08-22: Android 8.0/8.1 were dropped).
 *
 * **Why a ladder of profiles, not one set of parameters.** `MediaRecorder`
 * does not accept every combination of container, codec and sample rate, and the set
 * of valid combinations depends on the device and the vendor firmware —
 * `prepare()` throws on an unsupported one. A single hard-coded profile
 * would mean "on some phones voice notes simply do not record", and
 * silently at that. So we try in order and take the first one that works; the last
 * step is the old AAC, so it will not be worse than before anywhere.
 *
 * **What is not here: DTX.** Trimming silence would save more than the bitrate itself
 * (on voice with pauses), but `MediaRecorder` does not expose it — it needs
 * `MediaCodec` with its own pipeline. That is separate work, and doing it blind,
 * without a measurement on a device, makes no sense.
 *
 * Lifecycle: one instance lives while the compose Composable is active;
 * `start()`/`stop()` are paired, and `release()` is mandatory in a DisposableEffect.
 */
class VoiceRecorder(private val ctx: Context) {

    /**
     * The recording profile. `ext` names the file only: the clip is shown
     * as voice by the `min:voice` mark `sendVoice` puts on it (TASK-332),
     * not by the extension.
     */
    private data class Profile(
        val outputFormat: Int,
        val encoder: Int,
        val ext: String,
        val samplingRate: Int,
        val bitRate: Int,
    )

    private var recorder: MediaRecorder? = null
    private var outputFile: File? = null
    private var activeProfile: Profile? = null

    /** Create a MediaRecorder, start recording to a temp file. */
    fun start(): Result<Unit> = runCatching {
        if (recorder != null) error("recorder already active")
        val failures = mutableListOf<String>()
        for (profile in PROFILES) {
            if (tryStart(profile, failures)) {
                activeProfile = profile
                return@runCatching
            }
        }
        error("no recording profile came up: ${failures.joinToString("; ")}")
    }

    /** One step of the ladder. `true` — recording started. */
    private fun tryStart(profile: Profile, failures: MutableList<String>): Boolean {
        val file = runCatching {
            File.createTempFile("voice_", ".${profile.ext}", ctx.cacheDir)
        }.getOrElse {
            failures += "${profile.ext}: temp file — ${it.message}"
            return false
        }
        @Suppress("DEPRECATION")
        val rec = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            MediaRecorder(ctx)
        } else {
            MediaRecorder()
        }
        val started = runCatching {
            rec.apply {
                setAudioSource(MediaRecorder.AudioSource.MIC)
                setOutputFormat(profile.outputFormat)
                setAudioEncoder(profile.encoder)
                setAudioChannels(1)
                setAudioSamplingRate(profile.samplingRate)
                setAudioEncodingBitRate(profile.bitRate)
                setOutputFile(file.absolutePath)
                prepare()
                start()
            }
        }
        if (started.isFailure) {
            // The step did not come up — clean up after ourselves and move on.
            // Without release() the next attempt hits the busy microphone,
            // and the ladder degrades into a single failure.
            runCatching { rec.release() }
            file.delete()
            failures += "${profile.ext}@${profile.samplingRate}: ${started.exceptionOrNull()?.message}"
            return false
        }
        Timber.d(
            "voice: profile %s %d Hz %d bps",
            profile.ext, profile.samplingRate, profile.bitRate,
        )
        recorder = rec
        outputFile = file
        return true
    }

    /**
     * Stop the recording. Returns `(filename, bytes)`, or `null` if
     * the recording was not started (recorder == null) or the file is empty.
     * An Opus clip goes out on fewer Ogg pages than recorded (TASK-905).
     */
    fun stop(): Pair<String, ByteArray>? {
        val rec = recorder ?: return null
        val file = outputFile ?: return null
        val ext = activeProfile?.ext ?: DEFAULT_EXT
        runCatching {
            rec.stop()
            rec.release()
        }
        recorder = null
        outputFile = null
        activeProfile = null
        val bytes = runCatching { file.readBytes() }.getOrNull()
        file.delete()
        if (bytes == null || bytes.isEmpty()) return null
        val ts = System.currentTimeMillis() / 1000
        return "voice_$ts.$ext" to OggOpusPack.pack(bytes)
    }

    /**
     * TASK-670: the loudest sample since the last call, 0..1, on a square-root
     * scale so speech fills the wave; 0 when nothing records.
     */
    fun level(): Float {
        val amplitude = recorder?.runCatching { maxAmplitude }?.getOrNull() ?: return 0f
        return sqrt(amplitude.toFloat() / MAX_AMPLITUDE).coerceIn(0f, 1f)
    }

    /** Emergency teardown without save (the dialog was dismissed). */
    fun cancel() {
        recorder?.runCatching { stop() }
        recorder?.runCatching { release() }
        recorder = null
        outputFile?.delete()
        outputFile = null
        activeProfile = null
    }

    private companion object {
        /** The extension in case the profile was lost: the previous behaviour. */
        const val DEFAULT_EXT = "m4a"

        /** The ceiling of `MediaRecorder.getMaxAmplitude`: a 16-bit sample. */
        const val MAX_AMPLITUDE = 32_767f

        /**
         * The order of steps: the cheap one on air first, the old AAC last.
         * 16 kHz is enough for speech; 48 kHz is the second step, because
         * some firmwares accept only it for Opus.
         */
        val PROFILES = listOf(
            Profile(MediaRecorder.OutputFormat.OGG, MediaRecorder.AudioEncoder.OPUS, "ogg", 16_000, 16_000),
            Profile(MediaRecorder.OutputFormat.OGG, MediaRecorder.AudioEncoder.OPUS, "ogg", 48_000, 16_000),
            Profile(MediaRecorder.OutputFormat.MPEG_4, MediaRecorder.AudioEncoder.AAC, "m4a", 16_000, 32_000),
        )
    }
}
