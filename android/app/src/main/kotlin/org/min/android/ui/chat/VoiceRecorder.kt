package org.min.android.ui.chat

import android.content.Context
import android.media.MediaRecorder
import android.os.Build
import java.io.File

/**
 * MSGR-VOICE: тонкая обёртка над `MediaRecorder` для voice-notes.
 *
 * Формат: M4A/AAC ~32 kbps mono — работает на minSdk 26+; 30-секундный
 * клип ≈ 120KB (входит в R4d opportunistic-budget).
 *
 * Lifecycle: один экземпляр живёт пока compose Composable активен;
 * `start()`/`stop()` парные, `release()` обязателен в DisposableEffect.
 */
class VoiceRecorder(private val ctx: Context) {
    private var recorder: MediaRecorder? = null
    private var outputFile: File? = null

    /** Создать MediaRecorder, начать запись во временный файл. */
    fun start(): Result<Unit> = runCatching {
        if (recorder != null) error("recorder уже активен")
        val file = File.createTempFile("voice_", ".m4a", ctx.cacheDir)
        outputFile = file
        @Suppress("DEPRECATION")
        val rec = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            MediaRecorder(ctx)
        } else {
            MediaRecorder()
        }
        rec.apply {
            setAudioSource(MediaRecorder.AudioSource.MIC)
            setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            setAudioChannels(1)
            setAudioSamplingRate(16_000)
            setAudioEncodingBitRate(32_000)
            setOutputFile(file.absolutePath)
            prepare()
            start()
        }
        recorder = rec
    }

    /**
     * Остановить запись. Возвращает `(filename, bytes)` либо `null` если
     * запись не была запущена (recorder == null) или файл пуст.
     */
    fun stop(): Pair<String, ByteArray>? {
        val rec = recorder ?: return null
        val file = outputFile ?: return null
        runCatching {
            rec.stop()
            rec.release()
        }
        recorder = null
        outputFile = null
        val bytes = runCatching { file.readBytes() }.getOrNull()
        file.delete()
        if (bytes == null || bytes.isEmpty()) return null
        val ts = System.currentTimeMillis() / 1000
        return "voice_$ts.m4a" to bytes
    }

    /** Аварийный teardown без save (диалог dismissed). */
    fun cancel() {
        recorder?.runCatching { stop() }
        recorder?.runCatching { release() }
        recorder = null
        outputFile?.delete()
        outputFile = null
    }
}
