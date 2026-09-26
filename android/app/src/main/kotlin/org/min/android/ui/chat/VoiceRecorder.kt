// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Context
import android.media.MediaRecorder
import android.os.Build
import timber.log.Timber
import java.io.File

/**
 * MSGR-VOICE: тонкая обёртка над `MediaRecorder` для voice-notes.
 *
 * **MEDIA-VOICE-OPUS.** Раньше писалось M4A/AAC 32 kbps: 30 секунд ≈ 120 КБ,
 * то есть ≈290 пакетов по `min-packet::LINK_MDU` (414 Б). Opus на 16 kbps даёт
 * то же на слух для речи 16 кГц моно вдвое дешевле — ≈145 пакетов.
 * `OutputFormat.OGG` и `AudioEncoder.OPUS` появились в API 29, поэтому правка
 * стала возможна только после подъёма `minSdk` 26 → 29 (решение автора
 * 2026-08-22, Android 8.0/8.1 отпали).
 *
 * **Почему лестница профилей, а не один набор параметров.** `MediaRecorder`
 * принимает не любую комбинацию контейнера, кодека и частоты, и набор
 * допустимых комбинаций зависит от устройства и вендорской прошивки —
 * `prepare()` кидает на неподдерживаемой. Один жёстко заданный профиль
 * означал бы «на части телефонов голосовые просто не записываются», причём
 * молча. Поэтому пробуем по порядку и берём первый заработавший; последняя
 * ступень — прежний AAC, то есть хуже, чем было, не станет нигде.
 *
 * **Чего здесь нет: DTX.** Обрезка тишины дала бы больше, чем сам битрейт
 * (на голосовой с паузами), но `MediaRecorder` её не выставляет — нужен
 * `MediaCodec` со своим конвейером. Это отдельная работа, и делать её вслепую,
 * без замера на устройстве, смысла нет.
 *
 * Lifecycle: один экземпляр живёт пока compose Composable активен;
 * `start()`/`stop()` парные, `release()` обязателен в DisposableEffect.
 */
class VoiceRecorder(private val ctx: Context) {

    /**
     * Профиль записи. `ext` обязан совпадать с тем, что распознаёт
     * `Bubble.kt` как голосовое (`.m4a` / `.opus` / `.ogg`) — иначе клип
     * приедет обычным файлом без плеера.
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

    /** Создать MediaRecorder, начать запись во временный файл. */
    fun start(): Result<Unit> = runCatching {
        if (recorder != null) error("recorder уже активен")
        val failures = mutableListOf<String>()
        for (profile in PROFILES) {
            if (tryStart(profile, failures)) {
                activeProfile = profile
                return@runCatching
            }
        }
        error("ни один профиль записи не поднялся: ${failures.joinToString("; ")}")
    }

    /** Одна ступень лестницы. `true` — запись пошла. */
    private fun tryStart(profile: Profile, failures: MutableList<String>): Boolean {
        val file = runCatching {
            File.createTempFile("voice_", ".${profile.ext}", ctx.cacheDir)
        }.getOrElse {
            failures += "${profile.ext}: temp-файл — ${it.message}"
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
            // Ступень не поднялась — прибираем за собой и идём дальше.
            // Без release() следующая попытка упирается в занятый микрофон,
            // и лестница вырождается в один отказ.
            runCatching { rec.release() }
            file.delete()
            failures += "${profile.ext}@${profile.samplingRate}: ${started.exceptionOrNull()?.message}"
            return false
        }
        Timber.d(
            "voice: профиль %s %d Hz %d bps",
            profile.ext, profile.samplingRate, profile.bitRate,
        )
        recorder = rec
        outputFile = file
        return true
    }

    /**
     * Остановить запись. Возвращает `(filename, bytes)` либо `null` если
     * запись не была запущена (recorder == null) или файл пуст.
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
        return "voice_$ts.$ext" to bytes
    }

    /** Аварийный teardown без save (диалог dismissed). */
    fun cancel() {
        recorder?.runCatching { stop() }
        recorder?.runCatching { release() }
        recorder = null
        outputFile?.delete()
        outputFile = null
        activeProfile = null
    }

    private companion object {
        /** Расширение на случай, если профиль потерялся: прежнее поведение. */
        const val DEFAULT_EXT = "m4a"

        /**
         * Порядок ступеней: сначала дешёвый по эфиру, последним — прежний AAC.
         * 16 кГц для речи достаточно; 48 кГц — вторая ступень, потому что
         * часть прошивок принимает у Opus только её.
         */
        val PROFILES = listOf(
            Profile(MediaRecorder.OutputFormat.OGG, MediaRecorder.AudioEncoder.OPUS, "ogg", 16_000, 16_000),
            Profile(MediaRecorder.OutputFormat.OGG, MediaRecorder.AudioEncoder.OPUS, "ogg", 48_000, 16_000),
            Profile(MediaRecorder.OutputFormat.MPEG_4, MediaRecorder.AudioEncoder.AAC, "m4a", 16_000, 32_000),
        )
    }
}
