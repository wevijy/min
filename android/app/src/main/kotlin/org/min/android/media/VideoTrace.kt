// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import androidx.annotation.OptIn
import androidx.media3.common.Format
import androidx.media3.common.VideoSize
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.DecoderReuseEvaluation
import androidx.media3.exoplayer.analytics.AnalyticsListener
import timber.log.Timber

/**
 * TASK-577: where a video loses its picture. On the Redmi (Android 11, MTK
 * decoder) a large H.264 file played sound only, while a smaller one of the
 * same format showed. The cause is not named; this writes to the log the
 * events that tell the candidates apart: which decoder opened and for what
 * format, whether the first frame was rendered, the video size, dropped
 * frames and codec errors. Field reports carry the log.
 *
 * No file name or id goes to the log: only the codec, the format and
 * counts.
 */
@OptIn(UnstableApi::class)
internal class VideoTrace : AnalyticsListener {
    override fun onVideoDecoderInitialized(
        eventTime: AnalyticsListener.EventTime,
        decoderName: String,
        initializedTimestampMs: Long,
        initializationDurationMs: Long,
    ) {
        Timber.i(
            "TASK-577 video decoder %s %s (init %d ms)",
            DecoderKind.of(decoderName),
            DecoderVendor.of(decoderName),
            initializationDurationMs,
        )
    }

    override fun onVideoInputFormatChanged(
        eventTime: AnalyticsListener.EventTime,
        format: Format,
        decoderReuseEvaluation: DecoderReuseEvaluation?,
    ) {
        Timber.i(
            "TASK-577 video format %s profile %d level %d %dx%d %.1f fps, %d bit/s",
            VideoCodec.of(format.sampleMimeType),
            AvcProfile.profileOf(format.codecs),
            AvcProfile.levelOf(format.codecs),
            format.width,
            format.height,
            format.frameRate,
            format.bitrate,
        )
    }

    override fun onRenderedFirstFrame(eventTime: AnalyticsListener.EventTime, output: Any, renderTimeMs: Long) {
        Timber.i("TASK-577 video first frame at %d ms of the media", eventTime.currentPlaybackPositionMs)
    }

    override fun onVideoSizeChanged(eventTime: AnalyticsListener.EventTime, videoSize: VideoSize) {
        Timber.i("TASK-577 video size %dx%d", videoSize.width, videoSize.height)
    }

    override fun onDroppedVideoFrames(eventTime: AnalyticsListener.EventTime, droppedFrames: Int, elapsedMs: Long) {
        Timber.w("TASK-577 video dropped %d frames in %d ms", droppedFrames, elapsedMs)
    }

    override fun onVideoCodecError(eventTime: AnalyticsListener.EventTime, videoCodecError: Exception) {
        Timber.w(videoCodecError, "TASK-577 video codec error")
    }

    override fun onVideoDisabled(
        eventTime: AnalyticsListener.EventTime,
        decoderCounters: androidx.media3.exoplayer.DecoderCounters,
    ) {
        decoderCounters.ensureUpdated()
        Timber.i(
            "TASK-577 video done: rendered %d, dropped %d, skipped %d, decoder inits %d",
            decoderCounters.renderedOutputBufferCount,
            decoderCounters.droppedBufferCount,
            decoderCounters.skippedOutputBufferCount,
            decoderCounters.decoderInitCount,
        )
    }
}

/*
 * The bug-report journal (DiagTree) hides every string argument, so what the
 * trace needs from a decoder name or a format string goes through as an enum
 * or a number. Decoder names come from the device's codec list, not from the
 * user, but the filter does not know that.
 */

/** Software decoders ship with Android; everything else is the vendor's hardware. */
internal enum class DecoderKind {
    SOFTWARE, HARDWARE;

    companion object {
        fun of(name: String): DecoderKind {
            val n = name.lowercase()
            return if (n.startsWith("c2.android.") || n.startsWith("omx.google.")) SOFTWARE else HARDWARE
        }
    }
}

/** The chip vendor named by the second segment of a codec name (`OMX.MTK.…`, `c2.qti.…`). */
internal enum class DecoderVendor(private vararg val marks: String) {
    ANDROID("android", "google"),
    MTK("mtk"),
    QUALCOMM("qcom", "qti"),
    EXYNOS("exynos", "sec"),
    HISILICON("hisi"),
    UNISOC("sprd", "unisoc"),
    OTHER;

    companion object {
        fun of(name: String): DecoderVendor {
            val segment = name.lowercase().split('.').getOrNull(1) ?: return OTHER
            return entries.firstOrNull { segment in it.marks } ?: OTHER
        }
    }
}

/** The video codec of a format's sample MIME type. */
internal enum class VideoCodec(private val mime: String?) {
    H264("video/avc"),
    HEVC("video/hevc"),
    VP8("video/x-vnd.on2.vp8"),
    VP9("video/x-vnd.on2.vp9"),
    AV1("video/av01"),
    MPEG4("video/mp4v-es"),
    OTHER(null);

    companion object {
        fun of(mime: String?): VideoCodec = entries.firstOrNull { it.mime != null && it.mime == mime } ?: OTHER
    }
}

/**
 * H.264 profile and level from an RFC 6381 `avc1.PPCCLL` codecs string
 * (`avc1.64001F` is High, level 3.1); -1 when the string is not that form.
 */
internal object AvcProfile {
    private val AVC = Regex("^avc[13]\\.([0-9A-Fa-f]{2})[0-9A-Fa-f]{2}([0-9A-Fa-f]{2})$")

    fun profileOf(codecs: String?): Int = part(codecs, 1)

    fun levelOf(codecs: String?): Int = part(codecs, 2)

    private fun part(codecs: String?, group: Int): Int =
        codecs?.let { AVC.find(it) }?.groupValues?.get(group)?.toInt(HEX) ?: UNKNOWN

    private const val HEX = 16
    private const val UNKNOWN = -1
}
