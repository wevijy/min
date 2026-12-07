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
        Timber.i("TASK-577 video decoder %s (init %d ms)", decoderName, initializationDurationMs)
    }

    override fun onVideoInputFormatChanged(
        eventTime: AnalyticsListener.EventTime,
        format: Format,
        decoderReuseEvaluation: DecoderReuseEvaluation?,
    ) {
        Timber.i(
            "TASK-577 video format %s %s %dx%d %.1f fps, %d bit/s",
            format.sampleMimeType,
            format.codecs,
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
