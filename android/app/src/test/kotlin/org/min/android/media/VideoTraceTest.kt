// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import androidx.media3.common.Format
import androidx.media3.common.MimeTypes
import androidx.media3.common.Timeline
import androidx.media3.common.VideoSize
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.DecoderCounters
import androidx.media3.exoplayer.analytics.AnalyticsListener
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.min.android.diag.DiagTree
import timber.log.Timber

/**
 * TASK-577: the video trace writes what tells "sound without picture"
 * apart — the decoder, the format, the first frame, the counts at the
 * end — and nothing that names the file.
 */
@UnstableApi
class VideoTraceTest {

    private val lines = mutableListOf<String>()
    private val tree = object : Timber.Tree() {
        override fun log(priority: Int, tag: String?, message: String, t: Throwable?) {
            lines += message
        }
    }

    @Before
    fun plant() = Timber.plant(tree)

    @After
    fun uproot() = Timber.uproot(tree)

    private val at = AnalyticsListener.EventTime(
        0L, Timeline.EMPTY, 0, null, 0L, Timeline.EMPTY, 0, null, 41_000L, 0L,
    )

    @Test
    fun the_trace_names_decoder_format_first_frame_and_counts() {
        val trace = VideoTrace()
        trace.onVideoDecoderInitialized(at, "OMX.MTK.VIDEO.DECODER.AVC", 0L, 12L)
        trace.onVideoInputFormatChanged(
            at,
            Format.Builder()
                .setSampleMimeType(MimeTypes.VIDEO_H264)
                .setCodecs("avc1.64001F")
                .setWidth(1280)
                .setHeight(720)
                .setFrameRate(30f)
                .setAverageBitrate(4_800_000)
                .build(),
            null,
        )
        trace.onRenderedFirstFrame(at, Any(), 0L)
        trace.onVideoSizeChanged(at, VideoSize(1280, 720))
        trace.onVideoDisabled(
            at,
            DecoderCounters().apply {
                renderedOutputBufferCount = 0
                droppedBufferCount = 7
                decoderInitCount = 1
            },
        )
        assertEquals(5, lines.size)
        assertTrue(lines[0], lines[0].contains("HARDWARE MTK"))
        assertTrue(lines[1], lines[1].contains("H264 profile 100 level 31") && lines[1].contains("1280x720"))
        assertTrue(lines[2], lines[2].contains("first frame at 41000 ms"))
        assertTrue(lines[4], lines[4].contains("rendered 0, dropped 7"))
        assertTrue("every line is tagged", lines.all { it.startsWith("TASK-577 ") })
    }

    /**
     * The bug report reads the journal, and [DiagTree] hides every string
     * argument. The trace is only worth a phone run if the decoder kind and
     * the format survive that filter.
     */
    @Test
    fun the_trace_survives_the_bug_report_filter() {
        val journal = mutableListOf<String>()
        val diag = DiagTree { _, _, text -> journal += text }
        Timber.plant(diag)
        try {
            val trace = VideoTrace()
            trace.onVideoDecoderInitialized(at, "OMX.MTK.VIDEO.DECODER.AVC", 0L, 12L)
            trace.onVideoInputFormatChanged(
                at,
                Format.Builder()
                    .setSampleMimeType(MimeTypes.VIDEO_H264)
                    .setCodecs("avc1.64001F")
                    .setWidth(1280)
                    .setHeight(720)
                    .build(),
                null,
            )
        } finally {
            Timber.uproot(diag)
        }
        assertEquals(2, journal.size)
        assertTrue(journal.toString(), journal.none { it.contains(DiagTree.HIDDEN_ARG) })
        assertTrue(journal[0], journal[0].contains("HARDWARE") && journal[0].contains("MTK"))
        assertTrue(journal[1], journal[1].contains("H264") && journal[1].contains("profile 100 level 31"))
    }
}
