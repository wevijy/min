// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.media.OggOpusPack
import org.min.android.media.androidClip
import org.robolectric.RobolectricTestRunner

/** TASK-905: the clip that leaves the recorder is the packed one. */
@RunWith(RobolectricTestRunner::class)
class VoiceRecorderPackTest {

    @Test
    fun the_recorder_hands_out_the_packed_clip() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val recorder = VoiceRecorder(ctx)
        recorder.start().getOrThrow()
        val file = ctx.cacheDir.listFiles().orEmpty().single { it.name.startsWith("voice_") }
        val clip = androidClip(frames = 120)
        file.writeBytes(clip)

        val (name, bytes) = checkNotNull(recorder.stop())

        assertTrue(name.endsWith(".ogg"))
        assertTrue("the pages were joined: ${bytes.size} of ${clip.size}", bytes.size < clip.size)
        assertArrayEquals(OggOpusPack.pack(clip), bytes)
    }
}
