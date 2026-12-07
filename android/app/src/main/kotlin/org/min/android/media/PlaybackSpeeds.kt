// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.text.NumberFormat
import java.util.Locale

/**
 * TASK-662: the playback speeds the app offers. Voice notes cycle through
 * [VOICE] by a tap, one value for the whole app (as in Telegram); a video
 * picks one of [VIDEO]. Both players keep the pitch: media3 stretches time,
 * not frequency (`setPlaybackSpeed`).
 */
object PlaybackSpeeds {
    const val NORMAL = 1f

    val VOICE: List<Float> = listOf(NORMAL, 1.5f, 2f)

    val VIDEO: List<Float> = listOf(0.5f, NORMAL, 1.25f, 1.5f, 2f)

    /** The voice speed after [speed]; one off the cycle starts it over. */
    fun nextVoice(speed: Float): Float {
        val i = VOICE.indexOf(speed)
        return if (i < 0) NORMAL else VOICE[(i + 1) % VOICE.size]
    }

    /** [speed] if the voice cycle has it, else [NORMAL]: a stored value from elsewhere is not trusted. */
    fun voiceOrNormal(speed: Float): Float = if (speed in VOICE) speed else NORMAL

    /** "1,5" in Russian, "1.5" in English, "2" for a whole number; the "×" comes from the strings. */
    fun number(speed: Float, locale: Locale): String =
        NumberFormat.getNumberInstance(locale).apply { maximumFractionDigits = 2 }.format(speed.toDouble())
}
