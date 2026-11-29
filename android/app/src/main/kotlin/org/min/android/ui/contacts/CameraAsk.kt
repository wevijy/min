// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

/**
 * TASK-633: what the scan page offers about the camera. Refused "for good"
 * — after a second refusal, or "Don't ask again" — the system answers a new
 * request with "no" at once and shows nothing, so "Allow camera" did nothing;
 * from then on the button leads to Min's page in the settings.
 */
internal enum class CameraAsk {
    /** The camera is ours: the viewfinder runs. */
    GRANTED,

    /** The system still asks: "Allow camera" requests it. */
    ASK,

    /** Refused for good: only the settings can turn it on. */
    SETTINGS,
}

/**
 * What follows the system's answer to a camera request. [rationale] is
 * `shouldShowRequestPermissionRationale` after the answer: a refusal the
 * system would still ask about again has it set; a refusal for good has not.
 */
internal fun afterCameraAnswer(granted: Boolean, rationale: Boolean): CameraAsk = when {
    granted -> CameraAsk.GRANTED
    rationale -> CameraAsk.ASK
    else -> CameraAsk.SETTINGS
}
