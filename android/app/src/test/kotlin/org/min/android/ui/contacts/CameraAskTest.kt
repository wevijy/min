// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-633 п.4: with the camera refused for good, "Allow camera" did
 * nothing — the system answers "no" at once and shows no question. The
 * answer without a rationale leads to the settings; a refusal the system
 * still asks about keeps the request, and "yes" runs the camera (controls).
 */
class CameraAskTest {

    @Test
    fun camera_refused_for_good_leads_to_the_settings() {
        assertEquals(CameraAsk.SETTINGS, afterCameraAnswer(granted = false, rationale = false))
        assertEquals("refused once, asked again", CameraAsk.ASK, afterCameraAnswer(granted = false, rationale = true))
        assertEquals(CameraAsk.GRANTED, afterCameraAnswer(granted = true, rationale = false))
    }
}
