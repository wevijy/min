// SPDX-License-Identifier: Apache-2.0
package org.min.android.qr

import android.view.WindowManager
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-213 (AUDIT-3, LOW): the QR scanner set FLAG_SECURE only when the
 * user had turned on "block screenshots". The scanner also reads roster
 * and group invites, and an invite grants membership: the side that shows
 * it is secure regardless of the toggles (MinDialog(secure = true)), so the
 * side that films it must be too. It is also a separate Activity, so the
 * app lock's recents blanking in MainActivity does not reach it.
 */
@RunWith(RobolectricTestRunner::class)
class ScannerWindowSecurityTest {

    @Test
    fun the_scanner_window_is_secure_with_every_toggle_off() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        // Control of the scene: the user's own toggle is off (the default).
        assertFalse("scene: selfScreenSecurity must be off", app.selfScreenSecurity)

        val activity = Robolectric.buildActivity(PortraitCaptureActivity::class.java).create().get()
        val flags = activity.window.attributes.flags
        assertTrue(
            "the scanner can be captured while it films an invite QR",
            flags and WindowManager.LayoutParams.FLAG_SECURE != 0,
        )
    }

    @Test
    fun the_card_scanner_window_is_secure_too() {
        val activity = Robolectric.buildActivity(IntroQrScanActivity::class.java).create().get()
        val flags = activity.window.attributes.flags
        assertTrue(
            "the card scanner can be captured while it films the other phone",
            flags and WindowManager.LayoutParams.FLAG_SECURE != 0,
        )
    }
}
