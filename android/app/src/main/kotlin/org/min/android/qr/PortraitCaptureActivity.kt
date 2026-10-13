// SPDX-License-Identifier: Apache-2.0
package org.min.android.qr

import android.os.Bundle
import android.view.WindowManager
import com.journeyapps.barcodescanner.CaptureActivity

/**
 * FT-2: portrait capture screen for scanning contact QR codes. The default
 * `CaptureActivity` from zxing-android-embedded forces sensor-landscape, which
 * made the screen rotate even with auto-rotate off. The orientation of
 * this subclass is hard-coded via `android:screenOrientation="portrait"` in
 * the manifest; `setOrientationLocked(true)` on the calling side locks it.
 */
class PortraitCaptureActivity : CaptureActivity() {
    /**
     * SCRSEC-2: the QR scanner is a SEPARATE Activity, outside the [MainActivity] window.
     * TASK-213: FLAG_SECURE always, not per the [MinApp.selfScreenSecurity] toggle:
     * the scanner also reads group/roster invitations, and an invitation grants
     * membership. The displaying side is protected independently of the toggles
     * (`MinDialog(secure = true)`), and so is the side that takes screenshots.
     * The separate Activity does not inherit the recents-snapshot blanking
     * on lock from [MainActivity].
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}
