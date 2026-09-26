// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.os.Bundle
import android.view.WindowManager
import com.journeyapps.barcodescanner.CaptureActivity

/**
 * FT-2: портретный capture-экран для скана контакт-QR. Дефолтная
 * `CaptureActivity` из zxing-android-embedded форсит sensor-landscape, из-за
 * чего экран переворачивался даже при выключенном автоповороте. Ориентация
 * этого сабкласса жёстко задана `android:screenOrientation="portrait"` в
 * манифесте; `setOrientationLocked(true)` на вызывающей стороне фиксирует её.
 */
class PortraitCaptureActivity : CaptureActivity() {
    /**
     * SCRSEC-2: QR-сканер — ОТДЕЛЬНАЯ Activity, вне окна [MainActivity].
     * Это НЕ экран чата (per-conversation noss неприменим), поэтому следует
     * базовому тоглу B [MinApp.selfScreenSecurity] (self-block, default OFF):
     * включён B ⇒ камера+свой/чужой QR не скринятся, как и остальное приложение.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (MinApp.from(this).selfScreenSecurity) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
