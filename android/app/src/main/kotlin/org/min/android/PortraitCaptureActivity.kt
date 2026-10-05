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
     * TASK-213: FLAG_SECURE всегда, а не по тоглу [MinApp.selfScreenSecurity]:
     * сканер читает и приглашения в группу/ростер, а приглашение даёт
     * членство. Показывающая сторона закрыта независимо от тоглов
     * (`MinDialog(secure = true)`), снимающая — тоже. Отдельной Activity не
     * достаётся и гашение снимка в «недавних» от замка в [MainActivity].
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}
