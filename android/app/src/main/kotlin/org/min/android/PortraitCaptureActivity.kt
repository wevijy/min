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
     * MSGR-SCRSEC item-5: QR-сканер — ОТДЕЛЬНАЯ Activity, вне окна
     * [MainActivity] с его FLAG_SECURE. Без этого экран скана (камера +
     * свой/чужой QR-контакт) оставался единственной поверхностью, доступной
     * для скриншота/записи/recents-thumbnail при глобально включённой защите.
     * Применяем тот же pref [MinApp.screenSecurity] (default ON) — покрытие
     * FLAG_SECURE становится полным по всем Activity приложения.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (MinApp.from(this).screenSecurity) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
