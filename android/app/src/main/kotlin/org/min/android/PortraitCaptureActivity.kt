package org.min.android

import com.journeyapps.barcodescanner.CaptureActivity

/**
 * FT-2: портретный capture-экран для скана контакт-QR. Дефолтная
 * `CaptureActivity` из zxing-android-embedded форсит sensor-landscape, из-за
 * чего экран переворачивался даже при выключенном автоповороте. Ориентация
 * этого сабкласса жёстко задана `android:screenOrientation="portrait"` в
 * манифесте; `setOrientationLocked(true)` на вызывающей стороне фиксирует её.
 */
class PortraitCaptureActivity : CaptureActivity()
