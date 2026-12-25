// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.keepScreenOn
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.BarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import com.journeyapps.barcodescanner.camera.CameraSettings

/**
 * TASK-396: the camera inside the card sheet — zxing's [BarcodeView] without
 * the capture activity's decorations. It decodes continuously and hands every
 * QR text to [onFrame]; which of them belong to a card is the assembler's
 * call. A [android.view.TextureView] preview, because a SurfaceView punches
 * through the sheet's window and ignores the rounded clip. The camera follows
 * the lifecycle (paused in the background) and is released with the view.
 *
 * TASK-642: the focus is continuous. The library's default refocuses every
 * two seconds for as long as the camera is open, and the picture is out of
 * focus while it does; a card is read over many frames, not one.
 *
 * TASK-884: the screen stays on while the camera reads.
 */
@Composable
internal fun CardScanner(onFrame: (String) -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val latest by rememberUpdatedState(onFrame)
    val view = remember(context) {
        BarcodeView(context).apply {
            setUseTextureView(true)
            marginFraction = SCAN_MARGIN
            cameraSettings = CameraSettings().apply { isContinuousFocusEnabled = true }
            decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
            decodeContinuous { result -> result.text?.let { latest(it) } }
        }
    }
    DisposableEffect(lifecycle, view) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> view.resume()
                Lifecycle.Event.ON_PAUSE -> view.pause()
                else -> Unit
            }
        }
        // addObserver replays the events up to the current state, ON_RESUME included.
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            view.pause()
        }
    }
    AndroidView(factory = { view }, modifier = modifier.keepScreenOn())
}

/** Share of the preview left outside the decode window on each side. */
private const val SCAN_MARGIN = 0.05
