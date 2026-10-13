// SPDX-License-Identifier: Apache-2.0
package org.min.android.qr

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.CaptureManager
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import org.min.android.R

/**
 * Reads a contact card shown as a loop of QR frames ([IntroQr]). Unlike
 * [PortraitCaptureActivity], which returns the first code it sees, this one
 * keeps decoding until [IntroQrAssembler] has the whole card, and returns
 * its bytes in [EXTRA_CARD]. Whether the card is genuine is decided by the
 * caller's `intro_card_import`.
 *
 * [CaptureManager] is kept for the camera permission and the lifecycle;
 * its single-shot `decode()` is not called.
 */
class IntroQrScanActivity : Activity() {
    private lateinit var scanner: DecoratedBarcodeView
    private lateinit var capture: CaptureManager
    private val assembler = IntroQrAssembler()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The same rule as for the other scanner: a filmed screen is never captured.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        scanner = DecoratedBarcodeView(this)
        setContentView(scanner)
        scanner.barcodeView.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
        scanner.setStatusText(getString(R.string.intro_qr_aim))
        capture = CaptureManager(this, scanner)
        capture.initializeFromIntent(intent, savedInstanceState)
        scanner.decodeContinuous { result -> result.text?.let(::onFrame) }
    }

    private fun onFrame(text: String) {
        when (val offer = assembler.offer(text)) {
            IntroQrAssembler.Offer.Ignored -> Unit
            is IntroQrAssembler.Offer.Progress ->
                scanner.setStatusText(getString(R.string.intro_qr_progress, offer.received, offer.total))
            IntroQrAssembler.Offer.Corrupt -> scanner.setStatusText(getString(R.string.intro_qr_corrupt))
            is IntroQrAssembler.Offer.Complete -> {
                setResult(RESULT_OK, Intent().putExtra(EXTRA_CARD, offer.card))
                finish()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        capture.onResume()
    }

    override fun onPause() {
        super.onPause()
        capture.onPause()
    }

    override fun onDestroy() {
        super.onDestroy()
        capture.onDestroy()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        capture.onSaveInstanceState(outState)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        capture.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }

    companion object {
        /** The collected card bytes in the result intent. */
        const val EXTRA_CARD = "org.min.android.INTRO_CARD"
    }
}
