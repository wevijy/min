// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import android.content.Context
import android.nfc.NfcAdapter

/**
 * ONBOARD-1-NFC: NFC presence is a RUNTIME condition, not an assumption.
 *
 * On cheap hardware there is no NFC at all, and `NfcAdapter.getDefaultAdapter`
 * returns `null` there. That is why `uses-feature` in the manifest is set with
 * `required="false"` (otherwise Play would filter such devices out over an
 * optional feature), and the exchange screen degrades to QR/link.
 */
enum class NfcState {
    /** No hardware — the only path is QR/link. */
    NO_HARDWARE,

    /** Hardware is present, but NFC is off in system settings. */
    DISABLED,

    /** Ready for exchange. */
    READY,
}

object MinNfc {

    fun state(context: Context): NfcState {
        val adapter = NfcAdapter.getDefaultAdapter(context) ?: return NfcState.NO_HARDWARE
        return if (adapter.isEnabled) NfcState.READY else NfcState.DISABLED
    }
}
