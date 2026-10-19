// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import timber.log.Timber

/**
 * ONBOARD-1-NFC: the "show" side emulates a card (HCE).
 *
 * Beam (NDEF phone-to-phone push) was removed in API 34, so the two sides
 * cannot be symmetric: one pretends to be a card, the other reads it.
 * TASK-398: the reader writes its own card back in the same session, so
 * one tap moves both cards; who reads and who is read is settled by the
 * exchange screen, not by the user.
 *
 * The protocol lives in [MinCardSession] (held by [MinCardHolder]); the
 * service only forwards APDUs. A field drop leaves no half-session: the
 * next tap starts over at SELECT, see [MinCardApdu].
 */
class MinCardApduService : HostApduService() {

    override fun processCommandApdu(commandApdu: ByteArray?, extras: Bundle?): ByteArray {
        val apdu = commandApdu ?: return MinCardApdu.statusOnly(MinCardApdu.SW_FAILED)
        return MinCardHolder.session.process(apdu)
    }

    /**
     * The field is gone or the reader selected another AID: the session ends
     * here and the screen hears how far it got.
     */
    override fun onDeactivated(reason: Int) {
        Timber.d("nfc: HCE deactivated, reason=%d", reason)
        MinCardHolder.deactivated()
    }
}
