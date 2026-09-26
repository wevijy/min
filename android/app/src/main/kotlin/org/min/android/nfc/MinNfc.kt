// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import android.content.Context
import android.nfc.NfcAdapter

/**
 * ONBOARD-1-NFC: наличие NFC — РАНТАЙМ-условие, а не допущение.
 *
 * На дешёвых аппаратах NFC нет вовсе, и `NfcAdapter.getDefaultAdapter`
 * возвращает там `null`. Поэтому `uses-feature` в манифесте стоит с
 * `required="false"` (иначе Play отфильтровал бы такие устройства из-за
 * необязательной фичи), а экран обмена деградирует на QR/ссылку.
 */
enum class NfcState {
    /** Железа нет — путь один: QR/ссылка. */
    NO_HARDWARE,

    /** Железо есть, но NFC выключен в системных настройках. */
    DISABLED,

    /** Готов к обмену. */
    READY,
}

object MinNfc {

    fun state(context: Context): NfcState {
        val adapter = NfcAdapter.getDefaultAdapter(context) ?: return NfcState.NO_HARDWARE
        return if (adapter.isEnabled) NfcState.READY else NfcState.DISABLED
    }
}
