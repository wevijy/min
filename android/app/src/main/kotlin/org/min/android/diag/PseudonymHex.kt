// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

/**
 * TASK-461: an identifier that [DiagTree] lets into the journal as one hex
 * run, which the Rust journal's scrub turns into a pseudonym (`@…`), the way
 * TASK-464 made a BLE peer address one. A plain string argument reads as
 * [DiagTree.HIDDEN_ARG], so lines about one BLE link could not be told from
 * lines about another.
 *
 * Built from a MAC address ([ofMac]) or a destination hash ([ofHash]): at
 * least twelve hex digits, which the scrub takes as an identifier whatever
 * the digits are.
 */
class PseudonymHex private constructor(private val hex: String) {

    override fun toString(): String = hex

    companion object {
        private const val MAC_HEX_DIGITS = 12

        /** `AA:BB:CC:DD:EE:FF` as `aabbccddeeff`; anything else hides. */
        fun ofMac(mac: String?): Any {
            val hex = mac?.filter { it != ':' }?.lowercase() ?: return DiagTree.HIDDEN_ARG
            val whole = hex.length == MAC_HEX_DIGITS && hex.all { it in '0'..'9' || it in 'a'..'f' }
            return if (whole) PseudonymHex(hex) else DiagTree.HIDDEN_ARG
        }

        /**
         * TASK-821 K4: a destination hash in hex, as the node events carry
         * it; anything shorter than [MAC_HEX_DIGITS] or not hex hides.
         */
        fun ofHash(hash: String?): Any {
            val hex = hash?.lowercase() ?: return DiagTree.HIDDEN_ARG
            val whole = hex.length >= MAC_HEX_DIGITS && hex.all { it in '0'..'9' || it in 'a'..'f' }
            return if (whole) PseudonymHex(hex) else DiagTree.HIDDEN_ARG
        }
    }
}
