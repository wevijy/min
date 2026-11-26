// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-426: when the user starts a voice note of a 1:1 peer.
 *
 * [mark] asks the core to mark the voice heard in the store and, with
 * `receipt`, to tell the peer (`min:heard`). The store is the source of
 * truth: the receipt goes once in the voice's life, so a replay — also
 * after a restart — tells the peer nothing. The mark is written with
 * "Read receipts" off as well ([enabled] decides only `receipt`); a voice
 * heard with the setting off is reported when it is heard again with the
 * setting on (TASK-415), not when the setting is turned on.
 *
 * The set below only spares the store a call per replay in this process,
 * per state of the setting: a start with it off does not stand for one
 * with it on. Not thread-safe: the owner calls it from Main.
 */
class HeardReceiptTrigger(
    private val enabled: () -> Boolean,
    private val mark: (peerHashHex: String, voiceTsF64: Double, receipt: Boolean) -> Unit,
) {

    private val seen = HashSet<Triple<String, Double, Boolean>>()

    /** The user started the voice note of [peerHashHex] stamped [voiceTsF64]. */
    fun onVoiceStarted(peerHashHex: String, voiceTsF64: Double) {
        val receipt = enabled()
        if (!seen.add(Triple(peerHashHex, voiceTsF64, receipt))) return
        mark(peerHashHex, voiceTsF64, receipt)
    }
}
