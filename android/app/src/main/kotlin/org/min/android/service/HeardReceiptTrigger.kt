// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-426: when the user starts a voice note of a 1:1 peer.
 *
 * [mark] asks the core to mark the voice heard in the store and, with
 * `receipt`, to tell the peer (`min:heard`). The store is the source of
 * truth: the receipt goes only on the voice's first start in its life, so
 * a replay — also after a restart — tells the peer nothing. The mark is
 * written with "Read receipts" off as well ([enabled] decides only
 * `receipt`): a voice first heard with the setting off is never reported,
 * also once the setting is back on.
 *
 * The set below only spares the store a call per replay in this process.
 * Not thread-safe: the owner calls it from Main.
 */
class HeardReceiptTrigger(
    private val enabled: () -> Boolean,
    private val mark: (peerHashHex: String, voiceTsF64: Double, receipt: Boolean) -> Unit,
) {

    private val seen = HashSet<Pair<String, Double>>()

    /** The user started the voice note of [peerHashHex] stamped [voiceTsF64]. */
    fun onVoiceStarted(peerHashHex: String, voiceTsF64: Double) {
        if (!seen.add(peerHashHex to voiceTsF64)) return
        mark(peerHashHex, voiceTsF64, enabled())
    }
}
