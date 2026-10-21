// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-426: when a "heard" receipt goes to a 1:1 peer.
 *
 * The user started a voice note of the peer: [send] asks the core to tell
 * the peer (`min:heard`), once per voice note in this process — a replay or a
 * seek says nothing new. [enabled] is the "Read receipts" setting: off,
 * nothing goes and the start is not remembered, so a voice started again
 * once the setting is back on is reported then.
 *
 * Not thread-safe: the owner calls it from Main.
 */
class HeardReceiptTrigger(
    private val enabled: () -> Boolean,
    private val send: (peerHashHex: String, voiceTsF64: Double) -> Unit,
) {

    private val sent = HashSet<Pair<String, Double>>()

    /** The user started the voice note of [peerHashHex] stamped [voiceTsF64]. */
    fun onVoiceStarted(peerHashHex: String, voiceTsF64: Double) {
        if (!enabled()) return
        if (!sent.add(peerHashHex to voiceTsF64)) return
        send(peerHashHex, voiceTsF64)
    }
}
