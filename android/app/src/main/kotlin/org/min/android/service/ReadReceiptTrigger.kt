// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-418: when a read receipt goes to a 1:1 peer.
 *
 * It used to go only when a chat was opened, so a message read in a chat
 * already on screen was acknowledged the next time the chat was opened. Now
 * it goes when the chat comes on screen (opened, or the app back in the
 * foreground on it) and when a message lands in the chat on screen. A chat
 * left open behind the home screen is not on screen: what arrives there
 * waits for the return. Each receipt names the newest message of the peer
 * (`mark_chat_read` reads the cursor), so a later one covers an earlier.
 *
 * TASK-427: the same moments mark the chat read in the store, so the mark
 * survives a restart. That goes always; [enabled] is the "Read receipts"
 * setting and decides only whether [send] is also asked for a receipt.
 *
 * Not thread-safe: the owner calls it from Main.
 */
class ReadReceiptTrigger(
    private val enabled: () -> Boolean,
    private val send: (peerHashHex: String, receipt: Boolean) -> Unit,
) {

    private var onScreen: String? = null

    /** The chat with [peerHashHex] is on screen now. */
    fun onChatVisible(peerHashHex: String) {
        onScreen = peerHashHex
        fire(peerHashHex)
    }

    /** The chat with [peerHashHex] left the screen (closed, or the app went to the background). */
    fun onChatHidden(peerHashHex: String) {
        if (onScreen == peerHashHex) onScreen = null
    }

    /** TASK-515 (6): whether the chat with [peerHashHex] is on screen now. */
    fun isOnScreen(peerHashHex: String): Boolean = onScreen == peerHashHex

    /** A message from [peerHashHex] was received. */
    fun onMessageReceived(peerHashHex: String) {
        if (peerHashHex == onScreen) fire(peerHashHex)
    }

    private fun fire(peerHashHex: String) {
        send(peerHashHex, enabled())
    }
}
