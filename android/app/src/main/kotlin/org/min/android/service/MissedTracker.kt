// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * MSGR-NOTIFY: a counter of missed messages (arrived while the app is in
 * the background and the UI is not visible), grouped **by sender** (N3). Pure
 * logic → plain-JVM unit test.
 *
 * **Honest boundary (advisor):** the emulator has no real mesh peer →
 * there are no real `LxmfReceived` events, so the Android posting
 * of the notification on the device cannot be reproduced directly. Here we verify
 * the deterministic counting logic (record/reset/total/bySender);
 * the Service is a thin Android shell over it (the channel is created, the codepath
 * does not crash — checked separately by `dumpsys`/no-crash).
 *
 * The "on reconnect" semantics from the spec is implemented as **missed-while-
 * backgrounded** (developer decision; a counter-argument against the literal
 * "on reconnect"):
 * the shipped FGS-always-online architecture ⇒ a strict offline→online transition is rare and
 * would miss the dominant case; LXMF without node-side store-and-forward ⇒
 * messages do not arrive in a burst. Reset — when returning to the foreground.
 *
 * N3 decision (advisor): the data = only per-sender counters ⇒ the notification is
 * rendered as `InboxStyle` (a row per sender), NOT `MessagingStyle`
 * (that one requires message bodies → a scope explosion plus an immediate
 * lock-redaction problem; "MessagingStyle" in the original task was a
 * casual label of the N1 author, not a contract).
 *
 * `@Synchronized`: `record()` is called from the event loop (Dispatchers.IO),
 * `reset()`/`bySender()` — from the binder collector / the notification builder
 * (other coroutines) → concurrently. `bySender()` returns a **snapshot copy**
 * (insertion order), so that a concurrent `record()` during building of the
 * notification does not corrupt the rendering.
 */
class MissedTracker {

    private val perSender = LinkedHashMap<String, Int>()

    // TASK-505: the LXMF timestamps of the counted messages that carry one.
    // TASK-674: the tracker keeps no text of a message — a notification never shows one.
    private val counted = HashMap<String, MutableList<Double>>()

    /**
     * Register a missed message from a sender. [messageTs] — its LXMF
     * timestamp, so a later delete can find it ([forget]).
     */
    @Synchronized
    fun record(senderHash: String, messageTs: Double? = null) {
        perSender[senderHash] = (perSender[senderHash] ?: 0) + 1
        if (messageTs != null) counted.getOrPut(senderHash) { mutableListOf() }.add(messageTs)
    }

    /**
     * TASK-505: the message [messageTs] of [senderHash] was erased: it is no
     * longer counted. `false` when it was never counted — nothing changed.
     */
    @Synchronized
    fun forget(senderHash: String, messageTs: Double): Boolean {
        val stamps = counted[senderHash] ?: return false
        if (!stamps.remove(messageTs)) return false
        if (stamps.isEmpty()) counted.remove(senderHash)
        val left = (perSender[senderHash] ?: 1) - 1
        if (left > 0) perSender[senderHash] = left else perSender.remove(senderHash)
        return true
    }

    /**
     * TASK-576: forget every chat whose key matches [chat] — opened, so its
     * lines have served. `true` when one was counted.
     */
    @Synchronized
    fun forgetChats(chat: (String) -> Boolean): Boolean {
        val gone = perSender.keys.filter(chat)
        for (key in gone) {
            perSender.remove(key)
            counted.remove(key)
        }
        return gone.isNotEmpty()
    }

    /** Reset on return to the foreground (the notification has served its purpose). */
    @Synchronized
    fun reset() {
        perSender.clear()
        counted.clear()
    }

    /** TASK-428: one snapshot of chats and counts, in order of first appearance. */
    @Synchronized
    fun snapshot(): List<MissedChat> =
        perSender.map { (key, count) -> MissedChat(key, count) }

    /** Total missed (sum over senders) — for the "N" summary. */
    @Synchronized
    fun total(): Int = perSender.values.sum()

    /** Snapshot "sender → counter" in order of first appearance. */
    @Synchronized
    fun bySender(): Map<String, Int> = LinkedHashMap(perSender)
}
