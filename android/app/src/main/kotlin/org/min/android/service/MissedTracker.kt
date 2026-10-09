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

    /** Register a missed message from a sender. */
    @Synchronized
    fun record(senderHash: String) {
        perSender[senderHash] = (perSender[senderHash] ?: 0) + 1
    }

    /** Reset on return to the foreground (the notification has served its purpose). */
    @Synchronized
    fun reset() {
        perSender.clear()
    }

    /** Total missed (sum over senders) — for the "N" summary. */
    @Synchronized
    fun total(): Int = perSender.values.sum()

    /** Snapshot "sender → counter" in order of first appearance. */
    @Synchronized
    fun bySender(): Map<String, Int> = LinkedHashMap(perSender)
}
