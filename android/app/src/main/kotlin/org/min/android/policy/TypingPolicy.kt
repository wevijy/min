// SPDX-License-Identifier: Apache-2.0
package org.min.android.policy

/**
 * MSGR-TYPING, unit 14 ("no typing"): the decision on whether the "typing" marker
 * goes out and whether we show the other side's.
 *
 * The logic is moved here, not left inside `NodeViewModel`, precisely because
 * it is the subject of the toggle: a gate that lives in the body of an Android class
 * cannot be measured — it would have to be checked by eye on a device. Here it is a
 * pure function, and both measurement arms (toggle on / off) are computed in a
 * plain-JVM test.
 *
 * The toggle is **mutual**: turning it off, the person neither sends its own marker nor
 * sees the other side's. A one-sided variant ("I do not send, but I watch") would give
 * an agreement that reads like an exchange but is not one; besides, exactly
 * such a promise is already written on the read receipts — and there it is
 * NOT kept (the defect `READ-RECEIPTS-OFF-STILL-SHOWS-THEIRS`).
 */

/**
 * Whether the "typing" marker goes out to the peer right now.
 *
 * @param enabled the "Show that I am typing" toggle ([MinApp.sendTypingMarkers])
 * @param nowMs the current time
 * @param lastSentMs when the marker last went to this peer (0 = never)
 * @param debounceMs the minimum interval between markers
 */
fun typingMarkerLeaves(
    enabled: Boolean,
    nowMs: Long,
    lastSentMs: Long,
    debounceMs: Long,
): Boolean = enabled && nowMs - lastSentMs >= debounceMs

/**
 * Whether to show "X is typing…" in the chat header.
 *
 * @param enabled the same toggle: off ⇒ the indicator is shown to nobody
 * @param peerIsTyping the peer sent a marker and it has not expired yet
 * @param peerBlocked the peer is blocked: the UI discards its messages,
 *   (MSGR-BLOCK), so "is typing…" is not shown either (TASK-213)
 */
fun peerTypingVisible(enabled: Boolean, peerIsTyping: Boolean, peerBlocked: Boolean): Boolean =
    enabled && peerIsTyping && !peerBlocked
