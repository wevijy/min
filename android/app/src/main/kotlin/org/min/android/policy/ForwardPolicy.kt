// SPDX-License-Identifier: Apache-2.0
package org.min.android.policy

/**
 * FWD-POLICY, unit 15 ("no forwarding out of a chat"): whether a message may be moved
 * outside the chat.
 *
 * Min has no forwarding at all: no "Forward" item and no text copying. The actions
 * that copy a message outside the chat are the subject of the policy:
 * - "Save to favourites" (unit 12) — [saveOutOfChatAllowed];
 * - "Share" and "Save to Downloads" of a file sent by reference (TASK-334), in the
 *   bubble and in the video player (TASK-415) — [fileLeavesChatAllowed] (TASK-429).
 * When real forwarding appears, it must ask here too.
 *
 * "Open" of a file is not gated: it hands another app a read of the file to show it.
 * That app can keep a copy, so it is a way out the policy does not close (TASK-429,
 * a question to the user). The request is not a protection either way: a screenshot
 * or a camera bypasses it, and the interface says so.
 *
 * The decision is a pure function for the same reason as in unit 14:
 * a gate inside a composable cannot be measured.
 */

/**
 * Whether the action "move message out of the chat" is available.
 *
 * @param mine the user's own message (the peer's request does not apply to it)
 * @param peerAskedNoForward the peer sent `min:nofwd = true`
 */
fun saveOutOfChatAllowed(mine: Boolean, peerAskedNoForward: Boolean): Boolean =
    mine || !peerAskedNoForward

/**
 * TASK-429: whether a file sent by reference may leave the chat ("Share",
 * "Save to Downloads"): [saveOutOfChatAllowed] asked of the message that
 * carries the file.
 *
 * @param mine whether that message is the user's own; `null` when the chat does
 *   not know the message — whose file it is cannot be told, so it stays
 * @param peerAskedNoForward the peer sent `min:nofwd = true`
 */
fun fileLeavesChatAllowed(mine: Boolean?, peerAskedNoForward: Boolean): Boolean =
    mine != null && saveOutOfChatAllowed(mine, peerAskedNoForward)
