// SPDX-License-Identifier: Apache-2.0
package org.min.android.policy

/**
 * FWD-POLICY, unit 15 ("no forwarding out of a chat"): whether a message may be moved
 * outside the chat.
 *
 * The request covers forwarding a message, not keeping a copy of a file (decided
 * 2026-10-20, TASK-429: a file can be opened in another app and saved, so hiding
 * "Share" and "Save to Downloads" of a file only pretended to protect it; those
 * stay available). Min has no "Forward" item yet; "Save to favourites" (unit 12)
 * forwards a message into another chat and is the subject of the policy today.
 * When real forwarding appears, it must ask here too.
 *
 * The decision is a pure function for the same reason as in unit 14:
 * a gate inside a composable cannot be measured.
 */

/**
 * Whether the action "move message out of the chat" is available (today: "Save to
 * favourites").
 *
 * @param mine the user's own message (the peer's request does not apply to it)
 * @param peerAskedNoForward the peer sent `min:nofwd = true`
 */
fun saveOutOfChatAllowed(mine: Boolean, peerAskedNoForward: Boolean): Boolean =
    mine || !peerAskedNoForward
