// SPDX-License-Identifier: Apache-2.0
package org.min.android.policy

/**
 * FWD-POLICY, unit 15 ("no forwarding out of a chat"): whether a message may be moved
 * outside the chat.
 *
 * Min has no forwarding at all: no "Forward" item, no text copying, and no attachment
 * export (checked on all three conversation screens). Exactly one action copies a
 * message outside the chat: "Save to favourites", added in unit 12 of this cycle. It
 * is the subject of the policy. When real forwarding appears,
 * it must ask here too.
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
