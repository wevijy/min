// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.min.android.policy.saveOutOfChatAllowed
import uniffi.min_ffi.FilePullState

/**
 * TASK-457: "Forward" on a message, the decisions without the composables.
 * Pure for the reason the policy is (a gate inside a composable cannot be
 * measured).
 */

/** The text a forward carries: what the bubble shows, an edit included. */
internal fun ChatMsg.forwardText(): String = editContent ?: text

/** A picture, a voice note or a small file kept in the row itself, not by id. */
internal fun ChatMsg.carriesInline(): Boolean =
    fileIdHex == null && (imageType != null || imageBytes != null || fileName != null || fileBytes != null)

/** There is something to forward: a service row or a file still sealing has nothing yet. */
internal fun ChatMsg.forwardable(): Boolean =
    !system && !preparing && (forwardText().isNotBlank() || fileIdHex != null || carriesInline())

/**
 * The sheet offers "Forward" on [msg]: there is something to forward, and
 * FWD-POLICY lets it out of the chat (the peer's `min:nofwd` hides it on
 * the peer's messages; one's own always go).
 */
internal fun forwardOffered(msg: ChatMsg, peerAskedNoForward: Boolean): Boolean =
    msg.forwardable() && saveOutOfChatAllowed(msg.mine, peerAskedNoForward)

/**
 * The chats a forward may go to besides "Favorites", which the picker
 * shows first on its own row: [contacts] without the Saved chat.
 */
internal fun <T> forwardTargets(savedHashHex: String?, contacts: List<T>, hashOf: (T) -> String): List<T> =
    contacts.filter { hashOf(it) != savedHashHex }

/**
 * The content of a sealed file is whole on this device, as the store's
 * `held` says: not freed, and no download of it short of done. Only such
 * a file can be forwarded: a note could never pull it, and a contact
 * would ask this device for bytes it does not have.
 */
internal fun heldHere(dropped: Boolean, pull: FilePullState?): Boolean =
    !dropped && (pull == null || pull == FilePullState.DONE)
